/**
 * ScamHire AI — Backend API Client
 *
 * Handles sending extracted page data to the local ScamHire AI analysis service
 * (`http://localhost:8000/analyze`) and translating network, timeout, HTTP, and
 * malformed-response failures into clear user-facing errors.
 *
 * Attached to `globalThis.ScamHireAPI` so `popup.js` can call it without bundlers
 * or inline scripts.
 */
(() => {
  "use strict";

  // Target analysis endpoint (matches manifest host_permissions).
  const ANALYZE_URL = "http://localhost:8000/analyze";

  // Timeout in milliseconds before aborting a hung backend request.
  const REQUEST_TIMEOUT_MS = 15000;

  /**
   * Custom error class representing failures when communicating with the backend.
   */
  class BackendError extends Error {
    /**
     * @param {string} message - Human-readable error message for the popup UI.
     * @param {string} code - Machine-readable category (e.g., BACKEND_UNREACHABLE).
     * @param {number|null} [status=null] - Optional HTTP status code if a response arrived.
     */
    constructor(message, code, status = null) {
      super(message);
      this.name = "BackendError";
      this.code = code;
      this.status = status;
    }
  }

  /**
   * Extracts a readable error detail string from a failed HTTP response body.
   *
   * @param {Response} response
   * @returns {Promise<string>}
   */
  async function extractHttpErrorDetail(response) {
    try {
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const errorJson = await response.json();
        if (errorJson && typeof errorJson === "object") {
          const detail = errorJson.detail || errorJson.message || errorJson.error;
          if (typeof detail === "string" && detail.trim()) {
            return detail.trim();
          }
          if (Array.isArray(detail) && detail.length > 0) {
            return detail
              .map((item) => (typeof item === "string" ? item : item?.msg || JSON.stringify(item)))
              .join("; ");
          }
        }
      } else {
        const text = (await response.text()).trim();
        if (text) {
          return text.slice(0, 200);
        }
      }
    } catch (_parseErr) {
      // Ignore secondary body parsing errors and fall back to HTTP status text.
    }
    return response.statusText || "Request failed";
  }

  /**
   * Normalizes the `reasons` field from the backend JSON payload into an array of strings.
   *
   * @param {unknown} rawReasons
   * @returns {string[]}
   */
  function normalizeReasons(rawReasons) {
    if (Array.isArray(rawReasons)) {
      return rawReasons
        .map((item) => {
          if (typeof item === "string") return item.trim();
          if (item && typeof item === "object") {
            return String(item.reason || item.message || item.description || JSON.stringify(item)).trim();
          }
          return item == null ? "" : String(item).trim();
        })
        .filter(Boolean);
    }

    if (typeof rawReasons === "string" && rawReasons.trim()) {
      return [rawReasons.trim()];
    }

    return [];
  }

  /**
   * Validates and normalizes the JSON result returned by POST /analyze.
   *
   * @param {unknown} data
   * @returns {{ score: number|string, level: string, reasons: string[] }}
   */
  function parseAnalysisResult(data) {
    if (!data || typeof data !== "object") {
      throw new BackendError(
        "Received an invalid response format from the ScamHire AI backend.",
        "INVALID_RESPONSE"
      );
    }

    const hasScore = data.score !== undefined && data.score !== null;
    const hasLevel = data.level !== undefined && data.level !== null && String(data.level).trim() !== "";

    if (!hasScore || !hasLevel) {
      throw new BackendError(
        "Backend response is missing required fields (score or level).",
        "INVALID_RESPONSE"
      );
    }

    return {
      score: data.score,
      level: String(data.level).trim(),
      reasons: normalizeReasons(data.reasons)
    };
  }

  /**
   * Sends extracted webpage data to the ScamHire AI backend for scam analysis.
   *
   * @param {{
   *   title: string,
   *   url: string,
   *   visible_text: string,
   *   emails: string[],
   *   links: string[]
   * }} pagePayload
   * @returns {Promise<{ score: number|string, level: string, reasons: string[] }>}
   */
  async function analyzePage(pagePayload) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    let response;
    try {
      response = await fetch(ANALYZE_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify(pagePayload),
        signal: controller.signal
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new BackendError(
          "The analysis request timed out. Please verify the backend at http://localhost:8000 is responding and try again.",
          "TIMEOUT"
        );
      }

      // Fetch throws a TypeError (e.g. "Failed to fetch") when localhost:8000 refuses connection.
      throw new BackendError(
        "ScamHire AI backend is not running or unreachable at http://localhost:8000. Start the backend server and try again.",
        "BACKEND_UNREACHABLE"
      );
    } finally {
      clearTimeout(timeoutId);
    }

    if (!response.ok) {
      const detail = await extractHttpErrorDetail(response);
      throw new BackendError(
        `Backend error (HTTP ${response.status}): ${detail}`,
        "HTTP_ERROR",
        response.status
      );
    }

    let jsonData;
    try {
      jsonData = await response.json();
    } catch (_jsonErr) {
      throw new BackendError(
        "The ScamHire AI backend returned non-JSON output.",
        "INVALID_RESPONSE",
        response.status
      );
    }

    return parseAnalysisResult(jsonData);
  }

  // Expose public API cleanly on globalThis.
  globalThis.ScamHireAPI = Object.freeze({
    ANALYZE_URL,
    BackendError,
    analyzePage
  });
})();


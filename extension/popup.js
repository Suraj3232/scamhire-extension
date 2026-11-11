/**
 * ScamHire AI — Popup Controller
 *
 * Coordinates user-initiated scans from the extension popup:
 * 1. Waits for the user to click "Scan Current Page" (never scans automatically).
 * 2. Injects `extractor.js` into the active tab using `chrome.scripting.executeScript`.
 * 3. Sends extracted page data to `ScamHireAPI.analyzePage` (`http://localhost:8000/analyze`).
 * 4. Safely renders `score`, `level`, and `reasons` — or a clear error message if
 *    the backend is offline or the page cannot be scanned.
 */
(() => {
  "use strict";

  // URL prefixes that Chrome blocks extensions from scripting.
  const RESTRICTED_URL_PREFIXES = [
    "chrome://",
    "edge://",
    "about:",
    "chrome-extension://",
    "devtools://",
    "view-source:",
    "https://chromewebstore.google.com",
    "https://chrome.google.com/webstore"
  ];

  /**
   * Checks whether a tab URL is restricted by browser security policies.
   *
   * @param {string|undefined} url
   * @returns {boolean}
   */
  function isRestrictedUrl(url) {
    if (!url || typeof url !== "string") return false;
    const lowered = url.toLowerCase();
    return RESTRICTED_URL_PREFIXES.some((prefix) => lowered.startsWith(prefix));
  }

  /**
   * Maps a backend risk level label to one of the CSS badge/bar color tiers.
   *
   * @param {string} level
   * @returns {"high"|"medium"|"low"|"neutral"}
   */
  function getRiskTier(level) {
    const normalized = String(level || "").toLowerCase();
    if (/(high|critical|severe|scam|danger|fraud|malicious)/.test(normalized)) {
      return "high";
    }
    if (/(medium|moderate|suspicious|warn|caution)/.test(normalized)) {
      return "medium";
    }
    if (/(low|safe|legit|clean|minimal|none)/.test(normalized)) {
      return "low";
    }
    return "neutral";
  }

  /**
   * Computes a percentage width (0-100) for the visual score bar when `score` is numeric.
   * Supports both 0-100 integer/float scores and 0.0-1.0 fractional probabilities.
   *
   * @param {unknown} score
   * @returns {number|null}
   */
  function computeScorePercentage(score) {
    if (typeof score !== "number" || !Number.isFinite(score)) {
      return null;
    }
    let pct = score;
    if (score >= 0 && score <= 1 && !Number.isInteger(score)) {
      pct = score * 100;
    }
    return Math.max(0, Math.min(100, pct));
  }

  /**
   * Translates raw Chrome scripting API errors into clearer user-facing messages.
   *
   * @param {unknown} err
   * @param {string|undefined} tabUrl
   * @returns {Error}
   */
  function formatInjectionError(err, tabUrl) {
    const rawMsg = err && err.message ? err.message : String(err || "");
    if (tabUrl && tabUrl.toLowerCase().startsWith("file://")) {
      return new Error(
        "Cannot access this local file. Enable 'Allow access to file URLs' for ScamHire AI in chrome://extensions, then try again."
      );
    }
    if (/cannot access|extensions gallery|chrome:\/\//i.test(rawMsg)) {
      return new Error(
        "Chrome restricts extensions from scanning internal browser pages or the Chrome Web Store."
      );
    }
    return new Error(
      rawMsg
        ? `Could not extract content from this page: ${rawMsg}`
        : "Could not extract content from the active tab."
    );
  }

  document.addEventListener("DOMContentLoaded", () => {
    // Cache DOM elements once the popup markup is ready.
    const scanBtn = document.getElementById("scan-btn");
    const statusArea = document.getElementById("status-area");
    const statusText = document.getElementById("status-text");
    const errorArea = document.getElementById("error-area");
    const errorTitle = document.getElementById("error-title");
    const errorMessage = document.getElementById("error-message");
    const resultPlaceholder = document.getElementById("result-placeholder");
    const resultContent = document.getElementById("result-content");
    const levelBadge = document.getElementById("level-badge");
    const scoreValue = document.getElementById("score-value");
    const scoreBarTrack = document.getElementById("score-bar-track");
    const scoreBarFill = document.getElementById("score-bar-fill");
    const scanSummary = document.getElementById("scan-summary");
    const reasonsList = document.getElementById("reasons-list");
    const reasonsEmpty = document.getElementById("reasons-empty");

    let isScanning = false;

    /**
     * Toggles the loading indicator and prevents duplicate clicks during a scan.
     */
    function setScanningState(active, message = "Scanning page...") {
      isScanning = active;
      scanBtn.disabled = active;
      scanBtn.textContent = active ? "Scanning..." : "Scan Current Page";
      statusText.textContent = message;
      statusArea.classList.toggle("hidden", !active);
    }

    /**
     * Displays an error message banner and hides stale scan output.
     */
    function showError(title, message) {
      errorTitle.textContent = title;
      errorMessage.textContent = message;
      errorArea.classList.remove("hidden");
      resultContent.classList.add("hidden");
      resultPlaceholder.classList.remove("hidden");
    }

    /**
     * Clears any visible error banner before starting a new scan.
     */
    function clearError() {
      errorArea.classList.add("hidden");
      errorTitle.textContent = "Error";
      errorMessage.textContent = "";
    }

    /**
     * Renders the analysis response (score, level, reasons) using textContent only.
     */
    function renderResult(analysis, extracted) {
      const tier = getRiskTier(analysis.level);

      // Show risk level badge.
      levelBadge.textContent = analysis.level;
      levelBadge.className = `level-badge level-${tier}`;

      // Show exact score value and update visual score meter if numeric.
      scoreValue.textContent = String(analysis.score);
      const pct = computeScorePercentage(analysis.score);
      if (pct === null) {
        scoreBarTrack.classList.add("hidden");
      } else {
        scoreBarTrack.classList.remove("hidden");
        scoreBarFill.className = `score-bar-fill fill-${tier}`;
        scoreBarFill.style.width = `${pct}%`;
      }

      // Show concise extraction summary so the user sees what was analyzed.
      const emailCount = Array.isArray(extracted.emails) ? extracted.emails.length : 0;
      const linkCount = Array.isArray(extracted.links) ? extracted.links.length : 0;
      const textLength = typeof extracted.visible_text === "string" ? extracted.visible_text.length : 0;
      scanSummary.textContent =
        `Scanned ${textLength} chars, ${emailCount} email${emailCount === 1 ? "" : "s"}, ${linkCount} link${linkCount === 1 ? "" : "s"}.`;

      // Populate reasons safely via DOM nodes (never innerHTML).
      reasonsList.textContent = "";
      if (analysis.reasons.length === 0) {
        reasonsList.classList.add("hidden");
        reasonsEmpty.classList.remove("hidden");
      } else {
        reasonsEmpty.classList.add("hidden");
        reasonsList.classList.remove("hidden");
        for (const reason of analysis.reasons) {
          const li = document.createElement("li");
          li.textContent = reason;
          reasonsList.appendChild(li);
        }
      }

      resultPlaceholder.classList.add("hidden");
      resultContent.classList.remove("hidden");
    }

    /**
     * Extracts content from the active tab using `chrome.scripting.executeScript`.
     */
    async function extractActiveTabContent() {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeTab = tabs && tabs[0];

      if (!activeTab || typeof activeTab.id !== "number") {
        throw new Error("No active browser tab found to scan.");
      }

      if (isRestrictedUrl(activeTab.url)) {
        throw new Error(
          "Internal browser pages and Web Store pages cannot be scanned due to Chrome security restrictions."
        );
      }

      let injectionResults;
      try {
        injectionResults = await chrome.scripting.executeScript({
          target: { tabId: activeTab.id },
          files: ["extractor.js"]
        });
      } catch (err) {
        throw formatInjectionError(err, activeTab.url);
      }

      const firstResult = injectionResults && injectionResults[0];
      const extracted = firstResult && firstResult.result;

      if (!extracted || typeof extracted !== "object") {
        throw new Error("Failed to extract readable content from this page.");
      }

      // Ensure URL/title have safe fallbacks from the tab metadata if empty.
      return {
        title: extracted.title || activeTab.title || "",
        url: extracted.url || activeTab.url || "",
        visible_text: typeof extracted.visible_text === "string" ? extracted.visible_text : "",
        emails: Array.isArray(extracted.emails) ? extracted.emails : [],
        links: Array.isArray(extracted.links) ? extracted.links : []
      };
    }

    /**
     * Main click handler for the "Scan Current Page" button.
     */
    async function handleScanClick() {
      if (isScanning) return;

      clearError();
      resultContent.classList.add("hidden");
      resultPlaceholder.classList.remove("hidden");
      setScanningState(true, "Extracting page content...");

      try {
        const extractedData = await extractActiveTabContent();

        setScanningState(true, "Analyzing page with ScamHire AI...");
        const analysis = await globalThis.ScamHireAPI.analyzePage(extractedData);

        renderResult(analysis, extractedData);
      } catch (err) {
        const { BackendError } = globalThis.ScamHireAPI;

        if (BackendError && err instanceof BackendError) {
          if (err.code === "BACKEND_UNREACHABLE") {
            showError("Backend Not Running", err.message);
          } else if (err.code === "TIMEOUT") {
            showError("Backend Timed Out", err.message);
          } else {
            showError("Backend Error", err.message);
          }
        } else {
          const message =
            err && err.message
              ? err.message
              : "An unexpected error occurred while scanning this page.";
          showError("Scan Failed", message);
        }
      } finally {
        setScanningState(false);
      }
    }

    // Attach click handler programmatically (no inline onclick attribute).
    scanBtn.addEventListener("click", handleScanClick);
  });
})();


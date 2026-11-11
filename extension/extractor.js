/**
 * ScamHire AI — Page Content Extractor
 *
 * This script is injected ONLY on demand when the user clicks "Scan Current Page"
 * via `chrome.scripting.executeScript({ target: { tabId }, files: ["extractor.js"] })`.
 *
 * It is wrapped in an IIFE so that:
 * 1. Repeated scans on the same tab never cause top-level variable redeclaration errors.
 * 2. Nothing is leaked into the page's isolated global scope.
 * 3. The final expression evaluates to the extracted plain-object payload, which Chrome
 *    returns directly in `results[0].result`.
 */
(() => {
  "use strict";

  // Maximum number of visible text characters sent to the analysis backend.
  const MAX_VISIBLE_TEXT_LENGTH = 5000;

  // Standard email pattern matching local-part@domain.tld without trailing punctuation.
  const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;

  /**
   * Reads and normalizes visible page text, capped at MAX_VISIBLE_TEXT_LENGTH chars.
   * Uses `innerText` first because it excludes <script>, <style>, and CSS-hidden nodes.
   */
  function getRawVisibleText() {
    let rawText = "";

    if (document.body) {
      rawText =
        typeof document.body.innerText === "string"
          ? document.body.innerText
          : document.body.textContent || "";
    } else if (document.documentElement) {
      rawText =
        typeof document.documentElement.innerText === "string"
          ? document.documentElement.innerText
          : document.documentElement.textContent || "";
    }

    return rawText
      .replace(/\r\n?/g, "\n")
      .replace(/[ \t]+/g, " ")
      .replace(/ *\n */g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  /**
   * Collects unique email addresses found in both full visible text and `mailto:` links.
   * Scanning full text before the 5000-char slice ensures footer contact emails aren't lost.
   */
  function extractEmails(fullText) {
    const uniqueEmails = new Set();

    function addMatches(source) {
      if (!source) return;
      const matches = source.match(EMAIL_REGEX);
      if (!matches) return;
      for (const match of matches) {
        uniqueEmails.add(match.toLowerCase());
      }
    }

    // 1. Scan visible page text.
    addMatches(fullText);

    // 2. Scan `mailto:` anchor targets (e.g., "Apply Now" buttons hiding an email).
    const anchorElements = document.querySelectorAll("a[href]");
    for (const anchor of anchorElements) {
      const hrefProp = typeof anchor.href === "string" ? anchor.href : anchor.href?.baseVal || "";
      const rawHref = anchor.getAttribute("href") || hrefProp;
      if (!/^mailto:/i.test(rawHref.trim())) continue;

      const withoutScheme = rawHref.trim().replace(/^mailto:/i, "").split("?")[0];
      let decoded = withoutScheme;
      try {
        decoded = decodeURIComponent(withoutScheme);
      } catch (_err) {
        // Keep raw substring if URI decoding fails on malformed characters.
      }
      addMatches(decoded);
    }

    return Array.from(uniqueEmails);
  }

  /**
   * Collects all unique outbound and internal link URLs on the page,
   * ignoring empty href attributes and `javascript:` pseudo-links.
   */
  function extractLinks() {
    const uniqueLinks = new Set();
    const linkElements = document.querySelectorAll("a[href], area[href]");

    for (const element of linkElements) {
      let rawUrl = "";
      if (typeof element.href === "string") {
        rawUrl = element.href;
      } else if (element.href && typeof element.href.baseVal === "string") {
        rawUrl = element.href.baseVal;
      } else {
        rawUrl = element.getAttribute("href") || "";
      }

      const resolvedHref = rawUrl.trim();
      if (!resolvedHref) continue;
      if (/^javascript:/i.test(resolvedHref)) continue;

      uniqueLinks.add(resolvedHref);
    }

    return Array.from(uniqueLinks);
  }

  // Extract page title and URL.
  const title = (document.title || "").trim();
  const url = window.location.href || "";

  // Extract full visible text first so email discovery covers the entire page,
  // then enforce the 5000-character cap for the `visible_text` payload field.
  const fullVisibleText = getRawVisibleText();
  const visibleText = fullVisibleText.slice(0, MAX_VISIBLE_TEXT_LENGTH);

  const emails = extractEmails(fullVisibleText);
  const links = extractLinks();

  // Return JSON-serializable payload as the script's completion value.
  return {
    title,
    url,
    visible_text: visibleText,
    emails,
    links
  };
})();

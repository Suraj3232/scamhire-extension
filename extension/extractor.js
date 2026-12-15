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

  // Maximum number of visible text characters sent to the offline detector.
  const MAX_VISIBLE_TEXT_LENGTH = 5000;

  // Standard email pattern matching local-part@domain.tld without trailing punctuation.
  const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;

  const hostname = (window.location.hostname || "").toLowerCase();
  const isGmail = hostname === "mail.google.com";
  const isOutlook =
    hostname === "outlook.live.com" ||
    hostname === "outlook.office.com" ||
    hostname === "outlook.office365.com";
  const isWebmail = isGmail || isOutlook;

  function normalizeWhitespace(rawText) {
    return String(rawText || "")
      .replace(/\r\n?/g, "\n")
      .replace(/[ \t]+/g, " ")
      .replace(/ *\n */g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  function readElementVisibleText(element) {
    if (!element) return "";
    if (typeof element.innerText === "string") {
      return element.innerText;
    }
    return element.textContent || "";
  }

  /**
   * Selects the target DOM root to extract text, emails, and links from.
   * On Gmail and Outlook Web, prefers the opened email / main pane (`[role="main"]`)
   * over the entire chrome/sidebar, falling back to `document.body`.
   */
  function getExtractionRoot() {
    if (isWebmail) {
      const mainContainer = document.querySelector('[role="main"]');
      if (isOutlook) {
        const readingPane =
          document.querySelector('[role="main"] [aria-label="Reading Pane"]') ||
          document.querySelector('[aria-label="Reading Pane"]');
        if (readingPane && normalizeWhitespace(readElementVisibleText(readingPane))) {
          return readingPane;
        }
      }
      if (mainContainer && normalizeWhitespace(readElementVisibleText(mainContainer))) {
        return mainContainer;
      }
    }
    return document.body || document.documentElement || null;
  }

  /**
   * On Gmail and Outlook Web, collects the signed-in user's own email address(es)
   * from account switcher controls and "to me" markers so they are not misclassified
   * as recruiter emails.
   */
  function collectOwnWebmailEmails(root) {
    const ownEmails = new Set();
    if (!isWebmail) return ownEmails;

    function addFromString(source) {
      if (!source) return;
      const matches = String(source).match(EMAIL_REGEX);
      if (!matches) return;
      for (const match of matches) {
        ownEmails.add(match.toLowerCase());
      }
    }

    const accountSelectors = [
      "header",
      '[role="banner"]',
      'a[aria-label*="Google Account" i]',
      'a[href*="accounts.google.com"]',
      "#O365_MainLink_Me",
      "#meControl",
      '[data-testid="meControl"]',
      'button[aria-label*="Account" i]',
    ];

    for (const selector of accountSelectors) {
      let elements;
      try {
        elements = document.querySelectorAll(selector);
      } catch (_err) {
        continue;
      }
      for (const el of elements) {
        addFromString(el.getAttribute("aria-label"));
        addFromString(el.getAttribute("title"));
        addFromString(el.getAttribute("data-email"));
        addFromString(el.getAttribute("email"));
        addFromString(readElementVisibleText(el));
      }
    }

    if (root) {
      const selfRecipients = root.querySelectorAll("[email]");
      for (const el of selfRecipients) {
        const label = (el.textContent || "").trim().toLowerCase();
        if (label === "me") {
          addFromString(el.getAttribute("email"));
        }
      }
    }

    return ownEmails;
  }

  /**
   * Reads and normalizes visible text from the extraction root.
   */
  function getRawVisibleText(root) {
    return normalizeWhitespace(readElementVisibleText(root));
  }

  /**
   * Collects unique email addresses found in full visible text, `mailto:` links,
   * and (on webmail) structured `[email]` / `[data-hovercard-id]` attributes,
   * excluding the signed-in user's own webmail addresses.
   */
  function extractEmails(root, fullText, excludedEmails) {
    const uniqueEmails = new Set();

    function addMatches(source) {
      if (!source) return;
      const matches = String(source).match(EMAIL_REGEX);
      if (!matches) return;
      for (const match of matches) {
        const lower = match.toLowerCase();
        if (!excludedEmails.has(lower)) {
          uniqueEmails.add(lower);
        }
      }
    }

    // 1. Scan visible text from the extraction root.
    addMatches(fullText);

    if (!root) {
      return Array.from(uniqueEmails);
    }

    // 2. Scan `mailto:` anchor targets (e.g., "Apply Now" buttons hiding an email).
    const anchorElements = root.querySelectorAll("a[href]");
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

    // 3. On webmail, extract structured sender attributes inside the opened thread.
    if (isWebmail) {
      const emailAttrNodes = root.querySelectorAll("[email], [data-hovercard-id]");
      for (const node of emailAttrNodes) {
        addMatches(node.getAttribute("email"));
        addMatches(node.getAttribute("data-hovercard-id"));
      }
    }

    return Array.from(uniqueEmails);
  }

  /**
   * Collects all unique outbound and internal link URLs within the extraction root,
   * ignoring empty href attributes and `javascript:` pseudo-links.
   */
  function extractLinks(root) {
    if (!root) return [];
    const uniqueLinks = new Set();
    const linkElements = root.querySelectorAll("a[href], area[href]");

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

  const extractionRoot = getExtractionRoot();
  const ownWebmailEmails = collectOwnWebmailEmails(extractionRoot);

  // Extract full visible text first so email discovery covers the entire root,
  // then enforce the 5000-character cap for the `visible_text` payload field.
  const fullVisibleText = getRawVisibleText(extractionRoot);
  const visibleText = fullVisibleText.slice(0, MAX_VISIBLE_TEXT_LENGTH);

  const emails = extractEmails(extractionRoot, fullVisibleText, ownWebmailEmails);
  const links = extractLinks(extractionRoot);

  // Return JSON-serializable payload as the script's completion value.
  return {
    title,
    url,
    visible_text: visibleText,
    emails,
    links,
  };
})();

/**
 * ScamHire AI — Offline Scam Detection Engine
 *
 * Ports the 11 deterministic heuristic checks from `backend/main.py` to plain
 * JavaScript so the Chrome/Edge extension runs 100% offline with zero network
 * requests or backend dependency.
 *
 * Classic script compatible with both:
 *  - Chrome Extension MV3 popup (`globalThis.ScamHireDetector.analyze`)
 *  - Node.js CommonJS tests (`const { analyze } = require("./detector.js")`)
 */
(() => {
  "use strict";

  const MAX_VISIBLE_TEXT_LENGTH = 5000;

  // -------------------------------------------------------------------------
  // Company & platform reference data
  // -------------------------------------------------------------------------

  // Unified mapping of known companies to all their official domains (used by Check 9 and Check 11).
  const COMPANY_OFFICIAL_DOMAINS = {
    TCS: ["tcs.com"],
    Infosys: ["infosys.com"],
    Wipro: ["wipro.com"],
    Google: ["google.com", "google.co.in", "alphabet.com"],
    Amazon: ["amazon.com", "amazon.jobs", "amazon.in", "a2z.com"],
    Microsoft: ["microsoft.com"],
    Accenture: ["accenture.com"],
    Cognizant: ["cognizant.com", "ctsh.com"],
    Capgemini: ["capgemini.com"],
    IBM: ["ibm.com"],
    HCLTech: ["hcltech.com"],
  };

  // Legitimate job boards and ATS platforms that legitimately host third-party
  // company postings and company-named subdomains (e.g. tcs.myworkdayjobs.com).
  const LEGITIMATE_JOB_PLATFORMS = new Set([
    "linkedin.com",
    "naukri.com",
    "indeed.com",
    "internshala.com",
    "glassdoor.com",
    "foundit.in",
    "myworkdayjobs.com",
    "greenhouse.io",
    "lever.co",
    "ashbyhq.com",
    "smartrecruiters.com",
    "icims.com",
    "taleo.net",
  ]);

  const PERSONAL_EMAIL_DOMAINS = new Set([
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "rediffmail.com",
    "yahoo.in",
    "ymail.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "live.com",
    "zoho.com",
    "aol.com",
    "gmx.com",
  ]);

  // Common multi-part public suffixes so registered-domain extraction preserves
  // the actual organization label (e.g. careers.tcs-hiring.co.in -> tcs-hiring.co.in).
  const MULTI_PART_PUBLIC_SUFFIXES = new Set([
    "co.in",
    "org.in",
    "net.in",
    "ac.in",
    "gov.in",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.jp",
    "com.br",
    "co.za",
    "com.sg",
  ]);

  const ALL_OFFICIAL_DOMAINS = new Set(
    Object.values(COMPANY_OFFICIAL_DOMAINS)
      .flat()
      .map((domain) => domain.toLowerCase())
  );

  const TEXT_DOMAIN_RE =
    /\b(?:https?:\/\/)?(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|xyz|top|click|work|loan|icu|jobs|co\.in|co\.uk|info|biz|io|me|online|site|club|tech)\b/gi;
  const TEXT_EMAIL_RE = /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;

  // -------------------------------------------------------------------------
  // Payment check clause/negation helpers
  // -------------------------------------------------------------------------

  const PAYMENT_SENTENCE_BREAK_G_RE =
    /(?<!\bRs)(?<!\bMr)(?<!\bMs)(?<!\bDr)(?<!\bno)(?<!\d)\.(?!\d)|[;\n\r!?]+/gi;
  const PAYMENT_SENTENCE_BREAK_RE =
    /(?<!\bRs)(?<!\bMr)(?<!\bMs)(?<!\bDr)(?<!\bno)(?<!\d)\.(?!\d)|[;\n\r!?]+/i;
  const PAYMENT_CONTRAST_BREAK_G_RE = /,?\s*\b(?:but|however|although|except|yet)\b/gi;
  const PAYMENT_CONTRAST_BREAK_RE = /,?\s*\b(?:but|however|although|except|yet)\b/i;
  const PAYMENT_CLAUSE_SPLIT_RE = /(?:,\s+|\s+—\s+)/;
  const PAYMENT_CLAUSE_NEGATION_RE =
    /(?:\b(?:do|does|did|will|can|should|would|must)\s+not\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b|\b(?:don't|doesn't|didn't|won't|can't|cannot|never)\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b|\b(?:not|never)\s+(?:charging|asking(?:\s+for)?|collecting|requiring|demanding|taking|paying|required\s+to\s+pay|needed\s+to\s+pay)\b|\b(?:no|zero|without|never)\b|\bfree\s+of\s+(?:cost|charge)\b)/i;
  const PAYMENT_LIST_NEGATION_RE =
    /\b(?:do|does|did|will|can|should|would|must)\s+not\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b|\b(?:don't|doesn't|didn't|won't|can't|cannot|never)\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b|\b(?:not|never)\s+(?:charging|asking(?:\s+for)?|collecting|requiring|demanding|taking|paying|required\s+to\s+pay|needed\s+to\s+pay)\b|\b(?:no|zero|without)\s+(?:hidden\s+|upfront\s+|any\s+|mandatory\s+)?(?:(?:registration|processing|training|security|document\s+verification|refundable|application|fees?|deposits?|charges?|costs?)\s*(?:,|and|or)\s*)*$/i;
  const PAYMENT_SUFFIX_NEGATION_RE =
    /(?:\b(?:is|are)?\s*(?:not\s+(?:required|applicable|charged|needed)|waived|free\s+of\s+(?:cost|charge)|none|nil)\b|(?:₹|rs\.?|inr)\s*0\b)/i;
  const SALARY_UNIT_FOLLOWUP_RE =
    /^\s*(?:per\s+(?:month|annum|year|week|day)|\/\s*(?:month|mo|annum|year|yr)|lpa\b|stipend\b|bonus\b|salary\b|ctc\b|package\b)/i;

  // -------------------------------------------------------------------------
  // General & domain helpers
  // -------------------------------------------------------------------------

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function normalizeListField(value) {
    if (value == null) return [];
    if (Array.isArray(value)) {
      return value.filter((item) => item != null).map((item) => String(item));
    }
    return [String(value)];
  }

  function normalizePageData(raw) {
    if (!raw || typeof raw !== "object") {
      return {
        title: "",
        url: "",
        visible_text: "",
        emails: [],
        links: [],
      };
    }

    return {
      title: raw.title == null ? "" : String(raw.title),
      url: raw.url == null ? "" : String(raw.url),
      visible_text:
        raw.visible_text == null ? "" : String(raw.visible_text).slice(0, MAX_VISIBLE_TEXT_LENGTH),
      emails: normalizeListField(raw.emails),
      links: normalizeListField(raw.links),
    };
  }

  /**
   * Parses a URL string using the standard URL API inside try/catch, returning
   * lowercase scheme (without trailing ':') and hostname (without IPv6 brackets).
   */
  function parseUrlSafely(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) {
      return { scheme: "", hostname: "" };
    }
    try {
      const parsed = new URL(trimmed);
      return {
        scheme: (parsed.protocol || "").replace(/:$/, "").toLowerCase(),
        hostname: (parsed.hostname || "").replace(/^\[|\]$/g, "").toLowerCase(),
      };
    } catch (_err) {
      return { scheme: "", hostname: "" };
    }
  }

  function hostMatchesOfficial(hostname, officialDomains) {
    if (!hostname) return false;
    for (const od of officialDomains) {
      if (hostname === od || hostname.endsWith(`.${od}`)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Computes Levenshtein edit distance using two 1D DP rows (O(min(m, n)) memory).
   */
  function levenshteinDistance(s1, s2) {
    let a = String(s1);
    let b = String(s2);
    if (a.length < b.length) {
      const tmp = a;
      a = b;
      b = tmp;
    }
    if (!b.length) return a.length;

    let previousRow = Array.from({ length: b.length + 1 }, (_v, idx) => idx);
    for (let i = 1; i <= a.length; i++) {
      const char1 = a[i - 1];
      const currentRow = [i];
      for (let j = 1; j <= b.length; j++) {
        const insertCost = currentRow[j - 1] + 1;
        const deleteCost = previousRow[j] + 1;
        const replaceCost = previousRow[j - 1] + (char1 === b[j - 1] ? 0 : 1);
        currentRow.push(Math.min(insertCost, deleteCost, replaceCost));
      }
      previousRow = currentRow;
    }
    return previousRow[previousRow.length - 1];
  }

  /**
   * Replaces common visual character swaps used in typosquatting domains:
   * '0' -> 'o', '1' -> 'l', 'rn' -> 'm'.
   */
  function normalizeHomoglyphs(text) {
    return String(text).toLowerCase().replaceAll("0", "o").replaceAll("1", "l").replaceAll("rn", "m");
  }

  /**
   * Extracts the registered (registrable) domain from a hostname, preserving
   * multi-part public suffixes such as .co.in and .co.uk.
   */
  function extractRegisteredDomain(hostname) {
    const cleaned = String(hostname || "").trim().replace(/\.+$/, "").toLowerCase();
    if (!cleaned || cleaned === "localhost" || !cleaned.includes(".")) {
      return "";
    }
    if (/^[\d.]+$/.test(cleaned) || cleaned.includes(":")) {
      return "";
    }

    const parts = cleaned.split(".").filter(Boolean);
    if (parts.length < 2) {
      return "";
    }

    if (parts.length >= 3 && MULTI_PART_PUBLIC_SUFFIXES.has(parts.slice(-2).join("."))) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  function extractHostFromTarget(target) {
    const cleaned = String(target || "").trim();
    if (!cleaned) return "";
    const lowered = cleaned.toLowerCase();
    if (lowered.startsWith("javascript:") || lowered.startsWith("tel:") || lowered.startsWith("#")) {
      return "";
    }
    if (lowered.startsWith("mailto:")) {
      const addr = cleaned.slice(7).split("?")[0];
      const atIdx = addr.lastIndexOf("@");
      return atIdx !== -1 ? addr.slice(atIdx + 1).trim().toLowerCase() : "";
    }

    let toParse = cleaned;
    if (!cleaned.includes("://")) {
      toParse = cleaned.startsWith("//") ? `http:${cleaned}` : `http://${cleaned}`;
    }
    return parseUrlSafely(toParse).hostname;
  }

  function isPaymentMatchNegated(text, start, end) {
    let sentStart = 0;
    for (const m of text.slice(0, start).matchAll(PAYMENT_SENTENCE_BREAK_G_RE)) {
      sentStart = m.index + m[0].length;
    }

    const afterSlice = text.slice(end);
    const sentEndMatch = PAYMENT_SENTENCE_BREAK_RE.exec(afterSlice);
    const sentEnd = sentEndMatch ? end + sentEndMatch.index : text.length;

    let prefix = text.slice(sentStart, start);
    const contrastMatches = Array.from(prefix.matchAll(PAYMENT_CONTRAST_BREAK_G_RE));
    if (contrastMatches.length > 0) {
      const lastContrast = contrastMatches[contrastMatches.length - 1];
      prefix = prefix.slice(lastContrast.index + lastContrast[0].length);
    }

    let suffix = text.slice(end, sentEnd);
    const contrastAfter = PAYMENT_CONTRAST_BREAK_RE.exec(suffix);
    if (contrastAfter) {
      suffix = suffix.slice(0, contrastAfter.index);
    }

    if (PAYMENT_SUFFIX_NEGATION_RE.test(suffix)) {
      return true;
    }

    const clauseParts = prefix.split(PAYMENT_CLAUSE_SPLIT_RE);
    const localClause = clauseParts.length > 0 ? clauseParts[clauseParts.length - 1] : prefix;
    if (PAYMENT_CLAUSE_NEGATION_RE.test(localClause)) {
      return true;
    }

    if (PAYMENT_LIST_NEGATION_RE.test(prefix)) {
      return true;
    }

    return false;
  }

  // -------------------------------------------------------------------------
  // Individual check functions (Check 1 through Check 11)
  // -------------------------------------------------------------------------

  const PAYMENT_REASON =
    "Payment demand detected: The page asks candidates to pay a fee " +
    "(registration, security deposit, training, or document verification). " +
    "Legitimate employers never charge money to apply or receive an offer letter.";

  function checkPaymentDemand(text) {
    const feePhrasePatterns = [
      /\bregistration\s+fees?\b/gi,
      /\bprocessing\s+fees?\b/gi,
      /\bsecurity\s+deposits?\b/gi,
      /\btraining\s+fees?\b/gi,
      /\bdocument\s+verification\s+fees?\b/gi,
      /\brefundable\s+deposits?\b/gi,
      /\bpay\s+to\s+(?:receive|confirm|get|apply|register|join)\b/gi,
      /\bpay\b[^.\n]{0,40}\boffer\s+letter\b/gi,
    ];
    const amountContextPatterns = [
      /\b(?:pay|deposit|send|transfer|remit|payable)\b[^.\n]{0,30}?(?:₹|rs\.?|inr)\s*[\d,]+/gi,
      /(?:₹|rs\.?|inr)\s*[\d,]+[^.\n]{0,25}?\b(?:registration|processing|verification|training|security|refundable|fees?|deposits?|payable|charges?)\b/gi,
      /\b(?:fees?|deposits?|registration|payable|charges?)\b(?:\s+(?:of|is|amount|worth))?\s*:?\s*(?:₹|rs\.?|inr)\s*[\d,]+/gi,
    ];

    for (const pattern of feePhrasePatterns) {
      for (const match of text.matchAll(pattern)) {
        const start = match.index;
        const end = start + match[0].length;
        if (!isPaymentMatchNegated(text, start, end)) {
          return [50, PAYMENT_REASON];
        }
      }
    }

    for (const pattern of amountContextPatterns) {
      for (const match of text.matchAll(pattern)) {
        const start = match.index;
        const end = start + match[0].length;
        if (SALARY_UNIT_FOLLOWUP_RE.test(text.slice(end, end + 30))) {
          continue;
        }
        if (!isPaymentMatchNegated(text, start, end)) {
          return [50, PAYMENT_REASON];
        }
      }
    }

    return null;
  }

  function checkPersonalRecruiterEmail(emails) {
    for (const email of emails) {
      const trimmed = email.trim().toLowerCase();
      const atIdx = trimmed.indexOf("@");
      if (atIdx === -1) continue;
      const domain = trimmed.slice(atIdx + 1);
      if (PERSONAL_EMAIL_DOMAINS.has(domain)) {
        return [
          20,
          `Personal recruiter email detected: '${email}' uses a free consumer ` +
            "email service instead of a corporate domain. Genuine company recruiters " +
            "always contact candidates from their official company email address.",
        ];
      }
    }
    return null;
  }

  function checkGuaranteedSelection(text) {
    const pattern =
      /(?:guaranteed\s+(?:selection|placement|job|offer)|(?:selection|placement|job|offer)\s+guaranteed?|100%\s+(?:placement|selection|job\s+guarantee)|no\s+interview(\s+required)?|direct\s+selection|selected\s+without\s+interview|without\s+any\s+interview)/i;
    if (pattern.test(text)) {
      return [
        20,
        "Guaranteed selection claim: The page promises selection, placement, or an " +
          "offer letter without any interview. No legitimate company can guarantee " +
          "hiring without evaluating the candidate — this is a classic scam tactic.",
      ];
    }
    return null;
  }

  function checkUnrealisticSalary(text) {
    const highSalaryPatterns = [
      /\b(?:1[0-9]|[2-9]\d)\s*\+?\s*lpa\b/i,
      /\b\d+\s*(?:-|–|to)\s*(?:1[0-9]|[2-9]\d)\s*\+?\s*lpa\b/i,
      /(?:₹|rs\.?|inr)?\s*\b(?:[5-9]\d,\d{3}|[1-9]\d{2,},\d{3}|[5-9]\d{4,}|\d{2,3}k)\s*\+?\s*(?:per\s+month|\/\s*month|\/\s*mo|\bpm\b)/i,
    ];
    const fresherPatterns = [
      /\bfreshers?\b/i,
      /no\s+experience(?:\s+required)?/i,
      /no\s+skills?\s+required/i,
      /experience\s+not\s+required/i,
      /0\s*(?:to|-|–)\s*[12]\s+years?/i,
    ];

    const hasHighSalary = highSalaryPatterns.some((p) => p.test(text));
    const hasFresher = fresherPatterns.some((p) => p.test(text));
    if (hasHighSalary && hasFresher) {
      return [
        15,
        "Unrealistic salary for freshers: The posting offers an unusually high salary " +
          "(10+ LPA or ₹50,000+/month) while also claiming no experience or skills are needed. " +
          "Entry-level roles rarely offer such compensation — this is often bait to attract victims.",
      ];
    }
    return null;
  }

  function checkUrgencyPressure(text) {
    const pattern =
      /(?:immediate\s+joining|limited\s+seats?|apply\s+within\s+\d+\s+hours?|act\s+now|hurry\b|last\s+\d+\s+(?:seats?|positions?|vacancies)|seats?\s+(?:are\s+)?filling\s+fast|closing\s+soon)/i;
    if (pattern.test(text)) {
      return [
        10,
        "Urgency / pressure tactics detected: The page uses language like 'limited seats', " +
          "'apply within 24 hours', or 'immediate joining' to rush you into a decision. " +
          "Scammers use artificial urgency to prevent you from verifying the job's authenticity.",
      ];
    }
    return null;
  }

  function checkSensitiveDataRequest(text) {
    const pattern =
      /(?:\baadhaar\b|\bpan\s+(?:card|number|no\.?)\b|bank\s+account\s+(?:number|no\.?|details?)|\botp\b|card\s+details?|debit\s+card|credit\s+card|\bpassword\b|cvv\b|net\s*banking\s+(?:credentials?|login|id|password))/i;
    if (pattern.test(text)) {
      return [
        25,
        "Sensitive data request detected: The page asks for Aadhaar, PAN, bank account " +
          "details, OTP, card details, or passwords. No legitimate employer collects this " +
          "information during the application stage — sharing it risks identity theft or fraud.",
      ];
    }
    return null;
  }

  function checkMessagingAppContact(text, links) {
    const textPatterns = [/\bwhatsapp\b/i, /\btelegram\b/i];
    const linkPatterns = [/wa\.me/i, /t\.me/i, /telegram\.me/i, /telegram\.org/i];

    const textHit = textPatterns.some((p) => p.test(text));
    const linkHit = links.some((lnk) => linkPatterns.some((p) => p.test(lnk)));

    if (textHit || linkHit) {
      return [
        10,
        "Messaging app contact: The recruiter uses WhatsApp or Telegram as the primary " +
          "contact method. Legitimate employers communicate through official corporate email " +
          "or phone lines — instant messaging apps are preferred by scammers because they " +
          "are anonymous and conversations cannot be formally traced.",
      ];
    }
    return null;
  }

  function checkSuspiciousLinks(links, url = "") {
    const suspiciousTlds = /\.(xyz|top|click|work|loan|icu|gq|tk|ml|cf|ga|buzz|rest|fun)$/i;
    const shortenerDomains = /(?:^|\.)(bit\.ly|tinyurl\.com|goo\.gl|ow\.ly|rb\.gy|is\.gd|short\.io|tiny\.cc)$/i;

    const candidates = url ? [url, ...links] : [...links];
    for (const link of candidates) {
      if (!link || !link.trim()) continue;
      const { hostname } = parseUrlSafely(link);
      if (!hostname) continue;

      if (suspiciousTlds.test(hostname)) {
        return [
          10,
          `Suspicious link detected: '${hostname}' uses a TLD (.xyz, .top, .click, etc.) ` +
            "commonly associated with scam and spam websites. Legitimate job portals use " +
            "well-known domains (.com, .in, .org, etc.).",
        ];
      }
      if (shortenerDomains.test(hostname)) {
        return [
          10,
          "URL shortener detected: A link on this page uses a URL shortener " +
            `('${hostname}'). Scammers use link shorteners to disguise the true destination. ` +
            "Always expand shortened links before clicking.",
        ];
      }
    }
    return null;
  }

  function checkDomainEmailMismatch(text, url, emails) {
    const textLower = text.toLowerCase();
    const urlHost = parseUrlSafely(url).hostname;

    if (hostMatchesOfficial(urlHost, LEGITIMATE_JOB_PLATFORMS)) {
      return null;
    }

    const emailDomains = [];
    for (const email of emails) {
      const trimmed = email.trim().toLowerCase();
      const atIdx = trimmed.indexOf("@");
      if (atIdx !== -1) {
        emailDomains.push(trimmed.slice(atIdx + 1));
      }
    }

    if (!urlHost && emailDomains.length === 0) {
      return null;
    }

    for (const [company, officialDomains] of Object.entries(COMPANY_OFFICIAL_DOMAINS)) {
      const brandRe = new RegExp(`\\b${escapeRegExp(company.toLowerCase())}\\b`);
      if (!brandRe.test(textLower)) continue;

      const urlOnOfficial = hostMatchesOfficial(urlHost, officialDomains);
      const emailOnOfficial = emailDomains.some((domain) =>
        hostMatchesOfficial(domain, officialDomains)
      );

      if (!urlOnOfficial && !emailOnOfficial) {
        return [
          15,
          `Company impersonation suspected: The page mentions '${company}' but ` +
            `neither the page URL ('${url}') nor any recruiter email belongs to ` +
            `${company}'s official domain(s) (${officialDomains.join(", ")}). ` +
            "Scammers routinely use big company names to look credible while operating " +
            "from unrelated domains or free email accounts.",
        ];
      }
    }
    return null;
  }

  function checkNoHttps(url) {
    const { scheme, hostname } = parseUrlSafely(url);
    if (scheme === "http" && hostname !== "localhost" && hostname !== "127.0.0.1" && hostname !== "::1") {
      return [
        5,
        "No HTTPS: The page is served over plain HTTP instead of HTTPS. While not " +
          "conclusive on its own, legitimate job portals always use HTTPS to " +
          "protect your data. Combined with other signals, this increases risk.",
      ];
    }
    return null;
  }

  function checkLookalikeDomain(url, emails, links, visibleText) {
    const candidates = [];
    const seenHosts = new Set();

    function addHost(host) {
      if (!host || seenHosts.has(host)) return;
      const reg = extractRegisteredDomain(host);
      if (!reg) return;
      seenHosts.add(host);
      candidates.push([host, reg]);
    }

    addHost(extractHostFromTarget(url));
    for (const email of emails) {
      const atIdx = email.lastIndexOf("@");
      if (atIdx !== -1) {
        addHost(email.slice(atIdx + 1).trim().toLowerCase());
      }
    }
    for (const link of links) {
      addHost(extractHostFromTarget(link));
    }
    if (visibleText) {
      for (const match of visibleText.matchAll(TEXT_EMAIL_RE)) {
        addHost(match[1].toLowerCase());
      }
      const domainMatches = visibleText.match(TEXT_DOMAIN_RE);
      if (domainMatches) {
        for (const token of domainMatches) {
          addHost(extractHostFromTarget(token));
        }
      }
    }

    const flaggedByCompany = new Map();

    for (const [fullHost, regDomain] of candidates) {
      if (ALL_OFFICIAL_DOMAINS.has(regDomain)) {
        continue;
      }

      const isLegitPlatform = LEGITIMATE_JOB_PLATFORMS.has(regDomain);
      const domainName = regDomain.split(".")[0];
      const normalizedName = normalizeHomoglyphs(domainName);

      const regLabelCount = regDomain.split(".").length;
      const hostParts = fullHost.split(".");
      const subdomainLabels =
        hostParts.length > regLabelCount ? hostParts.slice(0, hostParts.length - regLabelCount) : [];

      for (const [company, officialDomains] of Object.entries(COMPANY_OFFICIAL_DOMAINS)) {
        if (flaggedByCompany.has(company)) continue;

        const companyKey = company.toLowerCase();

        const containsSubdomainBrand =
          !isLegitPlatform &&
          subdomainLabels.some(
            (lbl) => lbl === companyKey || normalizeHomoglyphs(lbl) === companyKey
          );

        const containsBrand =
          domainName.includes(companyKey) ||
          normalizedName.includes(companyKey) ||
          containsSubdomainBrand;

        let nearTyposquat = false;
        if (companyKey.length > 3 && domainName.length >= 3) {
          if (
            levenshteinDistance(domainName, companyKey) <= 2 ||
            levenshteinDistance(normalizedName, companyKey) <= 2
          ) {
            nearTyposquat = true;
          }
        }

        if (containsBrand || nearTyposquat) {
          flaggedByCompany.set(company, [regDomain, officialDomains[0]]);
        }
      }
    }

    if (flaggedByCompany.size === 0) {
      return null;
    }

    const totalPoints = 30 * flaggedByCompany.size;
    let reason;
    if (flaggedByCompany.size === 1) {
      const [company, [susDomain, officialExample]] = flaggedByCompany.entries().next().value;
      reason =
        `Lookalike domain detected: '${susDomain}' appears to imitate ${company} ` +
        `(official domain: ${officialExample}). Scammers register lookalike domains ` +
        `to deceive candidates into thinking a fake portal belongs to ${company}.`;
    } else {
      const details = Array.from(flaggedByCompany.entries())
        .map(
          ([company, [susDomain, officialExample]]) =>
            `'${susDomain}' imitates ${company} (official: ${officialExample})`
        )
        .join("; ");
      reason =
        `Lookalike domains detected: ${details}. Scammers register lookalike domains ` +
        "to impersonate well-known employers.";
    }

    return [totalPoints, reason];
  }

  // -------------------------------------------------------------------------
  // Score aggregation and public entry point
  // -------------------------------------------------------------------------

  function computeLevel(score) {
    if (score <= 30) return "Low Risk";
    if (score <= 60) return "Medium Risk";
    return "High Risk";
  }

  /**
   * Analyzes extracted webpage data for recruitment scam indicators.
   *
   * @param {{
   *   title?: string,
   *   url?: string,
   *   visible_text?: string,
   *   emails?: string[],
   *   links?: string[]
   * }} rawData
   * @returns {{ score: number, level: string, reasons: string[] }}
   */
  function analyze(rawData) {
    const data = normalizePageData(rawData);
    const combinedText = `${data.title} ${data.visible_text}`;

    const rawChecks = [
      checkPaymentDemand(combinedText),
      checkPersonalRecruiterEmail(data.emails),
      checkGuaranteedSelection(combinedText),
      checkUnrealisticSalary(combinedText),
      checkUrgencyPressure(combinedText),
      checkSensitiveDataRequest(combinedText),
      checkMessagingAppContact(combinedText, data.links),
      checkSuspiciousLinks(data.links, data.url),
      checkDomainEmailMismatch(combinedText, data.url, data.emails),
      checkNoHttps(data.url),
      checkLookalikeDomain(data.url, data.emails, data.links, data.visible_text),
    ];

    const fired = rawChecks.filter((r) => r !== null);
    const totalScore = Math.min(
      100,
      fired.reduce((acc, [pts]) => acc + pts, 0)
    );
    const level = computeLevel(totalScore);
    let reasons = fired.map(([, reason]) => reason);

    if (reasons.length === 0) {
      reasons = [
        "No common scam indicators found. This does not guarantee the job is genuine.",
      ];
    } else if (level === "Low Risk") {
      reasons.push(
        "Note: A low risk score only reflects automated rule checks and does not guarantee the job is genuine."
      );
    }

    return {
      score: totalScore,
      level,
      reasons,
    };
  }

  const detectorApi = Object.freeze({ analyze });

  globalThis.ScamHireDetector = detectorApi;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = detectorApi;
  }
})();

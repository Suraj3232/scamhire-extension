"""
ScamHire AI — FastAPI Backend
==============================
POST /analyze  — Accepts extracted page data from the Chrome extension and returns
                 a scam risk score (0–100), a risk level label, and a list of human-
                 readable reasons explaining each detected signal.
GET  /health   — Returns {"status": "ok"} so the extension or a monitoring script can
                 quickly verify the backend is running.

Each individual check lives in its own function so the logic is easy to follow and
explain during a viva. Every check returns either a tuple (points: int, reason: str)
when the signal is detected, or None when it is not.

Scoring rules:
  - Points from each triggered check are summed.
  - The total is capped at 100.
  - 0–30  → "Low Risk"
  - 31–60 → "Medium Risk"
  - 61–100→ "High Risk"
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

# ---------------------------------------------------------------------------
# App & CORS setup
# ---------------------------------------------------------------------------

app = FastAPI(
    title="ScamHire AI",
    description="Rule-based job-scam detector for the ScamHire AI Chrome extension.",
    version="1.0.0",
)

# Allow all origins so the Chrome extension (which has an `chrome-extension://` origin)
# and the local test-page server (http://localhost:5500) can both reach this API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic models  (all fields have defaults so a missing field never 500s)
# ---------------------------------------------------------------------------


class PageData(BaseModel):
    """
    Payload sent by the Chrome extension after extracting content from the
    active browser tab. Every field has a safe default and null-coercion so
    missing, null, or oversized fields never cause a 500 error.
    """
    title: str = Field(default="", description="document.title of the scanned page")
    url: str = Field(default="", description="window.location.href of the scanned page")
    visible_text: str = Field(
        default="",
        description="Visible body text, capped at 5 000 chars",
    )
    emails: list[str] = Field(
        default_factory=list,
        description="Email addresses extracted by the extension",
    )
    links: list[str] = Field(
        default_factory=list,
        description="All href values found on the page",
    )

    @field_validator("title", "url", mode="before")
    @classmethod
    def coerce_optional_string(cls, value: object) -> str:
        """Convert None to empty string so partial/null JSON never fails validation."""
        if value is None:
            return ""
        return str(value)

    @field_validator("visible_text", mode="before")
    @classmethod
    def coerce_and_cap_visible_text(cls, value: object) -> str:
        """Convert None to empty string and safely cap visible text at 5000 chars."""
        if value is None:
            return ""
        return str(value)[:5000]

    @field_validator("emails", "links", mode="before")
    @classmethod
    def coerce_optional_list(cls, value: object) -> list[str]:
        """Convert None to empty list and coerce list entries to strings."""
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value if item is not None]
        return [str(value)]


class AnalysisResult(BaseModel):
    """
    Response returned to the Chrome extension. The extension validates that
    `score` and `level` are both present and non-null.
    """
    score: int = Field(description="Scam risk score, 0–100")
    level: str = Field(description="'Low Risk' | 'Medium Risk' | 'High Risk'")
    reasons: list[str] = Field(description="Human-readable explanation of each triggered check")


# ---------------------------------------------------------------------------
# Type alias for a check result
# ---------------------------------------------------------------------------

# A check that fires returns (points, reason); one that doesn't returns None.
CheckResult = Optional[tuple[int, str]]


# ---------------------------------------------------------------------------
# Individual check functions
# ---------------------------------------------------------------------------


_PAYMENT_SENTENCE_BREAK_RE = re.compile(
    r"(?<!\bRs)(?<!\bMr)(?<!\bMs)(?<!\bDr)(?<!\bno)(?<!\d)\.(?!\d)|[;\n\r!?]+",
    re.IGNORECASE,
)
_PAYMENT_CONTRAST_BREAK_RE = re.compile(
    r",?\s*\b(?:but|however|although|except|yet)\b",
    re.IGNORECASE,
)
_PAYMENT_CLAUSE_SPLIT_RE = re.compile(r"(?:,\s+|\s+—\s+)")
_PAYMENT_CLAUSE_NEGATION_RE = re.compile(
    r"(?:"
    r"\b(?:do|does|did|will|can|should|would|must)\s+not\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b"
    r"|\b(?:don't|doesn't|didn't|won't|can't|cannot|never)\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b"
    r"|\b(?:not|never)\s+(?:charging|asking(?:\s+for)?|collecting|requiring|demanding|taking|paying|required\s+to\s+pay|needed\s+to\s+pay)\b"
    r"|\b(?:no|zero|without|never)\b"
    r"|\bfree\s+of\s+(?:cost|charge)\b"
    r")",
    re.IGNORECASE,
)
_PAYMENT_LIST_NEGATION_RE = re.compile(
    r"\b(?:do|does|did|will|can|should|would|must)\s+not\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b"
    r"|\b(?:don't|doesn't|didn't|won't|can't|cannot|never)\s+(?:have\s+to\s+)?(?:charge|ask(?:\s+for)?|collect|require|demand|take|pay)\b"
    r"|\b(?:not|never)\s+(?:charging|asking(?:\s+for)?|collecting|requiring|demanding|taking|paying|required\s+to\s+pay|needed\s+to\s+pay)\b"
    r"|\b(?:no|zero|without)\s+(?:hidden\s+|upfront\s+|any\s+|mandatory\s+)?(?:(?:registration|processing|training|security|document\s+verification|refundable|application|fees?|deposits?|charges?|costs?)\s*(?:,|and|or)\s*)*$",
    re.IGNORECASE,
)
_PAYMENT_SUFFIX_NEGATION_RE = re.compile(
    r"(?:"
    r"\b(?:is|are)?\s*(?:not\s+(?:required|applicable|charged|needed)|waived|free\s+of\s+(?:cost|charge)|none|nil)\b"
    r"|(?:₹|rs\.?|inr)\s*0\b"
    r")",
    re.IGNORECASE,
)
_SALARY_UNIT_FOLLOWUP_RE = re.compile(
    r"^\s*(?:per\s+(?:month|annum|year|week|day)|/\s*(?:month|mo|annum|year|yr)|lpa\b|stipend\b|bonus\b|salary\b|ctc\b|package\b)",
    re.IGNORECASE,
)


def _is_payment_match_negated(text: str, start: int, end: int) -> bool:
    """
    Checks whether a matched payment/fee phrase is negated within its enclosing
    sentence or clause (e.g. 'we do not charge any registration fee',
    'no hidden registration fee', 'never ask for a processing fee',
    'without any fee', 'free of cost').
    """
    sent_start = 0
    for m in _PAYMENT_SENTENCE_BREAK_RE.finditer(text[:start]):
        sent_start = m.end()

    sent_end_match = _PAYMENT_SENTENCE_BREAK_RE.search(text, end)
    sent_end = sent_end_match.start() if sent_end_match else len(text)

    prefix = text[sent_start:start]
    contrast_matches = list(_PAYMENT_CONTRAST_BREAK_RE.finditer(prefix))
    if contrast_matches:
        prefix = prefix[contrast_matches[-1].end():]

    suffix = text[end:sent_end]
    contrast_after = _PAYMENT_CONTRAST_BREAK_RE.search(suffix)
    if contrast_after:
        suffix = suffix[:contrast_after.start()]

    if _PAYMENT_SUFFIX_NEGATION_RE.search(suffix):
        return True

    # Check the local clause after the last comma / em-dash separator.
    clause_parts = _PAYMENT_CLAUSE_SPLIT_RE.split(prefix)
    local_clause = clause_parts[-1] if clause_parts else prefix
    if _PAYMENT_CLAUSE_NEGATION_RE.search(local_clause):
        return True

    # Also catch sentence-level verbs or negated fee lists across commas
    # (e.g. "we do not charge any registration, processing, or training fee").
    if _PAYMENT_LIST_NEGATION_RE.search(prefix):
        return True

    return False


def check_payment_demand(text: str) -> CheckResult:
    """
    CHECK 1 — Payment demand (+50 points)

    Legitimate employers NEVER ask candidates to pay money during the hiring
    process. Detects explicit fee/deposit phrases and payment amounts tied to a
    payment, fee, deposit, or registration context — while ignoring negated
    disclaimers and legitimate salary/stipend/bonus figures.
    """
    fee_phrase_patterns = [
        r"\bregistration\s+fees?\b",
        r"\bprocessing\s+fees?\b",
        r"\bsecurity\s+deposits?\b",
        r"\btraining\s+fees?\b",
        r"\bdocument\s+verification\s+fees?\b",
        r"\brefundable\s+deposits?\b",
        r"\bpay\s+to\s+(?:receive|confirm|get|apply|register|join)\b",
        r"\bpay\b[^.\n]{0,40}\boffer\s+letter\b",
    ]
    amount_context_patterns = [
        r"\b(?:pay|deposit|send|transfer|remit|payable)\b[^.\n]{0,30}?(?:₹|rs\.?|inr)\s*[\d,]+",
        r"(?:₹|rs\.?|inr)\s*[\d,]+[^.\n]{0,25}?\b(?:registration|processing|verification|training|security|refundable|fees?|deposits?|payable|charges?)\b",
        r"\b(?:fees?|deposits?|registration|payable|charges?)\b(?:\s+(?:of|is|amount|worth))?\s*:?\s*(?:₹|rs\.?|inr)\s*[\d,]+",
    ]

    for pattern in fee_phrase_patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if not _is_payment_match_negated(text, match.start(), match.end()):
                return (
                    50,
                    "Payment demand detected: The page asks candidates to pay a fee "
                    "(registration, security deposit, training, or document verification). "
                    "Legitimate employers never charge money to apply or receive an offer letter.",
                )

    for pattern in amount_context_patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if _SALARY_UNIT_FOLLOWUP_RE.search(text[match.end():match.end() + 30]):
                continue
            if not _is_payment_match_negated(text, match.start(), match.end()):
                return (
                    50,
                    "Payment demand detected: The page asks candidates to pay a fee "
                    "(registration, security deposit, training, or document verification). "
                    "Legitimate employers never charge money to apply or receive an offer letter.",
                )

    return None


def check_personal_recruiter_email(emails: list[str]) -> CheckResult:
    """
    CHECK 2 — Personal recruiter email (+20 points)

    Real corporate recruiters use company-domain email addresses (e.g. hr@tcs.com).
    Using a free consumer mailbox (Gmail, Yahoo, Outlook, Hotmail, Proton, etc.) as
    the official recruitment contact is a common red flag because such accounts are
    free to create, anonymous, and cannot be verified against a registered company.
    """
    personal_domains = {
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
    }
    for email in emails:
        try:
            domain = email.strip().lower().split("@", 1)[1]
        except IndexError:
            continue
        if domain in personal_domains:
            return (
                20,
                f"Personal recruiter email detected: '{email}' uses a free consumer "
                "email service instead of a corporate domain. Genuine company recruiters "
                "always contact candidates from their official company email address.",
            )
    return None


def check_guaranteed_selection(text: str) -> CheckResult:
    """
    CHECK 3 — Guaranteed selection (+20 points)

    No honest employer can guarantee a job offer to every applicant without an
    interview — that is simply not how hiring works. Phrases like '100% placement',
    'no interview required', or 'direct selection' are used by scammers to lower
    a candidate's guard and rush them into paying a fee or sharing personal data.
    """
    patterns = [
        r"guaranteed\s+(?:selection|placement|job|offer)",
        r"(?:selection|placement|job|offer)\s+guaranteed?",
        r"100%\s+(?:placement|selection|job\s+guarantee)",
        r"no\s+interview(\s+required)?",
        r"direct\s+selection",
        r"selected\s+without\s+interview",
        r"without\s+any\s+interview",
    ]
    if re.search("|".join(patterns), text, re.IGNORECASE):
        return (
            20,
            "Guaranteed selection claim: The page promises selection, placement, or an "
            "offer letter without any interview. No legitimate company can guarantee "
            "hiring without evaluating the candidate — this is a classic scam tactic.",
        )
    return None


def check_unrealistic_salary(text: str) -> CheckResult:
    """
    CHECK 4 — Unrealistic salary for freshers (+15 points)

    Offering 10+ LPA or ₹50,000+ per month to freshers with 'no experience' or
    'no skills required' is a bait tactic. The inflated salary is designed to
    attract as many candidates as possible before hitting them with fee demands.

    Detection strategy:
      Step A — look for high-salary mentions (10+ LPA, 50k+/month, etc.)
      Step B — look for 'fresher' or 'no experience / no skills' in the same text.
      Both must be present for the check to fire.
    """
    # Step A: high salary markers (e.g., "10+ LPA", "12-18 LPA", "50,000+/month")
    high_salary_patterns = [
        r"\b(?:1[0-9]|[2-9]\d)\s*\+?\s*lpa\b",
        r"\b\d+\s*(?:-|–|to)\s*(?:1[0-9]|[2-9]\d)\s*\+?\s*lpa\b",
        r"(?:₹|rs\.?|inr)?\s*\b(?:[5-9]\d,\d{3}|[1-9]\d{2,},\d{3}|[5-9]\d{4,}|\d{2,3}k)\s*\+?\s*(?:per\s+month|/\s*month|/\s*mo|\bpm\b)",
    ]
    # Step B: fresher / no-skills qualifiers
    fresher_patterns = [
        r"\bfreshers?\b",
        r"no\s+experience(?:\s+required)?",
        r"no\s+skills?\s+required",
        r"experience\s+not\s+required",
        r"0\s*(?:to|-|–)\s*[12]\s+years?",
    ]
    has_high_salary = any(re.search(p, text, re.IGNORECASE) for p in high_salary_patterns)
    has_fresher = any(re.search(p, text, re.IGNORECASE) for p in fresher_patterns)

    if has_high_salary and has_fresher:
        return (
            15,
            "Unrealistic salary for freshers: The posting offers an unusually high salary "
            "(10+ LPA or ₹50,000+/month) while also claiming no experience or skills are needed. "
            "Entry-level roles rarely offer such compensation — this is often bait to attract victims.",
        )
    return None


def check_urgency_pressure(text: str) -> CheckResult:
    """
    CHECK 5 — Urgency / pressure tactics (+10 points)

    Creating a false sense of urgency ('apply within 24 hours', 'limited seats',
    'act now') is a psychological manipulation technique. Scammers use it to stop
    candidates from researching the company or consulting friends before paying a fee.
    """
    patterns = [
        r"immediate\s+joining",
        r"limited\s+seats?",
        r"apply\s+within\s+\d+\s+hours?",
        r"act\s+now",
        r"hurry\b",
        r"last\s+\d+\s+(seats?|positions?|vacancies)",
        r"seats?\s+(are\s+)?filling\s+fast",
        r"closing\s+soon",
    ]
    if re.search("|".join(patterns), text, re.IGNORECASE):
        return (
            10,
            "Urgency / pressure tactics detected: The page uses language like 'limited seats', "
            "'apply within 24 hours', or 'immediate joining' to rush you into a decision. "
            "Scammers use artificial urgency to prevent you from verifying the job's authenticity.",
        )
    return None


def check_sensitive_data_request(text: str) -> CheckResult:
    """
    CHECK 6 — Sensitive personal data request (+25 points)

    Asking for Aadhaar card numbers, PAN card numbers, bank account details, OTP,
    debit/credit card details, or passwords during the job application process is a
    major red flag. Scammers harvest this data for identity theft or financial fraud.
    A legitimate job application never requires OTPs, card details, or passwords.
    """
    patterns = [
        r"\baadhaar\b",
        r"\bpan\s+(card|number|no\.?)\b",
        r"bank\s+account\s+(number|no\.?|details?)",
        r"\botp\b",
        r"card\s+details?",
        r"debit\s+card",
        r"credit\s+card",
        r"\bpassword\b",
        r"cvv\b",
        r"net\s*banking\s+(credentials?|login|id|password)",
    ]
    if re.search("|".join(patterns), text, re.IGNORECASE):
        return (
            25,
            "Sensitive data request detected: The page asks for Aadhaar, PAN, bank account "
            "details, OTP, card details, or passwords. No legitimate employer collects this "
            "information during the application stage — sharing it risks identity theft or fraud.",
        )
    return None


def check_messaging_app_contact(text: str, links: list[str]) -> CheckResult:
    """
    CHECK 7 — Messaging-app as primary contact (+10 points)

    Scammers prefer WhatsApp and Telegram because conversations are encrypted,
    ephemeral, and cannot be easily traced. Legitimate corporate recruiters always
    use official email or phone numbers for initial contact — not personal messaging apps.

    We check both visible page text and the link list (wa.me, t.me, etc.).
    """
    text_patterns = [r"\bwhatsapp\b", r"\btelegram\b"]
    link_patterns = [r"wa\.me", r"t\.me", r"telegram\.me", r"telegram\.org"]

    text_hit = any(re.search(p, text, re.IGNORECASE) for p in text_patterns)
    link_hit = any(re.search(p, lnk, re.IGNORECASE) for lnk in links for p in link_patterns)

    if text_hit or link_hit:
        return (
            10,
            "Messaging app contact: The recruiter uses WhatsApp or Telegram as the primary "
            "contact method. Legitimate employers communicate through official corporate email "
            "or phone lines — instant messaging apps are preferred by scammers because they "
            "are anonymous and conversations cannot be formally traced.",
        )
    return None


def check_suspicious_links(links: list[str], url: str = "") -> CheckResult:
    """
    CHECK 8 — Suspicious links (+10 points)

    Certain generic top-level domains (.xyz, .top, .click, .work, .loan, .icu) are
    overwhelmingly associated with spam and scam sites. URL shorteners (bit.ly, tinyurl,
    etc.) hide the real destination and are frequently used by scammers to prevent users
    from inspecting the actual link. Checks both the page URL itself and all links on it.
    """
    suspicious_tlds = r"\.(xyz|top|click|work|loan|icu|gq|tk|ml|cf|ga|buzz|rest|fun)$"
    shortener_domains = r"(?:^|\.)(bit\.ly|tinyurl\.com|goo\.gl|ow\.ly|rb\.gy|is\.gd|short\.io|tiny\.cc)$"

    candidates = [url, *links] if url else list(links)
    for link in candidates:
        if not link or not link.strip():
            continue
        try:
            parsed = urlparse(link.strip())
            hostname = (parsed.hostname or "").lower()
        except Exception:
            hostname = link.lower()

        if not hostname:
            continue
        if re.search(suspicious_tlds, hostname):
            return (
                10,
                f"Suspicious link detected: '{hostname}' uses a TLD (.xyz, .top, .click, etc.) "
                "commonly associated with scam and spam websites. Legitimate job portals use "
                "well-known domains (.com, .in, .org, etc.).",
            )
        if re.search(shortener_domains, hostname):
            return (
                10,
                f"URL shortener detected: A link on this page uses a URL shortener "
                f"('{hostname}'). Scammers use link shorteners to disguise the true destination. "
                "Always expand shortened links before clicking.",
            )
    return None


# Unified mapping of known companies to all their official domains (used by both Check 9 and Check 11).
COMPANY_OFFICIAL_DOMAINS: dict[str, list[str]] = {
    "TCS": ["tcs.com"],
    "Infosys": ["infosys.com"],
    "Wipro": ["wipro.com"],
    "Google": ["google.com", "google.co.in", "alphabet.com"],
    "Amazon": ["amazon.com", "amazon.jobs", "amazon.in", "a2z.com"],
    "Microsoft": ["microsoft.com"],
    "Accenture": ["accenture.com"],
    "Cognizant": ["cognizant.com", "ctsh.com"],
    "Capgemini": ["capgemini.com"],
    "IBM": ["ibm.com"],
    "HCLTech": ["hcltech.com"],
}

# Legitimate job boards and ATS platforms that legitimately host third-party company
# postings and company-named subdomains (e.g. tcs.myworkdayjobs.com).
LEGITIMATE_JOB_PLATFORMS: set[str] = {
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
}

# Common multi-part public suffixes so registered-domain extraction preserves
# the actual organization label (e.g. careers.tcs-hiring.co.in -> tcs-hiring.co.in).
_MULTI_PART_PUBLIC_SUFFIXES: set[str] = {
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
}

# Set of all official domains for quick O(1) lookup.
_ALL_OFFICIAL_DOMAINS: set[str] = {
    domain.lower()
    for domains in COMPANY_OFFICIAL_DOMAINS.values()
    for domain in domains
}

# Regex for extracting unlinked domains from visible_text (e.g. "Apply at tcs-hiring.in").
_TEXT_DOMAIN_RE = re.compile(
    r"\b(?:https?://)?(?:[a-zA-Z0-9-]+\.)+"
    r"(?:com|in|org|net|xyz|top|click|work|loan|icu|jobs|co\.in|co\.uk|info|biz|io|me|online|site|club|tech)\b",
    re.IGNORECASE,
)
_TEXT_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")


def _host_matches_official(hostname: str, official_domains: list[str] | set[str]) -> bool:
    """Return True if hostname equals an official domain or is a subdomain of one."""
    if not hostname:
        return False
    return any(hostname == od or hostname.endswith(f".{od}") for od in official_domains)


def check_domain_email_mismatch(text: str, url: str, emails: list[str]) -> CheckResult:
    """
    CHECK 9 — Domain / email mismatch (+15 points)

    Scammers frequently impersonate well-known companies (TCS, Infosys, Google, etc.)
    to gain trust. This check looks for any mention of a known company name in the page
    text. If a known company is mentioned and a page URL or email is present, but neither
    belongs to that company's real official domain (exact match or subdomain), the job
    posting is flagged for suspected impersonation. Pages hosted on legitimate job
    boards or ATS platforms are excluded.
    """
    text_lower = text.lower()
    url_host = (urlparse(url.strip()).hostname or "").lower()

    # Do not flag legitimate job boards / ATS platforms hosting company postings.
    if _host_matches_official(url_host, LEGITIMATE_JOB_PLATFORMS):
        return None

    email_domains = [
        email.strip().lower().split("@", 1)[1]
        for email in emails
        if "@" in email
    ]

    # Need at least a page hostname or recruiter email to evaluate a domain mismatch.
    if not url_host and not email_domains:
        return None

    for company, official_domains in COMPANY_OFFICIAL_DOMAINS.items():
        # Is the company name mentioned in the visible text?
        if not re.search(rf"\b{re.escape(company.lower())}\b", text_lower):
            continue

        # Does the page URL belong to an official domain?
        url_on_official = _host_matches_official(url_host, official_domains)

        # Does at least one email come from an official domain?
        email_on_official = any(
            _host_matches_official(domain, official_domains) for domain in email_domains
        )

        if not url_on_official and not email_on_official:
            return (
                15,
                f"Company impersonation suspected: The page mentions '{company}' but "
                f"neither the page URL ('{url}') nor any recruiter email belongs to "
                f"{company}'s official domain(s) ({', '.join(official_domains)}). "
                "Scammers routinely use big company names to look credible while operating "
                "from unrelated domains or free email accounts.",
            )
    return None


def check_no_https(url: str) -> CheckResult:
    """
    CHECK 10 — No HTTPS (+5 points)

    HTTPS encrypts traffic between the browser and the server. Any job posting page
    served over plain HTTP (not HTTPS) is unusual — legitimate job portals and corporate
    websites enforce HTTPS. Localhost/127.0.0.1 URLs are excluded so local test pages
    do not trigger this check.
    """
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()

    if scheme == "http" and hostname not in {"localhost", "127.0.0.1", "::1"}:
        return (
            5,
            "No HTTPS: The page is served over plain HTTP instead of HTTPS. While not "
            "conclusive on its own, legitimate job portals always use HTTPS to "
            "protect your data. Combined with other signals, this increases risk.",
        )
    return None


def levenshtein_distance(s1: str, s2: str) -> int:
    """
    Computes the Levenshtein (edit) distance between two strings `s1` and `s2`
    using dynamic programming (implemented from scratch with no dependencies).

    Edit distance is the minimum number of single-character edits required to
    transform `s1` into `s2` using three operations:
      1. Insertion    (e.g. "infosys" -> "infosyss", cost 1)
      2. Deletion     (e.g. "gooogle" -> "google",   cost 1)
      3. Substitution (e.g. "wipro"   -> "wipr0",    cost 1)

    Uses two 1D rows (`previous_row` and `current_row`) instead of a full 2D
    DP matrix to keep memory at O(len(s2)) while remaining easy to trace.
    """
    if len(s1) < len(s2):
        # Swap so s2 is the shorter string to minimize row memory.
        s1, s2 = s2, s1

    if not s2:
        return len(s1)

    # Base case: transforming "" into prefixes of s2 takes 0, 1, 2, ... insertions.
    previous_row = list(range(len(s2) + 1))

    for i, char1 in enumerate(s1, start=1):
        # Base case for column 0: deleting all i characters from s1[:i].
        current_row = [i]
        for j, char2 in enumerate(s2, start=1):
            insert_cost = current_row[j - 1] + 1
            delete_cost = previous_row[j] + 1
            replace_cost = previous_row[j - 1] + (0 if char1 == char2 else 1)
            current_row.append(min(insert_cost, delete_cost, replace_cost))
        previous_row = current_row

    return previous_row[-1]


def normalize_homoglyphs(text: str) -> str:
    """
    Replaces common visual character swaps used in typosquatting domains:
      - '0' -> 'o'  (e.g. g00gle -> google, wipr0 -> wipro)
      - '1' -> 'l'  (e.g. hc1tech -> hcltech)
      - 'rn' -> 'm' (e.g. arnazon -> amazon, rnicrosoft -> microsoft)
    """
    return text.lower().replace("0", "o").replace("1", "l").replace("rn", "m")


def extract_registered_domain(hostname: str) -> str:
    """
    Extracts the registered (registrable) domain from a hostname, stripping
    subdomains (e.g. 'careers.google.com' -> 'google.com').

    Handles common two-part public suffixes such as '.co.in' and '.co.uk'
    so 'jobs.tcs-hiring.co.in' becomes 'tcs-hiring.co.in'.
    Returns '' for empty inputs, localhost, or raw IP addresses.
    """
    cleaned = hostname.strip().rstrip(".").lower()
    if not cleaned or cleaned == "localhost" or "." not in cleaned:
        return ""
    if re.fullmatch(r"[\d.]+", cleaned) or ":" in cleaned:
        return ""

    parts = [part for part in cleaned.split(".") if part]
    if len(parts) < 2:
        return ""

    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _extract_host_from_target(target: str) -> str:
    """Safely extracts a lowercase hostname from a URL, bare domain, or mailto link."""
    cleaned = target.strip()
    if not cleaned:
        return ""
    lowered = cleaned.lower()
    if lowered.startswith(("javascript:", "tel:", "#")):
        return ""
    if lowered.startswith("mailto:"):
        addr = cleaned[7:].split("?", 1)[0]
        if "@" in addr:
            return addr.rsplit("@", 1)[1].strip().lower()
        return ""

    # Prepend a scheme when missing so urlparse populates .hostname.
    to_parse = cleaned if "://" in cleaned or cleaned.startswith("//") else f"http://{cleaned}"
    try:
        return (urlparse(to_parse).hostname or "").lower()
    except Exception:
        return ""


def check_lookalike_domain(
    url: str,
    emails: list[str],
    links: list[str],
    visible_text: str,
) -> CheckResult:
    """
    CHECK 11 — Company impersonation / lookalike domain (+30 points per company)

    Extracts the registered domain from the page URL, recruiter emails, links,
    and domain/email references in visible_text. Official domains and their
    subdomains (e.g. google.com, careers.google.com, amazon.jobs) are never
    flagged. Non-official domains are flagged if they:
      1. Contain a known company name (e.g. google-careers-india.xyz, tcs-hiring.in),
      2. Have small Levenshtein edit distance (<= 2) from an official domain name
         (e.g. g00gle.com, infosyss.com, wipr0.com), or
      3. Use common character swaps ('0'->'o', '1'->'l', 'rn'->'m') to mimic a brand
         (e.g. g00gle-careers.xyz, arnazon-jobs.com).

    Capped at one flag (+30 points) per imitated company.
    """
    # Collect unique (full_hostname, registered_domain) pairs across all inputs.
    candidates: list[tuple[str, str]] = []
    seen_hosts: set[str] = set()

    def add_host(host: str) -> None:
        if not host or host in seen_hosts:
            return
        reg = extract_registered_domain(host)
        if not reg:
            return
        seen_hosts.add(host)
        candidates.append((host, reg))

    add_host(_extract_host_from_target(url))
    for email in emails:
        if "@" in email:
            add_host(email.strip().rsplit("@", 1)[1].lower())
    for link in links:
        add_host(_extract_host_from_target(link))
    if visible_text:
        for email_domain in _TEXT_EMAIL_RE.findall(visible_text):
            add_host(email_domain.lower())
        for domain_token in _TEXT_DOMAIN_RE.findall(visible_text):
            add_host(_extract_host_from_target(domain_token))

    # Map company -> (suspicious_domain, official_domain_example) for 1 flag/company.
    flagged_by_company: dict[str, tuple[str, str]] = {}

    for full_host, reg_domain in candidates:
        # Never flag official domains or any of their subdomains.
        if reg_domain in _ALL_OFFICIAL_DOMAINS:
            continue

        is_legit_platform = reg_domain in LEGITIMATE_JOB_PLATFORMS
        domain_name = reg_domain.split(".")[0]
        normalized_name = normalize_homoglyphs(domain_name)

        # Subdomain labels before the registered domain (e.g. ['google', 'com'] in google.com.evil.xyz).
        reg_label_count = len(reg_domain.split("."))
        host_parts = full_host.split(".")
        subdomain_labels = host_parts[:-reg_label_count] if len(host_parts) > reg_label_count else []

        for company, official_domains in COMPANY_OFFICIAL_DOMAINS.items():
            if company in flagged_by_company:
                continue

            company_key = company.lower()

            # 1. Company name contained in domain name (raw or after homoglyph swap).
            # Do not treat a company name in a subdomain label on legitimate ATS/job
            # platforms (e.g. tcs.myworkdayjobs.com) as a lookalike.
            contains_subdomain_brand = not is_legit_platform and any(
                lbl == company_key or normalize_homoglyphs(lbl) == company_key
                for lbl in subdomain_labels
            )
            contains_brand = (
                company_key in domain_name
                or company_key in normalized_name
                or contains_subdomain_brand
            )

            # 2. Small Levenshtein edit distance (<= 2) for brand names > 3 chars.
            # Short names (<= 3 chars, e.g. tcs, ibm) use exact/contains matching only
            # to avoid flagging unrelated domains such as iim.ac.in or ics.org.
            near_typosquat = False
            if len(company_key) > 3 and len(domain_name) >= 3:
                if (
                    levenshtein_distance(domain_name, company_key) <= 2
                    or levenshtein_distance(normalized_name, company_key) <= 2
                ):
                    near_typosquat = True

            if contains_brand or near_typosquat:
                flagged_by_company[company] = (reg_domain, official_domains[0])

    if not flagged_by_company:
        return None

    total_points = 30 * len(flagged_by_company)
    if len(flagged_by_company) == 1:
        company, (sus_domain, official_example) = next(iter(flagged_by_company.items()))
        reason = (
            f"Lookalike domain detected: '{sus_domain}' appears to imitate {company} "
            f"(official domain: {official_example}). Scammers register lookalike domains "
            f"to deceive candidates into thinking a fake portal belongs to {company}."
        )
    else:
        details = "; ".join(
            f"'{sus_domain}' imitates {company} (official: {official_example})"
            for company, (sus_domain, official_example) in flagged_by_company.items()
        )
        reason = (
            f"Lookalike domains detected: {details}. Scammers register lookalike domains "
            "to impersonate well-known employers."
        )

    return (total_points, reason)


# ---------------------------------------------------------------------------
# Score aggregation and level mapping
# ---------------------------------------------------------------------------


def compute_level(score: int) -> str:
    """
    Maps a numeric score (0–100) to a human-readable risk level string.

    Thresholds:
      0–30  → Low Risk
      31–60 → Medium Risk
      61–100→ High Risk
    """
    if score <= 30:
        return "Low Risk"
    if score <= 60:
        return "Medium Risk"
    return "High Risk"


def analyze(data: PageData) -> AnalysisResult:
    """
    Runs all checks against the supplied page data and assembles the final result.

    Each check is called in order. If a check detects its signal it returns a
    (points, reason) tuple; otherwise it returns None. Points are accumulated
    and capped at 100 before the level is computed.
    """
    # Combine title and visible_text for single-pass text checks.
    combined_text = f"{data.title} {data.visible_text}"

    # Run every check. Order does not affect the score but determines the
    # order in which reasons appear in the response.
    raw_checks: list[CheckResult] = [
        check_payment_demand(combined_text),
        check_personal_recruiter_email(data.emails),
        check_guaranteed_selection(combined_text),
        check_unrealistic_salary(combined_text),
        check_urgency_pressure(combined_text),
        check_sensitive_data_request(combined_text),
        check_messaging_app_contact(combined_text, data.links),
        check_suspicious_links(data.links, data.url),
        check_domain_email_mismatch(combined_text, data.url, data.emails),
        check_no_https(data.url),
        check_lookalike_domain(data.url, data.emails, data.links, data.visible_text),
    ]

    fired: list[tuple[int, str]] = [r for r in raw_checks if r is not None]

    total_score = min(100, sum(pts for pts, _ in fired))
    level = compute_level(total_score)
    reasons = [reason for _, reason in fired]

    # Always include a note that a low score is not a guarantee of authenticity.
    if not reasons:
        reasons = [
            "No common scam indicators found. This does not guarantee the job is genuine."
        ]
    elif level == "Low Risk":
        reasons.append(
            "Note: A low risk score only reflects automated rule checks and does not guarantee the job is genuine."
        )

    return AnalysisResult(
        score=total_score,
        level=level,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------


@app.get("/health", summary="Health check")
def health() -> dict[str, str]:
    """
    Returns {"status": "ok"} to confirm the backend is running.
    The Chrome extension can use this to verify the server before showing a
    'Backend Not Running' error to the user.
    """
    return {"status": "ok"}


@app.post(
    "/analyze",
    response_model=AnalysisResult,
    summary="Analyze a page for scam indicators",
    response_description="Scam risk score, level, and human-readable reasons",
)
def analyze_page(data: PageData) -> AnalysisResult:
    """
    Accepts extracted page data from the ScamHire AI Chrome extension and
    returns a scam risk assessment.

    All fields in the request body have safe defaults, so a missing or partial
    payload never causes a 500 error — it simply results in fewer checks firing.
    """
    return analyze(data)


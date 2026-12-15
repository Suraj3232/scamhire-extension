# ScamHire AI — Optional Backend

> **Note:** As of extension **v1.1.0**, the **ScamHire AI** Chrome/Edge extension runs **fully standalone and offline** using [`extension/detector.js`](../extension/detector.js) and no longer calls this backend or `localhost:8000`.
>
> This FastAPI backend is **optional** and intentionally kept in sync with the extension's rule engine for standalone API testing and future server-side features (such as domain age / WHOIS checks, live threat-intelligence feeds, and NLP/ML classifiers).

FastAPI service that accepts extracted job-posting data via `POST /analyze`, evaluates 11 rule-based scam indicators, and returns a risk score (`0–100`), a risk level (`Low Risk`, `Medium Risk`, `High Risk`), and clear reasons explaining each flag.

---

## 1. Setup & Run (Optional)

Open a terminal in the `backend` folder and install dependencies:

```bash
cd backend
pip install -r requirements.txt
```

Start the FastAPI server on port `8000`:

```bash
uvicorn main:app --reload --port 8000
```

---

## 2. Verify the Backend Works

- Open **http://localhost:8000/docs** in your browser to view the interactive Swagger API docs and test `POST /analyze` directly.
- Open **http://localhost:8000/health** — it should return:

```json
{"status": "ok"}
```

---

## 3. Serve the Test Pages

To test the standalone extension (no backend required) or inspect sample pages locally, serve `/test-pages` on port `5500`:

```bash
cd test-pages
python -m http.server 5500
```

Then open either page in Chrome/Edge and click **Scan Current Page** in the **ScamHire AI** extension popup:

- **Scam test page (expected: High Risk, score 100):** http://localhost:5500/scam-job.html
- **Safe test page (expected: Low Risk, score 0):** http://localhost:5500/safe-job.html

---

## 4. API Reference

### `GET /health`
Returns `{"status": "ok"}`.

### `POST /analyze`
**Request JSON:**
```json
{
  "title": "string",
  "url": "string",
  "visible_text": "string (max 5000 chars)",
  "emails": ["string"],
  "links": ["string"]
}
```

**Response JSON:**
```json
{
  "score": 85,
  "level": "High Risk",
  "reasons": [
    "Payment demand detected: ..."
  ]
}
```

**Risk Level Thresholds:**
- `0–30`: **Low Risk**
- `31–60`: **Medium Risk**
- `61–100`: **High Risk** *(total score is capped at 100)*

---

## 5. Scam Detection Checks

| # | Check | Points | What It Detects & Why It Matters |
|---|-------|--------|----------------------------------|
| 1 | **Payment demand** | `+50` | Flags registration fees, processing fees, security/refundable deposits, training fees, document verification fees, or currency amounts tied to a payment/fee/deposit/registration context (`pay ₹999`, `fee of ₹500`, `deposit ₹2,000`, `send ₹499 to confirm`). Ignores clause-level negated disclaimers (`we do not charge any registration fee`, `no hidden registration fee`, `never ask for a processing fee`, `without any fee`, `free of cost`) and bare compensation figures (`₹50,000 per month`, `₹12,00,000 per annum`, `₹25,000 bonus`, `stipend of ₹10,000`). |
| 2 | **Personal recruiter email** | `+20` | Flags free consumer email providers (`gmail.com`, `yahoo.com`, `outlook.com`, `hotmail.com`, `rediffmail.com`, `yahoo.in`, `ymail.com`, `proton.me`, `protonmail.com`, `icloud.com`, `live.com`, `zoho.com`, `aol.com`, `gmx.com`). |
| 3 | **Guaranteed selection** | `+20` | Flags claims like `guaranteed selection`, `100% placement`, `no interview`, or `direct selection`. |
| 4 | **Unrealistic salary** | `+15` | Flags high pay (`10+ LPA` or `50,000+/month`) paired with `fresher`, `no experience`, or `no skills required`. |
| 5 | **Urgency / pressure** | `+10` | Flags `immediate joining`, `limited seats`, `apply within 24 hours`, and `act now`. |
| 6 | **Sensitive data request** | `+25` | Flags requests for Aadhaar, PAN, bank account numbers, OTPs, card details, or passwords in the page text. |
| 7 | **Messaging-app contact** | `+10` | Flags WhatsApp or Telegram (`wa.me`, `t.me`, or text mentions) used as the main recruitment channel. |
| 8 | **Suspicious links** | `+10` | Flags high-abuse TLDs (`.xyz`, `.top`, `.click`, `.work`, `.loan`, `.icu`, etc.) and URL shorteners (`bit.ly`, `tinyurl.com`, `goo.gl`, etc.; `t.co` is excluded). |
| 9 | **Domain / email mismatch** | `+15` | Flags pages mentioning well-known brands (TCS, Infosys, Wipro, Google, Amazon, Microsoft, Accenture, Cognizant, Capgemini, IBM, HCLTech) when neither the page URL nor recruiter email belongs to that company's unified official domains (including `google.co.in`, `alphabet.com`, `ctsh.com`, `a2z.com`). Excludes allowlisted job boards and ATS platforms (`linkedin.com`, `naukri.com`, `indeed.com`, `internshala.com`, `glassdoor.com`, `foundit.in`, `myworkdayjobs.com`, `greenhouse.io`, `lever.co`, `ashbyhq.com`, `smartrecruiters.com`, `icims.com`, `taleo.net`). |
| 10 | **No HTTPS** | `+5` | Flags pages served over unencrypted `http://` (excluding `localhost`, `127.0.0.1`, `::1`). |
| 11 | **Lookalike domain (typosquatting)** | `+30` *(per company)* | Inspects the registered domain of the page URL, emails, links, and text domains against the unified 11-company official domain list. Never flags official domains/subdomains (`careers.google.com`, `google.co.in`, `ctsh.com`, `a2z.com`), and does not treat company-named subdomains on allowlisted ATS/job platforms (`tcs.myworkdayjobs.com`) as lookalikes. Uses exact/contains matching for short brands (`tcs`, `ibm`) and Levenshtein distance `<= 2` + homoglyph swaps (`0→o`, `1→l`, `rn→m`) for longer brand names. Capped at one flag per company. |

---

## 6. Running Automated Tests

From the `backend` folder:

```bash
python -m pytest
```

*(or `pytest test_main.py -v`)*

---

## 7. Limitations

- **Rule-based heuristics:** Uses deterministic keyword, domain, and regex rules rather than live domain reputation databases, WHOIS domain-age lookups, or machine learning classifiers. Scammers who rephrase wording or omit obvious keywords may evade detection.
- **Possible false positives:** Legitimate third-party recruiters, campus coordinators, or startups using free email accounts, URL shorteners, or plain HTTP links may trigger warnings even when a job is real.
- **Not a guarantee:** A **Low Risk** score (`0–30`) means no common heuristic red flags were matched — it **does not guarantee** that a job posting or employer is genuine. Always verify offers on the company's official careers page and never pay money to get a job.

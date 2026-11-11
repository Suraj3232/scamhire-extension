# ScamHire AI — Backend

FastAPI backend for the **ScamHire AI** Chrome extension. It receives extracted job-posting data from the active browser tab via `POST /analyze`, evaluates 11 rule-based scam indicators, and returns a risk score (`0–100`), a risk level (`Low Risk`, `Medium Risk`, `High Risk`), and clear reasons explaining each flag.

---

## 1. Setup & Run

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

In a second terminal, serve the `/test-pages` directory on port `5500`:

```bash
cd test-pages
python -m http.server 5500
```

Then open either page in Chrome and click **Scan Current Page** in the **ScamHire AI** extension popup:

- **Scam test page (expected: High Risk):** http://localhost:5500/scam-job.html
- **Safe test page (expected: Low Risk):** http://localhost:5500/safe-job.html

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
| 1 | **Payment demand** | `+50` | Flags registration fees, processing fees, security/refundable deposits, training fees, document verification fees, or payment amounts (e.g., `₹999`, `Pay Rs ...`). Legitimate employers never charge applicants money for a job or offer letter. |
| 2 | **Personal recruiter email** | `+20` | Flags free email providers (`gmail.com`, `yahoo.com`, `outlook.com`, `hotmail.com`, `rediffmail.com`). Real companies recruit from verified corporate domains; free mailboxes are easy to forge anonymously. |
| 3 | **Guaranteed selection** | `+20` | Flags claims like `guaranteed selection`, `100% placement`, `no interview`, or `direct selection`. Genuine employers evaluate candidates before hiring; guaranteed offers are used to lure victims into paying fees. |
| 4 | **Unrealistic salary** | `+15` | Flags high pay (`10+ LPA` or `50,000+/month`) paired with `fresher`, `no experience`, or `no skills required`. Inflated pay for zero qualifications is classic bait. |
| 5 | **Urgency / pressure** | `+10` | Flags `immediate joining`, `limited seats`, `apply within 24 hours`, and `act now`. Artificial urgency pressures applicants into acting before verifying the employer. |
| 6 | **Sensitive data request** | `+25` | Flags requests for Aadhaar, PAN, bank account numbers, OTPs, card details, or passwords in the page text. Collecting financial or KYC secrets during application risks identity theft and fraud. |
| 7 | **Messaging-app contact** | `+10` | Flags WhatsApp or Telegram (`wa.me`, `t.me`, or text mentions) used as the main recruitment channel. Scammers prefer informal chat apps to avoid corporate accountability and audit trails. |
| 8 | **Suspicious links** | `+10` | Flags high-abuse TLDs (`.xyz`, `.top`, `.click`, `.work`, `.loan`, `.icu`, etc.) and URL shorteners (`bit.ly`, `tinyurl.com`, etc.) that conceal final destinations. |
| 9 | **Domain / email mismatch** | `+15` | Flags pages mentioning well-known brands (TCS, Infosys, Wipro, Google, Amazon, Microsoft, Accenture, Cognizant, Capgemini, IBM, HCLTech) when neither the page URL nor recruiter email belongs to that company's official domain. |
| 10 | **No HTTPS** | `+5` | Flags pages served over unencrypted `http://` (excluding `localhost` / `127.0.0.1`). Unencrypted job portals increase exposure when sharing personal data. |
| 11 | **Lookalike domain (typosquatting)** | `+30` *(per company)* | Inspects the registered domain of the page URL, emails, links, and text domains against 11 known employers (TCS, Infosys, Wipro, Google, Amazon, Microsoft, Accenture, Cognizant, Capgemini, IBM, HCLTech). Never flags official domains/subdomains (e.g., `careers.google.com`), but flags non-official domains containing a brand name (`tcs-hiring.in`), within Levenshtein edit distance `<= 2` (`infosyss.com`, `wipr0.com`), or using character swaps `0→o`, `1→l`, `rn→m` (`g00gle-careers.xyz`). Capped at one flag per company. |

---

## 6. Running Automated Tests

From the `backend` folder:

```bash
pytest test_main.py -v
```

---

## 7. Limitations

- **Rule-based heuristics:** This backend uses deterministic keyword, domain, and regex rules rather than live domain reputation databases or machine learning classifiers. Scammers who rephrase wording or omit obvious keywords may evade detection.
- **Possible false positives:** Legitimate third-party recruiters, campus coordinators, or startups using free email accounts, URL shorteners, or plain HTTP links may trigger warnings even when a job is real.
- **Not a guarantee:** A **Low Risk** score (`0–30`) means no common heuristic red flags were matched — it **does not guarantee** that a job posting or employer is genuine. Always verify offers on the company's official careers page and never pay money to get a job.


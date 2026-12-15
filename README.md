# ScamHire AI

**ScamHire AI** is a standalone Chrome/Edge (Manifest V3) browser extension that scans the active job posting or recruitment email **100% offline**—with no local server, no `localhost`, and no external network requests.

When you click **Scan Current Page**, the extension extracts visible page text, email addresses, and links directly inside the browser and evaluates 11 deterministic scam-detection heuristics in [`extension/detector.js`](extension/detector.js), returning a `0–100` risk score, a risk level (`Low Risk`, `Medium Risk`, `High Risk`), and clear explanations.

---

## Project Structure

```text
scamhire/
├── extension/              # Standalone offline MV3 browser extension
│   ├── manifest.json       # MV3 config (v1.1.0, activeTab + scripting, zero host_permissions)
│   ├── detector.js         # Offline 11-check scam detection engine
│   ├── extractor.js        # On-demand DOM extractor (with Gmail/Outlook [role="main"] support)
│   ├── popup.html          # Extension popup UI
│   ├── popup.css           # Popup styles
│   ├── popup.js            # Popup controller
│   ├── icons/              # Extension icons (16, 48, 128 px)
│   └── tests/              # Node built-in test suite (no npm dependencies)
├── test-pages/             # Sample HTML pages for manual & automated verification
│   ├── scam-job.html       # Simulated scam posting (expected: High Risk)
│   └── safe-job.html       # Simulated legitimate posting (expected: Low Risk)
└── backend/                # Optional FastAPI reference backend (kept for future features)
```

---

## Using & Testing the Extension (No Backend Required)

1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. *(Optional for `file://` URLs)* Toggle **Allow access to file URLs** on the ScamHire AI card if opening `test-pages/*.html` directly from disk, or serve `test-pages/` over static HTTP:
   ```bash
   cd test-pages
   python -m http.server 5500
   ```
4. Open `http://localhost:5500/scam-job.html` and `http://localhost:5500/safe-job.html` (with the backend **turned off**), click the ScamHire AI icon, and click **Scan Current Page**.

---

## Running Automated Tests

### Extension (Node.js built-in test runner, zero dependencies)

```bash
node --test extension/tests
```

### Backend (Python / pytest)

```bash
cd backend
python -m pytest
```

---

## Optional Backend (`/backend`)

The extension is **completely standalone** and no longer depends on `http://localhost:8000`. The FastAPI backend in `backend/` is kept in sync with the JS detection engine as an optional reference service and foundation for future server-side capabilities (such as domain age / WHOIS lookups, threat-intelligence reputation APIs, and NLP/ML classification). See [`backend/README.md`](backend/README.md) for details.

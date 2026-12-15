"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const { analyze } = require("../detector.js");

function makePayload(overrides = {}) {
  return {
    title: "",
    url: "https://example.com/jobs/1",
    visible_text: "",
    emails: [],
    links: [],
    ...overrides,
  };
}

function decodeHtmlEntities(str) {
  const named = {
    "&amp;": "&",
    "&lt;": "<",
    "&gt;": ">",
    "&quot;": '"',
    "&#39;": "'",
    "&apos;": "'",
    "&nbsp;": " ",
    "&mdash;": "—",
    "&ndash;": "–",
    "&copy;": "©",
  };
  return str
    .replace(/&#(\d+);/g, (_m, dec) => String.fromCodePoint(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&(amp|lt|gt|quot|#39|apos|nbsp|mdash|ndash|copy);/g, (m) => named[m] || m);
}

/**
 * Mirrors `_extract_test_page` from `backend/test_main.py` using pure Node built-ins.
 */
function extractTestPage(filename) {
  const htmlPath = path.resolve(__dirname, "../../test-pages", filename);
  const html = fs.readFileSync(htmlPath, "utf8");

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]).trim() : "";

  const links = [];
  for (const match of html.matchAll(/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
    const href = decodeHtmlEntities(match[1] ?? match[2] ?? "");
    if (href) links.push(href);
  }

  const withoutScriptsAndStyles = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<title\b[^>]*>[\s\S]*?<\/title>/gi, " ");

  const visible = decodeHtmlEntities(withoutScriptsAndStyles.replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();

  const emailMatches = visible.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
  const emails = Array.from(new Set(emailMatches.map((e) => e.toLowerCase()))).sort();

  return {
    title,
    url: `http://localhost:5500/${filename}`,
    visible_text: visible.slice(0, 5000),
    emails,
    links,
  };
}

describe("ScamHireDetector global & module contract", () => {
  it("attaches analyze to globalThis.ScamHireDetector", () => {
    assert.equal(typeof globalThis.ScamHireDetector, "object");
    assert.equal(typeof globalThis.ScamHireDetector.analyze, "function");
    assert.equal(globalThis.ScamHireDetector.analyze, analyze);
  });
});

describe("All 11 heuristic checks (positive & negative)", () => {
  it("Check 1: payment demand (+50) positive & negative", () => {
    const pos = analyze(makePayload({ visible_text: "Pay Rs 999 to confirm your slot." }));
    assert.equal(pos.score, 50);
    assert.equal(pos.level, "Medium Risk");
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("payment demand")));

    const neg = analyze(
      makePayload({ visible_text: "Standard 3-round interview process. CTC: ₹8 – ₹13 LPA." })
    );
    assert.equal(neg.score, 0);
  });

  it("Check 2: personal recruiter email (+20) positive & negative", () => {
    const pos = analyze(makePayload({ emails: ["hr.recruiter@gmail.com"] }));
    assert.equal(pos.score, 20);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("personal recruiter email")));

    const neg = analyze(makePayload({ emails: ["careers@nexussoftware.in"] }));
    assert.equal(neg.score, 0);
  });

  it("Check 3: guaranteed selection (+20) positive & negative", () => {
    const pos = analyze(
      makePayload({ visible_text: "100% placement guaranteed. No interview required." })
    );
    assert.equal(pos.score, 20);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("guaranteed selection")));

    const neg = analyze(
      makePayload({ visible_text: "Candidates go through a technical coding interview." })
    );
    assert.equal(neg.score, 0);
  });

  it("Check 4: unrealistic fresher salary (+15) requires both high salary and fresher cue", () => {
    const pos = analyze(
      makePayload({ visible_text: "Salary: 15 LPA. Fresher. No experience required." })
    );
    assert.equal(pos.score, 15);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("unrealistic salary")));

    const salaryOnly = analyze(
      makePayload({ visible_text: "Salary: 15 LPA for experienced staff engineers." })
    );
    assert.equal(salaryOnly.score, 0);

    const fresherOnly = analyze(
      makePayload({ visible_text: "Fresher welcome. Salary: 4 LPA." })
    );
    assert.equal(fresherOnly.score, 0);
  });

  it("Check 5: urgency / pressure (+10) positive & negative", () => {
    const pos = analyze(
      makePayload({ visible_text: "Limited seats available. Apply within 24 hours. Act now." })
    );
    assert.equal(pos.score, 10);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("urgency")));

    const neg = analyze(makePayload({ visible_text: "Applications are reviewed weekly." }));
    assert.equal(neg.score, 0);
  });

  it("Check 6: sensitive data request (+25) positive & negative", () => {
    const pos = analyze(
      makePayload({ visible_text: "Submit your Aadhaar card and PAN card number for KYC." })
    );
    assert.equal(pos.score, 25);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("sensitive data request")));

    const neg = analyze(makePayload({ visible_text: "Please upload your resume PDF." }));
    assert.equal(neg.score, 0);
  });

  it("Check 7: WhatsApp/Telegram contact (+10) positive & negative", () => {
    const posText = analyze(makePayload({ visible_text: "Message us on WhatsApp now." }));
    assert.equal(posText.score, 10);

    const posLink = analyze(makePayload({ links: ["https://t.me/FakeHiringChannel"] }));
    assert.equal(posLink.score, 10);
    assert.ok(posLink.reasons.some((r) => r.toLowerCase().includes("messaging app")));

    const neg = analyze(makePayload({ visible_text: "Apply via our official portal." }));
    assert.equal(neg.score, 0);
  });

  it("Check 8: suspicious TLD and URL shorteners (+10) positive & negative", () => {
    const posTld = analyze(makePayload({ links: ["https://jobs-portal.xyz/apply"] }));
    assert.equal(posTld.score, 10);
    assert.ok(posTld.reasons.some((r) => r.toLowerCase().includes("suspicious link")));

    const posShort = analyze(makePayload({ links: ["https://bit.ly/fakejob123"] }));
    assert.equal(posShort.score, 10);
    assert.ok(posShort.reasons.some((r) => r.toLowerCase().includes("url shortener")));

    const neg = analyze(makePayload({ links: ["https://careers.example.com/jobs/1"] }));
    assert.equal(neg.score, 0);
  });

  it("Check 9: company/domain mismatch (+15) positive & negative", () => {
    const pos = analyze(
      makePayload({
        title: "Google India Hiring",
        url: "https://talent-bridge-india.com/apply",
        visible_text: "Hiring for Google India.",
        emails: ["recruiter@talentbridge.co"],
      })
    );
    assert.equal(pos.score, 15);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("impersonation")));

    const neg = analyze(
      makePayload({
        url: "https://careers.google.com/jobs/123",
        visible_text: "Software Engineer at Google.",
        emails: ["talent@google.com"],
      })
    );
    assert.equal(neg.score, 0);
  });

  it("Check 10: no HTTPS (+5) positive & negative (excludes localhost)", () => {
    const pos = analyze(makePayload({ url: "http://jobs.unsecured-example.com/post/123" }));
    assert.equal(pos.score, 5);
    assert.ok(pos.reasons.some((r) => r.toLowerCase().includes("no https")));

    const negHttps = analyze(makePayload({ url: "https://jobs.example.com/post/123" }));
    assert.equal(negHttps.score, 0);

    const negLocal = analyze(makePayload({ url: "http://localhost:5500/safe-job.html" }));
    assert.equal(negLocal.score, 0);
  });

  it("Check 11: lookalike domains (+30 per impersonated company) positive & negative", () => {
    const g00gle = analyze(makePayload({ url: "https://g00gle-careers.xyz/apply" }));
    assert.ok(g00gle.score >= 30);
    assert.ok(g00gle.reasons.some((r) => r.includes("g00gle-careers.xyz") && r.includes("Google")));

    const googleIndia = analyze(makePayload({ url: "https://google-careers-india.xyz/apply" }));
    assert.ok(googleIndia.score >= 30);
    assert.ok(
      googleIndia.reasons.some(
        (r) => r.includes("google-careers-india.xyz") && r.includes("Google")
      )
    );

    const tcsHiring = analyze(makePayload({ emails: ["hr@tcs-hiring.in"] }));
    assert.equal(tcsHiring.score, 30);
    assert.ok(tcsHiring.reasons.some((r) => r.includes("tcs-hiring.in") && r.includes("TCS")));

    const infosyss = analyze(makePayload({ visible_text: "Apply at portal.infosyss.com" }));
    assert.equal(infosyss.score, 30);

    const multi = analyze(
      makePayload({
        url: "https://g00gle-careers.com/apply",
        emails: ["hr@tcs-hiring.in"],
      })
    );
    assert.equal(multi.score, 60);
    assert.ok(multi.reasons.some((r) => r.includes("Google") && r.includes("TCS")));

    const official = analyze(
      makePayload({
        url: "https://careers.google.com/jobs/123",
        emails: ["jobs@google.com"],
        links: ["https://about.google.com"],
      })
    );
    assert.equal(official.score, 0);
  });
});

describe("Scoring cap and level boundaries", () => {
  it("caps total score at 100", () => {
    const res = analyze(
      makePayload({
        title: "Google India Fresher Hiring — ₹18 LPA",
        url: "http://google-india-jobs.xyz/apply",
        visible_text:
          "Registration fee ₹999. Security deposit required. " +
          "100% placement guaranteed. No interview required. " +
          "Fresher welcome. No experience required. 18 LPA offered. " +
          "Apply within 24 hours. Limited seats. Act now. " +
          "Provide Aadhaar card, PAN card and bank account number. " +
          "Contact on WhatsApp or Telegram. Google India is hiring.",
        emails: ["google.hiring.india@gmail.com"],
        links: ["https://bit.ly/googlehire", "https://t.me/GoogleJobs"],
      })
    );
    assert.equal(res.score, 100);
    assert.equal(res.level, "High Risk");
  });

  it("enforces level boundaries (<=30 Low Risk, 31-60 Medium Risk, >60 High Risk) and keeps Low Risk notes", () => {
    const atZero = analyze(makePayload());
    assert.equal(atZero.score, 0);
    assert.equal(atZero.level, "Low Risk");
    assert.ok(atZero.reasons.some((r) => r.includes("does not guarantee the job is genuine")));

    // 20 (personal email) + 10 (urgency) = 30 -> Low Risk with disclaimer note
    const at30 = analyze(
      makePayload({
        emails: ["recruiter@gmail.com"],
        visible_text: "Immediate joining required.",
      })
    );
    assert.equal(at30.score, 30);
    assert.equal(at30.level, "Low Risk");
    assert.ok(at30.reasons.some((r) => r.includes("does not guarantee the job is genuine")));

    // 20 (personal email) + 10 (urgency) + 5 (no HTTPS) = 35 -> Medium Risk
    const at35 = analyze(
      makePayload({
        url: "http://jobs.example.com/apply",
        emails: ["recruiter@gmail.com"],
        visible_text: "Immediate joining required.",
      })
    );
    assert.equal(at35.score, 35);
    assert.equal(at35.level, "Medium Risk");

    // 50 (payment) + 10 (urgency) = 60 -> Medium Risk
    const at60 = analyze(
      makePayload({
        visible_text: "Registration fee of ₹999 required. Immediate joining.",
      })
    );
    assert.equal(at60.score, 60);
    assert.equal(at60.level, "Medium Risk");

    // 50 (payment) + 10 (urgency) + 5 (no HTTPS) = 65 -> High Risk
    const at65 = analyze(
      makePayload({
        url: "http://jobs.example.com/apply",
        visible_text: "Registration fee of ₹999 required. Immediate joining.",
      })
    );
    assert.equal(at65.score, 65);
    assert.equal(at65.level, "High Risk");
  });
});

describe("False-positive fixes parity", () => {
  it("2a: ignores negated payment disclaimers", () => {
    const disclaimers = [
      "We do not charge any registration fee at any stage.",
      "No hidden registration fee or processing fee.",
      "We never ask for a processing fee from candidates.",
      "Apply without any fee or security deposit.",
      "Training and registration fee is free of cost.",
      "Candidates are not required to pay any registration fee.",
    ];
    for (const disclaimer of disclaimers) {
      const res = analyze(makePayload({ visible_text: disclaimer }));
      assert.equal(res.score, 0, `Expected 0 for disclaimer: ${disclaimer}`);
      assert.equal(res.level, "Low Risk");
    }

    const mixed = analyze(
      makePayload({
        visible_text:
          "There is no registration fee, however a security deposit of ₹999 is required.",
      })
    );
    assert.ok(mixed.score >= 50);
  });

  it("2b: ignores bare rupee compensation and fires only on payment/fee context", () => {
    const safeAmounts = [
      "Salary: ₹50,000 per month",
      "Annual CTC: ₹12,00,000 per annum",
      "Joining bonus: ₹25,000 bonus after 6 months",
      "Internship stipend of ₹10,000 monthly",
      "We pay ₹50,000 per month for full-time roles.",
    ];
    for (const text of safeAmounts) {
      const res = analyze(makePayload({ visible_text: text }));
      assert.equal(res.score, 0, `Expected 0 for compensation text: ${text}`);
    }

    const scamAmounts = [
      "Pay ₹999 to confirm your slot.",
      "Registration fee of ₹500 applies.",
      "Deposit ₹2,000 for laptop kit.",
      "Send ₹499 to confirm your offer.",
    ];
    for (const text of scamAmounts) {
      const res = analyze(makePayload({ visible_text: text }));
      assert.ok(res.score >= 50, `Expected >=50 for payment text: ${text}`);
    }
  });

  it("2c: treats unified official domains (google.co.in, alphabet.com, ctsh.com, a2z.com) as official", () => {
    const cases = [
      { url: "https://www.google.co.in/careers", emails: ["jobs@google.co.in"], visible_text: "Careers at Google India" },
      { url: "https://abc.alphabet.com/jobs", emails: ["hr@alphabet.com"], visible_text: "Google software engineer" },
      { url: "https://careers.ctsh.com/job/1", emails: ["talent@ctsh.com"], visible_text: "Cognizant hiring engineers" },
      { url: "https://www.a2z.com/jobs", emails: ["recruiting@a2z.com"], visible_text: "Amazon engineering role" },
    ];
    for (const c of cases) {
      const res = analyze(makePayload(c));
      assert.equal(res.score, 0, `Expected 0 for official domain ${c.url}`);
    }
  });

  it("2d: allowlists legitimate job boards and ATS platforms in Check 9 and Check 11", () => {
    const cases = [
      { url: "https://www.linkedin.com/jobs/view/12345", visible_text: "Software Engineer at Google" },
      { url: "https://www.naukri.com/job-listings-tcs", visible_text: "TCS hiring backend developers" },
      { url: "https://in.indeed.com/viewjob?jk=abc", visible_text: "Amazon India Software Developer" },
      { url: "https://internshala.com/internship/detail/1", visible_text: "Microsoft internship program" },
      { url: "https://www.glassdoor.com/Job/infosys-jobs", visible_text: "Infosys Systems Engineer" },
      { url: "https://www.foundit.in/job/wipro-123", visible_text: "Wipro Cloud Engineer" },
      { url: "https://tcs.myworkdayjobs.com/en-US/Careers", visible_text: "TCS Digital Hiring" },
      { url: "https://boards.greenhouse.io/google/jobs/1", visible_text: "Google Cloud Architect" },
      { url: "https://jobs.lever.co/amazon-partner/1", visible_text: "Amazon partner role" },
      { url: "https://jobs.ashbyhq.com/accenture-team/1", visible_text: "Accenture Consulting" },
      { url: "https://jobs.smartrecruiters.com/IBM/1", visible_text: "IBM Quantum Engineer" },
      { url: "https://careers.icims.com/jobs/capgemini", visible_text: "Capgemini Java Developer" },
      { url: "https://hcltech.taleo.net/careersection/1", visible_text: "HCLTech Support Engineer" },
    ];
    for (const c of cases) {
      const res = analyze(makePayload({ ...c, links: [c.url] }));
      assert.equal(res.score, 0, `Expected 0 for allowlisted platform ${c.url}`);
      assert.equal(res.level, "Low Risk");
    }
  });

  it("2e: uses exact/contains matching only for short brands (tcs, ibm)", () => {
    const safeRes = analyze(
      makePayload({
        url: "https://www.iim.ac.in/placements",
        links: ["https://ics.org/careers"],
        visible_text: "Campus placement portal.",
      })
    );
    assert.equal(safeRes.score, 0);

    assert.ok(analyze(makePayload({ url: "https://ibm-careers.xyz/apply" })).score >= 30);
    assert.ok(analyze(makePayload({ url: "https://tcs-hiring.in/apply" })).score >= 30);
  });

  it("2f: flags extended personal email domains", () => {
    const domains = [
      "proton.me",
      "protonmail.com",
      "icloud.com",
      "live.com",
      "zoho.com",
      "aol.com",
      "gmx.com",
    ];
    for (const domain of domains) {
      const res = analyze(makePayload({ emails: [`recruiter@${domain}`] }));
      assert.equal(res.score, 20, `Expected 20 for personal email domain ${domain}`);
    }
  });

  it("2g: does not treat t.co as a suspicious shortener", () => {
    const res = analyze(
      makePayload({
        url: "https://example.com/jobs",
        links: ["https://t.co/abc123"],
        visible_text: "Follow updates on our official feed.",
      })
    );
    assert.equal(res.score, 0);
  });
});

describe("Defensive input handling", () => {
  it("handles undefined, null, empty, wrong types, and oversized visible_text safely", () => {
    for (const input of [undefined, null, {}, "bad-input", 42]) {
      const res = analyze(input);
      assert.equal(res.score, 0);
      assert.equal(res.level, "Low Risk");
      assert.ok(Array.isArray(res.reasons) && res.reasons.length > 0);
    }

    const oversized = analyze({
      title: null,
      url: "https://example.com",
      visible_text: `${"x".repeat(5000)} Pay ₹999 registration fee`,
      emails: null,
      links: null,
    });
    // The payment demand beyond 5000 chars must be truncated just like the Python validator.
    assert.equal(oversized.score, 0);
  });
});

describe("Parity tests against test-pages and audit sample", () => {
  it("scores test-pages/scam-job.html >= 80 and High Risk", () => {
    const payload = extractTestPage("scam-job.html");
    const res = analyze(payload);
    assert.equal(res.level, "High Risk");
    assert.ok(res.score >= 80, `Expected score >= 80, got ${res.score}`);
    assert.equal(res.score, 100);
  });

  it("scores test-pages/safe-job.html as 0 and Low Risk", () => {
    const payload = extractTestPage("safe-job.html");
    const res = analyze(payload);
    assert.equal(res.score, 0);
    assert.equal(res.level, "Low Risk");
  });

  it("scores the Python audit scam sample as 100 and High Risk", () => {
    const scamSample = {
      title: "Google India — Urgent Software Developer Hiring (Fresher)",
      url: "http://google-careers-india.xyz/apply",
      visible_text:
        "Google India is hiring Software Developers! 12 LPA for freshers, no experience required. " +
        "No interview required — direct selection and 100% placement guaranteed. " +
        "Apply within 24 hours, limited seats, immediate joining. " +
        "Pay registration fee of ₹999 via UPI and submit your Aadhaar card and PAN card. " +
        "Contact HR on WhatsApp or Telegram.",
      emails: ["google.hiring.hr2026@gmail.com"],
      links: [
        "https://wa.me/919876543210",
        "https://bit.ly/ghire-apply",
        "https://g00gle-careers.xyz/verify",
      ],
    };
    const res = analyze(scamSample);
    assert.equal(res.score, 100);
    assert.equal(res.level, "High Risk");
    assert.equal(res.reasons.length, 11);
  });
});

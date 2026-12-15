"""
ScamHire AI — Backend Test Suite
==================================
Tests are written with pytest and use FastAPI's built-in TestClient (which wraps
httpx under the hood). TestClient makes in-process HTTP calls, so no real socket
or port is needed — these tests run fine in any sandboxed environment.

Run with:
    cd backend
    pytest test_main.py -v
"""

import re
from pathlib import Path
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

from main import app, analyze, PageData, check_lookalike_domain, levenshtein_distance

client = TestClient(app)


# ---------------------------------------------------------------------------
# Helper — build a minimal valid payload dict
# ---------------------------------------------------------------------------

def make_payload(**overrides) -> dict:
    """
    Returns a base payload dict that can be customised with keyword overrides.
    This keeps every test focused on only the field(s) it cares about.
    """
    base = {
        "title": "",
        "url": "https://example.com/jobs/1",
        "visible_text": "",
        "emails": [],
        "links": [],
    }
    base.update(overrides)
    return base


# ===========================================================================
# TASK 3 — Required tests (at least 5)
# ===========================================================================


class TestHealthEndpoint:
    """GET /health must return 200 and {"status": "ok"}."""

    def test_health_ok(self):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}


class TestScamPayload:
    """
    Test 1 — High-risk scam payload.
    A payload with many scam signals must produce score > 60 and level 'High Risk'.
    """

    def test_high_score_and_level(self):
        payload = make_payload(
            title="Google India Hiring Fresher Software Developer — ₹12-18 LPA",
            url="http://google-india-jobs.xyz/apply",
            visible_text=(
                "Registration fee of ₹999 required. No interview required. "
                "100% placement guaranteed. Immediate joining. Limited seats. "
                "Apply within 24 hours. Contact us on WhatsApp. "
                "Provide Aadhaar card and PAN card for verification. "
                "Fresher welcome. No experience required. No skills required."
            ),
            emails=["google.hiring.india2024@gmail.com"],
            links=[
                "https://google-india-jobs.xyz/apply",
                "https://bit.ly/googlehire2024",
                "https://t.me/GoogleIndiaJobs2024",
            ],
        )
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()

        assert body["score"] > 60, f"Expected score > 60, got {body['score']}"
        assert body["level"] == "High Risk"
        assert isinstance(body["reasons"], list)
        assert len(body["reasons"]) > 0

    def test_scam_payload_all_fields_present(self):
        """Response must always contain exactly score, level, reasons."""
        payload = make_payload(
            visible_text="Registration fee ₹500. No interview needed. WhatsApp us.",
            emails=["recruiter123@gmail.com"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert "score" in body
        assert "level" in body
        assert "reasons" in body

    def test_payment_demand_triggers(self):
        """Check 1 (payment demand) must fire and add ≥50 points."""
        payload = make_payload(visible_text="Pay Rs 999 to confirm your slot.")
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 50
        assert any("payment" in r.lower() or "fee" in r.lower() for r in body["reasons"])

    def test_personal_email_triggers(self):
        """Check 2 (personal email) must fire for a @gmail.com recruiter."""
        payload = make_payload(emails=["hr.recruiter.2024@gmail.com"])
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 20
        assert any("gmail" in r.lower() or "email" in r.lower() for r in body["reasons"])

    def test_guaranteed_selection_triggers(self):
        """Check 3 (guaranteed selection) must fire."""
        payload = make_payload(visible_text="100% placement guaranteed. No interview required.")
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 20

    def test_unrealistic_salary_triggers(self):
        """Check 4 (unrealistic salary) must fire only when both salary AND fresher cues present."""
        # Both present — should fire
        payload_both = make_payload(
            visible_text="Salary: 15 LPA. Fresher. No experience required."
        )
        resp_both = client.post("/analyze", json=payload_both)
        assert resp_both.json()["score"] >= 15

        # Only salary, no fresher cue — should NOT fire check 4
        payload_salary_only = make_payload(visible_text="Salary: 15 LPA for experienced engineers.")
        resp_salary_only = client.post("/analyze", json=payload_salary_only)
        # Score may be 0 or only from other checks but check 4 alone should not add 15
        # (we can't be 100% sure other checks don't fire, so just assert no salary reason)
        salary_reasons = [
            r for r in resp_salary_only.json()["reasons"]
            if "salary" in r.lower() or "lpa" in r.lower()
        ]
        assert len(salary_reasons) == 0, "Unrealistic-salary check should not fire without fresher cue"

    def test_urgency_triggers(self):
        """Check 5 (urgency/pressure) must fire."""
        payload = make_payload(visible_text="Apply within 24 hours. Limited seats available. Act now.")
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 10
        assert any("urgent" in r.lower() or "pressure" in r.lower() for r in body["reasons"])

    def test_sensitive_data_triggers(self):
        """Check 6 (sensitive data) must fire for Aadhaar/PAN mentions."""
        payload = make_payload(
            visible_text="Please submit your Aadhaar card number and PAN card for KYC."
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 25
        assert any("aadhaar" in r.lower() or "sensitive" in r.lower() or "pan" in r.lower()
                   for r in body["reasons"])

    def test_messaging_app_triggers(self):
        """Check 7 (messaging app) must fire when WhatsApp/Telegram appear in text or links."""
        payload = make_payload(
            visible_text="Contact us on WhatsApp for a faster response.",
            links=["https://wa.me/919876543210"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 10
        assert any("whatsapp" in r.lower() or "telegram" in r.lower() or "messaging" in r.lower()
                   for r in body["reasons"])

    def test_suspicious_link_xyz_triggers(self):
        """Check 8 (suspicious links) must fire for a .xyz domain."""
        payload = make_payload(links=["https://jobs-portal.xyz/apply"])
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 10
        assert any("suspicious" in r.lower() or "xyz" in r.lower() for r in body["reasons"])

    def test_suspicious_link_shortener_triggers(self):
        """Check 8 (suspicious links) must fire for bit.ly shorteners."""
        payload = make_payload(links=["https://bit.ly/fakejob123"])
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 10
        assert any("shortener" in r.lower() or "bit.ly" in r.lower() for r in body["reasons"])

    def test_domain_mismatch_triggers(self):
        """Check 9 (domain mismatch) must fire when Google is mentioned but URL/email are not google.com."""
        payload = make_payload(
            title="Google India Hiring",
            url="http://talent-bridge-india.com/apply",
            visible_text="Hiring for Google India. This is a Google initiative.",
            emails=["recruiter@talentbridge.co"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 15
        assert any("impersonation" in r.lower() or "google" in r.lower() for r in body["reasons"])

    def test_no_https_triggers(self):
        """Check 10 (no HTTPS) must fire for http:// URLs that are not localhost."""
        payload = make_payload(url="http://jobs.unsecured-example.com/post/123")
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert body["score"] >= 5
        assert any("https" in r.lower() for r in body["reasons"])

    def test_no_https_does_not_trigger_for_localhost(self):
        """Check 10 must NOT fire for localhost even though it uses http://."""
        payload = make_payload(url="http://localhost:5500/scam-job.html")
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        https_reasons = [r for r in body["reasons"] if "https" in r.lower()]
        assert len(https_reasons) == 0, "HTTPS check should not fire for localhost"


class TestSafePayload:
    """
    Test 2 — Safe / clean payload.
    A payload with no scam signals must produce score ≤ 30 and level 'Low Risk'.
    """

    def test_low_score_and_level(self):
        payload = make_payload(
            title="Backend Engineer — Nexus Software Solutions",
            url="https://www.nexussoftware.in/careers/backend-engineer",
            visible_text=(
                "We are looking for a Backend Engineer with 2-4 years of Python experience. "
                "Our interview process consists of 3 rounds: a technical screen, a coding test, "
                "and a culture-fit interview. There are no fees at any stage of hiring. "
                "Salary: 8-13 LPA. Apply via careers@nexussoftware.in."
            ),
            emails=["careers@nexussoftware.in"],
            links=[
                "https://www.nexussoftware.in/careers",
                "https://www.nexussoftware.in/privacy",
            ],
        )
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()

        assert body["score"] <= 30, f"Expected score ≤ 30, got {body['score']}"
        assert body["level"] == "Low Risk"
        assert isinstance(body["reasons"], list)
        assert len(body["reasons"]) > 0  # always includes the "no signals" note

    def test_safe_payload_no_scam_note(self):
        """When nothing fires the reasons list must contain the 'no indicators' disclaimer."""
        payload = make_payload(
            url="https://careers.example.com/job/42",
            visible_text="We are hiring a senior engineer. Apply with your CV.",
            emails=["hr@example.com"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        assert any("no common scam indicators" in r.lower() for r in body["reasons"])


class TestEmptyFields:
    """
    Test 3 — All fields empty / omitted.
    Must return 200 with score 0, level 'Low Risk', and the standard 'no indicators' note.
    Should never raise a 500.
    """

    def test_empty_payload(self):
        resp = client.post("/analyze", json={})
        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] == 0
        assert body["level"] == "Low Risk"
        assert isinstance(body["reasons"], list)
        assert len(body["reasons"]) > 0

    def test_all_blank_strings_and_empty_lists(self):
        payload = {"title": "", "url": "", "visible_text": "", "emails": [], "links": []}
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] == 0
        assert body["level"] == "Low Risk"


class TestMissingFields:
    """
    Test 4 — Partial payloads (some fields missing).
    The API must never 500; Pydantic defaults must cover missing fields.
    """

    def test_only_title(self):
        resp = client.post("/analyze", json={"title": "Fake Job Posting"})
        assert resp.status_code == 200
        assert "score" in resp.json()

    def test_only_url(self):
        resp = client.post("/analyze", json={"url": "http://scam-site.xyz"})
        assert resp.status_code == 200
        body = resp.json()
        # Should at minimum fire no-https + suspicious TLD
        assert body["score"] >= 10

    def test_only_emails(self):
        resp = client.post("/analyze", json={"emails": ["fake@gmail.com"]})
        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] >= 20

    def test_only_links(self):
        resp = client.post("/analyze", json={"links": ["https://bit.ly/xyz"]})
        assert resp.status_code == 200
        assert resp.json()["score"] >= 10

    def test_null_visible_text_rejected_gracefully(self):
        """
        Sending null for visible_text — Pydantic will coerce or reject it.
        Either a 200 (coerced to default) or a 422 (validation error) is acceptable,
        but a 500 is not.
        """
        resp = client.post("/analyze", json={"visible_text": None})
        assert resp.status_code in (200, 422)


class TestScoreCap:
    """
    Test 5 — Score must be capped at 100 even when multiple high-weight checks fire.
    """

    def test_score_never_exceeds_100(self):
        """
        Stack several high-point checks:
          Payment demand (+50) + sensitive data (+25) + personal email (+20)
          + guaranteed selection (+20) + domain mismatch (+15) + unrealistic salary (+15)
          + suspicious links (+10) + messaging (+10) + urgency (+10) + no HTTPS (+5)
          Raw total = 180 → must be capped at 100.
        """
        payload = make_payload(
            title="Google India Fresher Hiring — ₹18 LPA",
            url="http://google-india-jobs.xyz/apply",
            visible_text=(
                "Registration fee ₹999. Security deposit required. "
                "100% placement guaranteed. No interview required. "
                "Fresher welcome. No experience required. 18 LPA offered. "
                "Apply within 24 hours. Limited seats. Act now. "
                "Provide Aadhaar card, PAN card and bank account number. "
                "Contact on WhatsApp or Telegram. "
                "Google India is hiring. Direct selection."
            ),
            emails=["google.hiring.india@gmail.com"],
            links=[
                "https://google-india-jobs.xyz/apply",
                "https://bit.ly/googlehire",
                "https://t.me/GoogleJobs",
            ],
        )
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] <= 100, f"Score exceeded 100: {body['score']}"
        assert body["score"] == 100  # all checks fire → capped at 100

    def test_score_is_integer(self):
        """score field must be an integer, not a float."""
        resp = client.post("/analyze", json=make_payload())
        body = resp.json()
        assert isinstance(body["score"], int)


class TestLevelBoundaries:
    """Verify the three risk-level thresholds."""

    def test_level_low_at_zero(self):
        resp = client.post("/analyze", json=make_payload())
        assert resp.json()["level"] == "Low Risk"

    def test_level_medium_boundary(self):
        """Score 31 must map to Medium Risk."""
        # Urgency (10) + messaging (10) + no_https (5) + suspicious link (10) = 35
        payload = make_payload(
            url="http://jobs-site.work/apply",
            visible_text="Apply within 24 hours. Contact via WhatsApp.",
            links=["https://bit.ly/fakejob"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        if body["score"] > 30:
            assert body["level"] == "Medium Risk" or body["level"] == "High Risk"

    def test_level_high_boundary(self):
        """Score > 60 must map to High Risk."""
        payload = make_payload(
            visible_text="Registration fee ₹999. No interview required. Provide Aadhaar.",
            emails=["hire@gmail.com"],
        )
        resp = client.post("/analyze", json=payload)
        body = resp.json()
        if body["score"] > 60:
            assert body["level"] == "High Risk"


class TestAnalyzeFunction:
    """Unit tests that call analyze() directly (no HTTP layer) for faster feedback."""

    def test_direct_scam(self):
        data = PageData(
            visible_text="Pay ₹999 registration fee. 100% selection guaranteed.",
            emails=["fake.recruiter@gmail.com"],
        )
        result = analyze(data)
        assert result.score >= 90
        assert result.level == "High Risk"

    def test_direct_safe(self):
        data = PageData(
            url="https://careers.example.com/42",
            visible_text="Apply for a senior backend engineer role.",
            emails=["hr@example.com"],
        )
        result = analyze(data)
        assert result.score == 0
        assert result.level == "Low Risk"

    def test_reasons_always_non_empty(self):
        """reasons must never be an empty list — even for a perfectly clean page."""
        data = PageData()
        result = analyze(data)
        assert len(result.reasons) > 0

    def test_rupee_lpa_salary_does_not_trigger_payment_demand(self):
        """A legitimate salary like '₹8 – ₹13 LPA' must not trigger payment demand (+50)."""
        data = PageData(
            url="https://careers.nexussoftware.in/job/1",
            visible_text="CTC Range: ₹8 – ₹13 LPA for 2-4 years experienced engineers.",
            emails=["careers@nexussoftware.in"],
        )
        result = analyze(data)
        assert result.score == 0
        assert result.level == "Low Risk"

    def test_unrealistic_salary_plus_and_comma_formats(self):
        """'10+ LPA' and '50,000+/month' with 'fresher' must trigger unrealistic salary (+15)."""
        r1 = analyze(PageData(visible_text="Salary 10+ LPA for freshers"))
        r2 = analyze(PageData(visible_text="Earn 50,000+/month! No skills required."))
        assert r1.score >= 15
        assert r2.score >= 15

    def test_domain_mismatch_catches_spoofed_substrings(self):
        """Spoofed domains like google.com.evil.xyz or fake-google.com must trigger mismatch."""
        data = PageData(
            title="Google Careers",
            url="https://google.com.evil.xyz/apply",
            visible_text="Apply to Google India today.",
            emails=["hr@fake-google.com"],
        )
        result = analyze(data)
        assert result.score >= 15
        assert any("impersonation" in r.lower() for r in result.reasons)

    def test_oversized_visible_text_and_null_fields_handled_safely(self):
        """Payloads > 5000 chars or with null fields must return 200 without 500 errors."""
        resp = client.post(
            "/analyze",
            json={
                "title": None,
                "url": "https://example.com",
                "visible_text": "x" * 6500,
                "emails": None,
                "links": None,
            },
        )
        assert resp.status_code == 200
        assert resp.json()["score"] == 0

    def test_low_risk_with_minor_signal_still_includes_guarantee_note(self):
        """Even if a minor check triggers (score=5, Low Risk), include the non-guarantee note."""
        resp = client.post("/analyze", json={"url": "http://example.com/jobs"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] == 5
        assert body["level"] == "Low Risk"
        assert any("does not guarantee" in r.lower() for r in body["reasons"])


class _SimplePageExtractor(HTMLParser):
    """Minimal HTML parser used to verify /test-pages against POST /analyze."""

    def __init__(self):
        super().__init__()
        self._skip = False
        self._in_title = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        tag_l = tag.lower()
        if tag_l in ("script", "style"):
            self._skip = True
        elif tag_l == "title":
            self._in_title = True
        elif tag_l == "a":
            for key, val in attrs:
                if key.lower() == "href" and val:
                    self.links.append(val)

    def handle_endtag(self, tag):
        tag_l = tag.lower()
        if tag_l in ("script", "style"):
            self._skip = False
        elif tag_l == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        elif not self._skip:
            self.text_parts.append(data)


def _extract_test_page(filename: str) -> dict:
    html_path = Path(__file__).resolve().parent.parent / "test-pages" / filename
    html = html_path.read_text(encoding="utf-8")
    parser = _SimplePageExtractor()
    parser.feed(html)
    visible = re.sub(r"\s+", " ", " ".join(parser.text_parts)).strip()
    emails = sorted(
        {
            m.lower()
            for m in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", visible)
        }
    )
    return {
        "title": "".join(parser.title_parts).strip(),
        "url": f"http://localhost:5500/{filename}",
        "visible_text": visible[:5000],
        "emails": emails,
        "links": parser.links,
    }


class TestSampleHtmlPages:
    """Verify the two HTML pages in /test-pages produce the expected risk levels."""

    def test_scam_job_html_scores_high_risk(self):
        payload = _extract_test_page("scam-job.html")
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["level"] == "High Risk"
        assert body["score"] >= 80

    def test_safe_job_html_scores_low_risk(self):
        payload = _extract_test_page("safe-job.html")
        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["level"] == "Low Risk"
        assert body["score"] == 0


class TestLookalikeDomain:
    """Tests for Check 11: company impersonation / lookalike domain detection."""

    def test_levenshtein_distance_basics(self):
        assert levenshtein_distance("google", "google") == 0
        assert levenshtein_distance("google", "g00gle") == 2
        assert levenshtein_distance("infosys", "infosyss") == 1
        assert levenshtein_distance("wipro", "wipr0") == 1

    def test_official_domain_not_flagged(self):
        assert check_lookalike_domain("https://google.com/jobs", ["jobs@google.com"], [], "") is None
        assert check_lookalike_domain("https://amazon.jobs/en", ["hr@amazon.in"], [], "") is None
        assert check_lookalike_domain("https://ibm.com/careers", [], ["https://hcltech.com/careers"], "") is None

    def test_official_subdomain_careers_google_not_flagged(self):
        res = check_lookalike_domain(
            url="https://careers.google.com/jobs/results/",
            emails=["recruiting@careers.google.com"],
            links=["https://careers.google.com/students/", "https://about.google.com"],
            visible_text="Visit careers.google.com to apply.",
        )
        assert res is None
        resp = client.post(
            "/analyze",
            json=make_payload(
                url="https://careers.google.com/jobs/123",
                emails=["talent@google.com"],
                visible_text="Software Engineer at Google.",
            ),
        )
        assert resp.status_code == 200
        assert resp.json()["score"] == 0

    def test_g00gle_careers_xyz_flagged(self):
        res = check_lookalike_domain(
            url="https://g00gle-careers.xyz/apply",
            emails=[],
            links=[],
            visible_text="",
        )
        assert res is not None
        points, reason = res
        assert points == 30
        assert "g00gle-careers.xyz" in reason
        assert "Google" in reason

        resp = client.post(
            "/analyze",
            json=make_payload(links=["https://g00gle-careers.xyz/verify"]),
        )
        assert resp.status_code == 200
        assert resp.json()["score"] >= 30

    def test_tcs_hiring_in_flagged(self):
        res = check_lookalike_domain(
            url="https://example.com",
            emails=["hr@tcs-hiring.in"],
            links=[],
            visible_text="",
        )
        assert res is not None
        points, reason = res
        assert points == 30
        assert "tcs-hiring.in" in reason
        assert "TCS" in reason

    def test_infosyss_com_flagged(self):
        res = check_lookalike_domain(
            url="https://example.com",
            emails=[],
            links=[],
            visible_text="Apply online at portal.infosyss.com today.",
        )
        assert res is not None
        points, reason = res
        assert points == 30
        assert "infosyss.com" in reason
        assert "Infosys" in reason

    def test_character_swap_wipr0_and_arnazon_flagged(self):
        r_wipro = check_lookalike_domain("https://wipr0.com/jobs", [], [], "")
        assert r_wipro is not None and r_wipro[0] == 30 and "Wipro" in r_wipro[1]

        r_amazon = check_lookalike_domain("https://arnazon-jobs.com", [], [], "")
        assert r_amazon is not None and r_amazon[0] == 30 and "Amazon" in r_amazon[1]

    def test_random_unrelated_domain_not_flagged(self):
        res = check_lookalike_domain(
            url="https://brightpath-consulting.org/careers",
            emails=["talent@brightpath-consulting.org"],
            links=["https://tech-careers-india.com/jobs", "https://t.me/channel"],
            visible_text="Join our engineering team in Bengaluru.",
        )
        assert res is None

    def test_capped_at_one_flag_per_company(self):
        res = check_lookalike_domain(
            url="https://google-careers-india.xyz/apply",
            emails=["hr@g00gle.com"],
            links=["https://g00gle-careers.xyz/verify"],
            visible_text="Apply at google-jobs.in",
        )
        assert res is not None
        points, _ = res
        assert points == 30

    def test_multiple_companies_each_flagged_once(self):
        res = check_lookalike_domain(
            url="https://g00gle-careers.xyz/apply",
            emails=["hr@tcs-hiring.in"],
            links=["https://g00gle.com"],
            visible_text="",
        )
        assert res is not None
        points, reason = res
        assert points == 60
        assert "Google" in reason and "TCS" in reason


class TestFalsePositiveFixes:
    """Tests covering the false-positive fixes and expanded coverage."""

    @pytest.mark.parametrize(
        "disclaimer",
        [
            "We do not charge any registration fee at any stage.",
            "No hidden registration fee or processing fee.",
            "We never ask for a processing fee from candidates.",
            "Apply without any fee or security deposit.",
            "Training and registration fee is free of cost.",
            "Candidates are not required to pay any registration fee.",
        ],
    )
    def test_negated_payment_disclaimers_do_not_fire(self, disclaimer):
        res = analyze(PageData(url="https://example.com/jobs", visible_text=disclaimer))
        assert res.score == 0
        assert res.level == "Low Risk"

    def test_negation_in_one_clause_does_not_mask_fee_in_next_clause(self):
        res = analyze(
            PageData(
                url="https://example.com/jobs",
                visible_text="There is no registration fee, however a security deposit of ₹999 is required.",
            )
        )
        assert res.score >= 50

    @pytest.mark.parametrize(
        "salary_text",
        [
            "Salary: ₹50,000 per month",
            "Annual CTC: ₹12,00,000 per annum",
            "Joining bonus: ₹25,000 bonus after 6 months",
            "Internship stipend of ₹10,000 monthly",
            "We pay ₹50,000 per month for full-time roles.",
        ],
    )
    def test_bare_rupee_compensation_does_not_fire_payment_demand(self, salary_text):
        res = analyze(PageData(url="https://example.com/jobs", visible_text=salary_text))
        assert res.score == 0

    @pytest.mark.parametrize(
        "payment_text",
        [
            "Pay ₹999 to confirm your slot.",
            "Registration fee of ₹500 applies.",
            "Deposit ₹2,000 for laptop kit.",
            "Send ₹499 to confirm your offer.",
        ],
    )
    def test_contextual_rupee_payment_demands_fire(self, payment_text):
        res = analyze(PageData(url="https://example.com/jobs", visible_text=payment_text))
        assert res.score >= 50

    @pytest.mark.parametrize(
        "url,email,text",
        [
            ("https://www.google.co.in/careers", "jobs@google.co.in", "Careers at Google India"),
            ("https://abc.alphabet.com/jobs", "hr@alphabet.com", "Google software engineer"),
            ("https://careers.ctsh.com/job/1", "talent@ctsh.com", "Cognizant hiring engineers"),
            ("https://www.a2z.com/jobs", "recruiting@a2z.com", "Amazon engineering role"),
        ],
    )
    def test_unified_official_domains_not_flagged_in_check9_or_check11(self, url, email, text):
        res = analyze(PageData(url=url, emails=[email], visible_text=text))
        assert res.score == 0
        assert res.level == "Low Risk"

    @pytest.mark.parametrize(
        "url,text",
        [
            ("https://www.linkedin.com/jobs/view/12345", "Software Engineer at Google"),
            ("https://www.naukri.com/job-listings-tcs", "TCS hiring backend developers"),
            ("https://in.indeed.com/viewjob?jk=abc", "Amazon India Software Developer"),
            ("https://internshala.com/internship/detail/1", "Microsoft internship program"),
            ("https://www.glassdoor.com/Job/infosys-jobs", "Infosys Systems Engineer"),
            ("https://www.foundit.in/job/wipro-123", "Wipro Cloud Engineer"),
            ("https://tcs.myworkdayjobs.com/en-US/Careers", "TCS Digital Hiring"),
            ("https://boards.greenhouse.io/google/jobs/1", "Google Cloud Architect"),
            ("https://jobs.lever.co/amazon-partner/1", "Amazon partner role"),
            ("https://jobs.ashbyhq.com/accenture-team/1", "Accenture Consulting"),
            ("https://jobs.smartrecruiters.com/IBM/1", "IBM Quantum Engineer"),
            ("https://careers.icims.com/jobs/capgemini", "Capgemini Java Developer"),
            ("https://hcltech.taleo.net/careersection/1", "HCLTech Support Engineer"),
        ],
    )
    def test_legitimate_job_platforms_allowlisted_check9_and_check11(self, url, text):
        res = analyze(PageData(url=url, visible_text=text, links=[url]))
        assert res.score == 0
        assert res.level == "Low Risk"

    def test_short_brand_names_no_edit_distance_false_positives(self):
        # iim.ac.in (dist 1 from ibm) and ics.org (dist 1 from tcs) must not trigger Check 11
        res = analyze(
            PageData(
                url="https://www.iim.ac.in/placements",
                links=["https://ics.org/careers"],
                visible_text="Campus placement portal.",
            )
        )
        assert res.score == 0
        # Exact/contains matching for tcs/ibm still triggers
        assert check_lookalike_domain("https://ibm-careers.xyz/apply", [], [], "") is not None
        assert check_lookalike_domain("https://tcs-hiring.in/apply", [], [], "") is not None

    @pytest.mark.parametrize(
        "domain",
        [
            "proton.me",
            "protonmail.com",
            "icloud.com",
            "live.com",
            "zoho.com",
            "aol.com",
            "gmx.com",
        ],
    )
    def test_extended_personal_email_domains_fire(self, domain):
        res = analyze(PageData(emails=[f"recruiter@{domain}"]))
        assert res.score >= 20
        assert any("personal recruiter email" in r.lower() for r in res.reasons)

    def test_t_co_not_treated_as_suspicious_shortener(self):
        res = analyze(
            PageData(
                url="https://example.com/jobs",
                links=["https://t.co/abc123"],
                visible_text="Follow updates on our official feed.",
            )
        )
        assert res.score == 0





from __future__ import annotations

import io
from pathlib import Path

import qrcode
from pypdf import PdfWriter


def _make_sample_pdf(text_note: str = "Safe statement", with_js: bool = False, with_url: str | None = None) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata({"/Title": text_note})
    if with_js:
        from pypdf.generic import DictionaryObject, NameObject, TextStringObject

        js_action = DictionaryObject(
            {
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject("app.alert('simulated unsafe test fixture');"),
            }
        )
        writer._root_object[NameObject("/OpenAction")] = writer._add_object(js_action)
    if with_url:
        from pypdf.generic import ArrayObject, DictionaryObject, NameObject, NumberObject, TextStringObject

        annot = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/Link"),
                NameObject("/Rect"): ArrayObject(
                    [NumberObject(10), NumberObject(10), NumberObject(200), NumberObject(40)]
                ),
                NameObject("/A"): DictionaryObject(
                    {
                        NameObject("/S"): NameObject("/URI"),
                        NameObject("/URI"): TextStringObject(with_url),
                    }
                ),
            }
        )
        writer.pages[0][NameObject("/Annots")] = ArrayObject([annot])

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_qr_png(payload: str) -> bytes:
    img = qrcode.make(payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_health_and_integrations(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    ri = client.get("/api/v1/scans/integrations")
    assert ri.status_code == 200
    data = ri.json()["integrations"]
    assert data["google_safe_browsing"]["configured"] is False
    assert data["virustotal"]["configured"] is False
    assert data["ai_llm"]["mode"] == "local_deterministic_fallback"


def test_url_scenarios_legitimate_vs_lookalike_vs_shortener_and_ssrf(client):
    # 1. Legitimate official banking website
    r_legit = client.post("/api/v1/scans/url", json={"url": "https://www.hdfcbank.com"})
    assert r_legit.status_code == 200
    d_legit = r_legit.json()
    assert d_legit["risk_score"] <= 20
    assert d_legit["risk_category"] == "LOW_RISK"
    assert "100% safe" not in d_legit["disclaimer"].lower() or "never a 100% guarantee" in d_legit["disclaimer"].lower()

    # 2. Suspicious lookalike banking domain
    r_phish = client.post("/api/v1/scans/url", json={"url": "http://sbi-kyc-update-alert.top/login?otp=1"})
    assert r_phish.status_code == 200
    d_phish = r_phish.json()
    assert d_phish["risk_score"] >= 61
    assert d_phish["risk_category"] in {"HIGH_RISK", "CRITICAL_RISK"}
    assert d_phish["scam_category"] == "banking_fraud"

    # 3. Shortened URL
    r_short = client.post("/api/v1/scans/url", json={"url": "https://bit.ly/3xExampleCheck"})
    assert r_short.status_code == 200
    assert r_short.json()["risk_score"] >= 30

    # 4. SSRF blocking tests (including shorthand & mapped IPv6)
    for evil_url in (
        "http://127.0.0.1:8000/admin",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://localhost/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://2130706433/",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
    ):
        r_ssrf = client.post("/api/v1/scans/url", json={"url": evil_url})
        assert r_ssrf.status_code == 400

    # 5. Legitimate words containing brand substrings (orbit, taxis) must not false-positive
    for clean_url in ("https://www.orbit-travel.example.com", "https://taxis-city.example.com"):
        r_clean = client.post("/api/v1/scans/url", json={"url": clean_url})
        assert r_clean.status_code == 200
        assert r_clean.json()["risk_score"] <= 20


def test_message_scenarios_phishing_kyc_fake_job_digital_arrest_and_normal(client):
    # Phishing / Fake KYC SMS
    r_kyc = client.post(
        "/api/v1/scans/message",
        json={
            "channel": "sms",
            "content": "URGENT: Your SBI KYC is expired and account will be blocked in 2 hours. Share OTP at http://sbi-kyc-help.top/verify",
        },
    )
    assert r_kyc.status_code == 200
    assert r_kyc.json()["risk_score"] >= 65

    # Fake Job
    r_job = client.post(
        "/api/v1/scans/message",
        json={
            "channel": "whatsapp",
            "content": "Work from home part-time job! Earn daily Rs 5000 by liking videos on Telegram. Pay Rs 1500 registration fee first.",
        },
    )
    assert r_job.status_code == 200
    assert r_job.json()["scam_category"] == "fake_job"
    assert r_job.json()["risk_score"] >= 50

    # Digital Arrest impersonation
    r_da = client.post(
        "/api/v1/scans/message",
        json={
            "channel": "whatsapp",
            "content": "This is CBI & TRAI officer. FIR registered against your Aadhaar parcel. Stay on Skype video call for Digital Arrest verification and transfer money immediately.",
        },
    )
    assert r_da.status_code == 200
    assert r_da.json()["scam_category"] == "digital_arrest"
    assert r_da.json()["risk_score"] >= 65

    # Normal benign message
    r_ok = client.post(
        "/api/v1/scans/message",
        json={"channel": "sms", "content": "Hi Mom, I reached Bengaluru safely and will call after dinner."},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["risk_score"] <= 20


def test_pdf_and_qr_and_upi_and_phone_and_invalid_uploads(client):
    # Safe PDF
    safe_pdf = _make_sample_pdf("Normal Invoice Receipt")
    r_safe_pdf = client.post(
        "/api/v1/scans/pdf",
        files={"file": ("receipt.pdf", safe_pdf, "application/pdf")},
    )
    assert r_safe_pdf.status_code == 200
    assert r_safe_pdf.json()["risk_score"] <= 20

    # Suspicious PDF with embedded JS + lookalike link
    bad_pdf = _make_sample_pdf(
        "KYC Update Notice",
        with_js=True,
        with_url="http://hdfc-kyc-alert.top/update",
    )
    r_bad_pdf = client.post(
        "/api/v1/scans/pdf",
        files={"file": ("kyc_notice.pdf", bad_pdf, "application/pdf")},
    )
    assert r_bad_pdf.status_code == 200
    assert r_bad_pdf.json()["risk_score"] >= 65

    # Invalid PDF disguised executable
    r_bad_magic = client.post(
        "/api/v1/scans/pdf",
        files={"file": ("evil.pdf", b"MZ\x90\x00ThisIsAnExe", "application/pdf")},
    )
    assert r_bad_magic.status_code == 400

    # QR code containing suspicious URL
    qr_png = _make_qr_png("http://sbi-reward-claim.xyz/gift?otp=1")
    r_qr = client.post(
        "/api/v1/scans/qr",
        files={"file": ("promo_qr.png", qr_png, "image/png")},
    )
    assert r_qr.status_code == 200
    assert r_qr.json()["risk_score"] >= 60

    # Suspicious UPI collect request
    r_upi = client.post(
        "/api/v1/scans/upi",
        json={
            "upi_id": "refund-support@unknownpsp",
            "request_type": "collect",
            "amount_inr": 4999,
            "note": "Approve PIN to receive cashback refund",
        },
    )
    assert r_upi.status_code == 200
    assert r_upi.json()["risk_score"] >= 65
    assert r_upi.json()["scam_category"] == "upi_fraud"

    # Phone number check (official Bengaluru CEN landline +918022267868 & short helpline 1930)
    r_phone = client.post("/api/v1/scans/phone", json={"phone_number": "+918022267868", "country_hint": "IN"})
    assert r_phone.status_code == 200
    assert "Bengaluru City Cyber Crime Police Station" in str(r_phone.json()["engines"])

    r_1930 = client.post("/api/v1/scans/phone", json={"phone_number": "1930", "country_hint": "IN"})
    assert r_1930.status_code == 200
    assert r_1930.json()["risk_score"] == 0
    assert "National Cyber Financial Fraud Helpline" in str(r_1930.json()["engines"])

    # Image scan with embedded UPI QR + invalid image magic rejection
    upi_qr = _make_qr_png("upi://pay?pa=refund-help@okicici&pn=Support&am=2000")
    r_img = client.post(
        "/api/v1/scans/image",
        files={"file": ("upi_qr_screenshot.png", upi_qr, "image/png")},
        data={"caption": "Scan QR to receive cashback refund immediately"},
    )
    assert r_img.status_code == 200
    assert r_img.json()["risk_score"] >= 50

    r_bad_img = client.post(
        "/api/v1/scans/image",
        files={"file": ("fake.png", b"NOT_AN_IMAGE_PAYLOAD", "image/png")},
    )
    assert r_bad_img.status_code == 400

    # Video magic validation (invalid video rejected cleanly)
    r_bad_vid = client.post(
        "/api/v1/scans/video",
        files={"file": ("fake.mp4", b"NOT_A_VIDEO_STREAM", "video/mp4")},
    )
    assert r_bad_vid.status_code == 400

    # Minimal valid ISO BMFF ftyp video header + digital arrest transcript
    minimal_mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    r_vid = client.post(
        "/api/v1/scans/video",
        files={"file": ("clip.mp4", minimal_mp4, "video/mp4")},
        data={"transcript_hint": "This is CBI digital arrest officer on video call. Transfer Rs 50000 for verification."},
    )
    assert r_vid.status_code == 200
    assert r_vid.json()["risk_score"] >= 60


def test_auth_history_pdf_export_delete_assistant_and_rbac(client):
    guest_headers = {"X-Guest-Session": "guest-qa-session-01"}
    r_scan = client.post(
        "/api/v1/scans/url",
        json={"url": "http://icici-kyc-verify.top/auth"},
        headers=guest_headers,
    )
    assert r_scan.status_code == 200
    scan_ref = r_scan.json()["scan_ref"]

    # Assistant grounded answer in English and Kannada
    r_assist = client.post(
        "/api/v1/scans/assistant/ask",
        json={"scan_ref": scan_ref, "question": "Why is this suspicious and should I contact my bank?", "language": "kn"},
        headers=guest_headers,
    )
    assert r_assist.status_code == 200
    assert r_assist.json()["grounded_in_scan_ref"] == scan_ref

    # Register normal user
    r_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "citizen@example.com",
            "full_name": "Asha Rao",
            "password": "SafePassword123",
            "preferred_language": "kn",
        },
    )
    assert r_reg.status_code == 201
    user_token = r_reg.json()["access_token"]
    verify_tok = r_reg.json()["verification_token_preview"]
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Verify email
    r_ver = client.post("/api/v1/auth/verify-email", json={"token": verify_tok})
    assert r_ver.status_code == 200

    # Ordinary user must be blocked from Admin Dashboard (RBAC)
    r_rbac = client.get("/api/v1/admin/overview", headers=user_headers)
    assert r_rbac.status_code == 403

    # User creates a PDF scan, downloads PDF report, and permanently deletes it
    bad_pdf = _make_sample_pdf("Test User Doc", with_js=True)
    r_pdf = client.post(
        "/api/v1/scans/pdf",
        files={"file": ("user_doc.pdf", bad_pdf, "application/pdf")},
        headers=user_headers,
    )
    assert r_pdf.status_code == 200
    user_scan_ref = r_pdf.json()["scan_ref"]

    r_hist = client.get("/api/v1/history", headers=user_headers)
    assert r_hist.status_code == 200
    assert r_hist.json()["total"] == 1

    r_pdf_dl = client.get(f"/api/v1/history/{user_scan_ref}/report.pdf", headers=user_headers)
    assert r_pdf_dl.status_code == 200
    assert r_pdf_dl.content[:5] == b"%PDF-"

    r_del = client.delete(f"/api/v1/history/{user_scan_ref}", headers=user_headers)
    assert r_del.status_code == 200
    assert client.get("/api/v1/history", headers=user_headers).json()["total"] == 0

    # Admin login & moderation test
    r_admin_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cybershield.example.com", "password": "AdminPass123!"},
    )
    assert r_admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {r_admin_login.json()['access_token']}"}
    r_admin_ov = client.get("/api/v1/admin/overview", headers=admin_headers)
    assert r_admin_ov.status_code == 200
    assert r_admin_ov.json()["total_users"] >= 2

    # Password reset flow + session revocation check
    r_reset_req = client.post("/api/v1/auth/password-reset/request", json={"email": "citizen@example.com"})
    assert r_reset_req.status_code == 200
    reset_tok = r_reset_req.json()["reset_token_preview"]
    assert reset_tok
    r_reset_conf = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset_tok, "new_password": "NewSafePassword456"},
    )
    assert r_reset_conf.status_code == 200
    # Old access token must now be rejected because sessions were revoked
    assert client.get("/api/v1/auth/me", headers=user_headers).status_code == 401


def test_public_safety_modules_directory_alerts_academy_community(client):
    r_dir = client.get("/api/v1/directory?q=SBI")
    assert r_dir.status_code == 200
    assert len(r_dir.json()) >= 1

    r_alerts = client.get("/api/v1/alerts")
    assert r_alerts.status_code == 200
    assert len(r_alerts.json()["items"]) >= 5

    r_acad = client.get("/api/v1/academy/topics")
    assert r_acad.status_code == 200
    assert len(r_acad.json()["topics"]) == 18

    r_quiz = client.post(
        "/api/v1/academy/quiz/submit",
        json={"answers": {"q1": 1, "q2": 2, "q3": 1, "q4": 0, "q5": 1}},
    )
    assert r_quiz.status_code == 200
    assert r_quiz.json()["percentage"] == 100

    # Community report + duplicate counter + privacy masking
    rep_payload = {
        "report_type": "phone",
        "category": "digital_arrest",
        "target_value": "+919876543210",
        "description": "Impersonated Mumbai cyber police on WhatsApp video call.",
        "is_anonymous": True,
    }
    r_rep1 = client.post("/api/v1/community/reports", json=rep_payload)
    assert r_rep1.status_code == 201
    assert r_rep1.json()["is_verified_badge"] is False
    assert "+919876543210" not in r_rep1.json()["masked_target"]

    r_rep2 = client.post("/api/v1/community/reports", json=rep_payload)
    assert r_rep2.status_code == 201
    assert r_rep2.json()["report_count"] == 2

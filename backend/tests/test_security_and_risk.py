from __future__ import annotations

from app.risk_engine.scorer import compute_risk_score
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


def test_risk_scorer_deduplication_and_no_double_counting():
    ind_a = IndicatorItem(
        id="ind-1",
        dedup_key="brand_impersonation:sbi",
        correlation_group="brand_impersonation",
        title="SBI Impersonation",
        description="Test",
        severity="high",
        weight=75.0,
        confidence=0.9,
        source_reliability=0.9,
        freshness_factor=1.0,
        engine="Engine A",
        evidence="host=sbi-fake.top",
    )
    ind_dup = IndicatorItem(
        id="ind-2",
        dedup_key="brand_impersonation:sbi",
        correlation_group="brand_impersonation",
        title="SBI Impersonation Duplicate",
        description="Test",
        severity="high",
        weight=75.0,
        confidence=0.9,
        source_reliability=0.9,
        freshness_factor=1.0,
        engine="Engine B",
        evidence="host=sbi-fake.top",
    )

    single = compute_risk_score(
        [EngineCheckResult("e1", "Engine A", "completed", "local", 0.9, "ok", indicators=[ind_a])]
    )
    doubled = compute_risk_score(
        [
            EngineCheckResult("e1", "Engine A", "completed", "local", 0.9, "ok", indicators=[ind_a]),
            EngineCheckResult("e2", "Engine B", "completed", "local", 0.9, "ok", indicators=[ind_dup]),
        ]
    )
    assert len(doubled.deduplicated_indicators) == 1
    assert doubled.risk_score == single.risk_score


def test_cross_user_and_guest_idor_protection(client):
    guest_a = {"X-Guest-Session": "guest-alpha-001"}
    guest_b = {"X-Guest-Session": "guest-beta-002"}

    r_scan = client.post(
        "/api/v1/scans/url",
        json={"url": "http://sbi-kyc-update.top/login"},
        headers=guest_a,
    )
    assert r_scan.status_code == 200
    scan_ref = r_scan.json()["scan_ref"]

    # Guest B must NOT access, download PDF, or delete Guest A's scan
    assert client.get(f"/api/v1/history/{scan_ref}", headers=guest_b).status_code == 401
    assert client.get(f"/api/v1/history/{scan_ref}/report.pdf", headers=guest_b).status_code == 401
    assert client.delete(f"/api/v1/history/{scan_ref}", headers=guest_b).status_code == 401

    # Guest A CAN access and download PDF
    assert client.get(f"/api/v1/history/{scan_ref}", headers=guest_a).status_code == 200


def test_async_video_job_and_security_headers(client):
    minimal_mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    r_async = client.post(
        "/api/v1/scans/video/async",
        files={"file": ("async_clip.mp4", minimal_mp4, "video/mp4")},
        data={"transcript_hint": "Verify Aadhaar digital arrest Skype call immediately"},
    )
    assert r_async.status_code == 200
    assert r_async.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_async.headers.get("X-Frame-Options") == "DENY"

    job_id = r_async.json()["job_id"]
    r_job = client.get(f"/api/v1/scans/jobs/{job_id}")
    assert r_job.status_code == 200
    assert r_job.json()["status"] in {"queued", "processing", "completed"}


def test_chatgpt_style_multiturn_assistant_and_website_guide_pdf(client):
    # Turn 1: User says "hi" -> AI greets warmly
    r1 = client.post("/api/v1/scans/assistant/ask", json={"question": "hi", "language": "en"})
    assert r1.status_code == 200
    ans1 = r1.json()["answer"]
    assert "hello" in ans1.lower()

    # Turn 2: User says "need help" -> AI asks "what type"
    r2 = client.post(
        "/api/v1/scans/assistant/ask",
        json={
            "question": "need help",
            "language": "en",
            "history": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": ans1},
            ],
        },
    )
    assert r2.status_code == 200
    ans2 = r2.json()["answer"]
    assert "what type" in ans2.lower()

    # Turn 3: User answers "upi" -> AI gives actionable UPI guidance
    r3 = client.post(
        "/api/v1/scans/assistant/ask",
        json={
            "question": "upi",
            "language": "en",
            "history": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": ans1},
                {"role": "user", "content": "need help"},
                {"role": "assistant", "content": ans2},
            ],
        },
    )
    assert r3.status_code == 200
    assert "upi pin" in r3.json()["answer"].lower()

    # Website Complete Guide PDF endpoint returns valid %PDF- bytes
    r_pdf = client.get("/api/v1/guide.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.content[:5] == b"%PDF-"
    assert len(r_pdf.content) > 4000

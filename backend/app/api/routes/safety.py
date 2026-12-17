from __future__ import annotations

import hashlib
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import enforce_rate_limit, get_client_ip, get_optional_user, record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.models.models import CommunityReport, FeedbackEntry, ScanRecord, ThreatAlert, User, VerifiedContact
from app.schemas.safety import (
    CommunityReportCreate,
    CommunityReportOut,
    FeedbackCreate,
    QuizSubmission,
    ThreatAlertOut,
    VerifiedContactOut,
)
from app.services.academy_data import ACADEMY_QUIZ, ACADEMY_TOPICS
from app.services.guide_pdf import generate_platform_guide_pdf_bytes
from app.threat_intelligence.advisories import check_live_advisory_source_reachability

router = APIRouter(tags=["Public Safety & Awareness"])
settings = get_settings()


def _mask_target(report_type: str, raw_target: str) -> str:
    """Protect privacy and prevent unverified defamation by masking personal/raw targets."""
    cleaned = raw_target.strip()
    if report_type == "phone":
        digits = re.sub(r"\D+", "", cleaned)
        if len(digits) >= 6:
            return f"{digits[:3]}****{digits[-3:]}"
        return "***"
    if report_type == "upi":
        if "@" in cleaned:
            user_p, handle = cleaned.split("@", 1)
            prefix = user_p[:2] if len(user_p) >= 2 else "*"
            return f"{prefix}***@{handle}"
    if report_type == "message":
        return cleaned[:48] + ("..." if len(cleaned) > 48 else "")
    return cleaned[:90]


def _normalize_target_for_hash(report_type: str, target_value: str) -> str:
    cleaned = target_value.strip().lower()
    if report_type == "phone":
        digits = re.sub(r"\D+", "", cleaned)
        return digits[-10:] if len(digits) >= 10 else digits
    if report_type == "url":
        try:
            from app.core.ssrf import validate_and_normalize_url

            return validate_and_normalize_url(cleaned, resolve_dns=False).normalized_url
        except Exception:
            return cleaned
    return cleaned


@router.get("/dashboard/stats")
def public_platform_stats(db: Session = Depends(get_db)):
    """Real database-backed platform statistics (never fabricated numbers)."""
    total_scans = db.query(ScanRecord).count()
    high_risk_scans = (
        db.query(ScanRecord)
        .filter(ScanRecord.risk_category.in_(["HIGH_RISK", "CRITICAL_RISK"]))
        .count()
    )
    total_alerts = db.query(ThreatAlert).filter(ThreatAlert.is_active.is_(True)).count()
    verified_contacts = db.query(VerifiedContact).filter(VerifiedContact.is_active.is_(True)).count()
    community_reports = db.query(CommunityReport).count()

    # Breakdown by scan type and scam category from real rows
    all_scans = db.query(ScanRecord.scan_type, ScanRecord.scam_category, ScanRecord.risk_category).all()
    by_type: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_risk: dict[str, int] = {}
    for stype, scat, rcat in all_scans:
        by_type[stype] = by_type.get(stype, 0) + 1
        by_category[scat] = by_category.get(scat, 0) + 1
        by_risk[rcat] = by_risk.get(rcat, 0) + 1

    return {
        "total_scans": total_scans,
        "high_risk_detected": high_risk_scans,
        "active_official_alerts": total_alerts,
        "verified_directory_entries": verified_contacts,
        "community_reports_submitted": community_reports,
        "scans_by_type": by_type,
        "scans_by_category": by_category,
        "scans_by_risk": by_risk,
    }


@router.get("/alerts")
async def list_threat_alerts(
    category: str | None = None,
    severity: str | None = None,
    db: Session = Depends(get_db),
):
    query = db.query(ThreatAlert).filter(ThreatAlert.is_active.is_(True))
    if category:
        query = query.filter(ThreatAlert.category == category)
    if severity:
        query = query.filter(ThreatAlert.severity == severity)
    alerts = query.order_by(ThreatAlert.published_at.desc()).all()
    live_status = await check_live_advisory_source_reachability()
    last_updated = alerts[0].fetched_at if alerts else None

    return {
        "items": [
            ThreatAlertOut(
                id=a.id,
                title=a.title,
                category=a.category,
                severity=a.severity,
                summary=a.summary,
                safety_recommendation=a.safety_recommendation,
                source_name=a.source_name,
                source_url=a.source_url,
                is_official=a.is_official,
                published_at=a.published_at,
                fetched_at=a.fetched_at,
            )
            for a in alerts
        ],
        "last_updated": last_updated,
        "live_source_status": live_status,
    }


@router.get("/directory", response_model=list[VerifiedContactOut])
def search_verified_directory(
    q: str | None = Query(default=None, max_length=100),
    institution_type: str | None = Query(default=None, max_length=32),
    state: str | None = Query(default=None, max_length=80),
    city: str | None = Query(default=None, max_length=80),
    official_only: bool = False,
    db: Session = Depends(get_db),
):
    query = db.query(VerifiedContact).filter(VerifiedContact.is_active.is_(True))
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (VerifiedContact.name.ilike(like))
            | (VerifiedContact.services_description.ilike(like))
            | (VerifiedContact.state.ilike(like))
            | (VerifiedContact.city.ilike(like))
        )
    if institution_type:
        query = query.filter(VerifiedContact.institution_type == institution_type)
    if state:
        query = query.filter(
            (VerifiedContact.state.ilike(f"%{state.strip()}%"))
            | (VerifiedContact.state == "All India")
        )
    if city:
        query = query.filter(
            (VerifiedContact.city.ilike(f"%{city.strip()}%"))
            | (VerifiedContact.city == "National")
        )
    if official_only:
        query = query.filter(VerifiedContact.is_official_government.is_(True))

    rows = query.order_by(VerifiedContact.is_official_government.desc(), VerifiedContact.name.asc()).all()
    return [
        VerifiedContactOut(
            id=r.id,
            name=r.name,
            institution_type=r.institution_type,
            is_official_government=r.is_official_government,
            phone_number=r.phone_number,
            toll_free_number=r.toll_free_number,
            official_website=r.official_website,
            reporting_portal=r.reporting_portal,
            state=r.state,
            city=r.city,
            services_description=r.services_description,
            source_url=r.source_url,
            verified_at=r.verified_at,
        )
        for r in rows
    ]


@router.get("/academy/topics")
def get_academy_topics():
    return {
        "topics": ACADEMY_TOPICS,
        "quiz": [
            {
                "id": q["id"],
                "question": q["question"],
                "options": q["options"],
            }
            for q in ACADEMY_QUIZ
        ],
    }


@router.post("/academy/quiz/submit")
def submit_academy_quiz(payload: QuizSubmission):
    results = []
    score = 0
    for q in ACADEMY_QUIZ:
        qid = q["id"]
        chosen = payload.answers.get(qid)
        is_correct = chosen == q["correct_index"]
        if is_correct:
            score += 1
        results.append(
            {
                "id": qid,
                "chosen_index": chosen,
                "correct_index": q["correct_index"],
                "is_correct": is_correct,
                "explanation": q["explanation"],
            }
        )
    return {
        "score": score,
        "total": len(ACADEMY_QUIZ),
        "percentage": round((score / len(ACADEMY_QUIZ)) * 100),
        "results": results,
    }


@router.get("/community/reports", response_model=list[CommunityReportOut])
def list_community_reports(
    report_type: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
):
    query = db.query(CommunityReport).filter(CommunityReport.status != "rejected")
    if report_type:
        query = query.filter(CommunityReport.report_type == report_type)
    if status_filter:
        query = query.filter(CommunityReport.status == status_filter)

    rows = query.order_by(CommunityReport.created_at.desc()).limit(50).all()
    return [
        CommunityReportOut(
            id=r.id,
            report_type=r.report_type,
            category=r.category,
            masked_target=_mask_target(r.report_type, r.target_value),
            description=r.description[:400],
            status=r.status,
            is_verified_badge=r.status == "verified",
            verification_label=(
                "Moderator Verified Threat"
                if r.status == "verified"
                else "Unverified Community Report (Caution — Not Verified)"
            ),
            report_count=r.report_count,
            is_anonymous=r.is_anonymous,
            moderator_notes=r.moderator_notes,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post(
    "/community/reports",
    response_model=CommunityReportOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("community_report", 12))],
)
def submit_community_report(
    payload: CommunityReportCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    norm = _normalize_target_for_hash(payload.report_type, payload.target_value)
    target_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()

    existing = (
        db.query(CommunityReport)
        .filter(
            CommunityReport.report_type == payload.report_type,
            CommunityReport.target_hash == target_hash,
            CommunityReport.status != "rejected",
        )
        .first()
    )

    if existing:
        existing.report_count += 1
        db.commit()
        db.refresh(existing)
        report = existing
    else:
        report = CommunityReport(
            reporter_user_id=None if payload.is_anonymous else (user.id if user else None),
            is_anonymous=payload.is_anonymous or user is None,
            report_type=payload.report_type,
            category=payload.category.strip(),
            target_value=payload.target_value.strip(),
            target_hash=target_hash,
            description=payload.description.strip(),
            evidence_notes=payload.evidence_notes.strip(),
            status="unverified",
            report_count=1,
        )
        db.add(report)
        db.commit()
        db.refresh(report)

    record_audit_log(
        db,
        action="community_report_submitted",
        resource_type="community_report",
        resource_id=report.id,
        actor_user_id=user.id if (user and not payload.is_anonymous) else None,
        ip_address=get_client_ip(request),
    )

    return CommunityReportOut(
        id=report.id,
        report_type=report.report_type,
        category=report.category,
        masked_target=_mask_target(report.report_type, report.target_value),
        description=report.description[:400],
        status=report.status,
        is_verified_badge=report.status == "verified",
        verification_label=(
            "Moderator Verified Threat"
            if report.status == "verified"
            else "Unverified Community Report (Caution — Not Verified)"
        ),
        report_count=report.report_count,
        is_anonymous=report.is_anonymous,
        moderator_notes=report.moderator_notes,
        created_at=report.created_at,
    )


@router.post(
    "/feedback",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("feedback", 15))],
)
def submit_feedback(
    payload: FeedbackCreate,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    entry = FeedbackEntry(
        user_id=user.id if user else None,
        name=payload.name.strip(),
        email=payload.email.lower() if payload.email else None,
        topic=payload.topic,
        scan_ref=payload.scan_ref.strip() if payload.scan_ref else None,
        message=payload.message.strip(),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "message": "Thank you. Your feedback has been logged securely."}


@router.get("/guide.pdf")
def download_website_guide_pdf():
    """Serve the complete 100% accurate CyberShield AI Website Guide & How-To-Use PDF."""
    pdf_bytes = generate_platform_guide_pdf_bytes()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="CyberShield-AI-Complete-Guide.pdf"',
            "Cache-Control": "no-store",
        },
    )

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, record_audit_log, require_admin, require_moderator_or_admin
from app.core.config import get_settings
from app.core.database import get_db
from app.models.models import (
    AuditLog,
    CommunityReport,
    FeedbackEntry,
    ScanRecord,
    ThreatAlert,
    User,
    VerifiedContact,
)
from app.schemas.safety import (
    AdminUserUpdate,
    CommunityModerationUpdate,
    VerifiedContactCreate,
)

router = APIRouter(prefix="/admin", tags=["Administration & Moderation"])
settings = get_settings()


@router.get("/overview")
def admin_overview(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    total_users = db.query(User).count()
    total_scans = db.query(ScanRecord).count()
    high_or_critical = (
        db.query(ScanRecord)
        .filter(ScanRecord.risk_category.in_(["HIGH_RISK", "CRITICAL_RISK"]))
        .count()
    )
    pending_reports = (
        db.query(CommunityReport)
        .filter(CommunityReport.status.in_(["unverified", "under_review"]))
        .count()
    )

    all_scans = db.query(ScanRecord.scan_type, ScanRecord.risk_category).all()
    by_type: dict[str, int] = {}
    by_risk: dict[str, int] = {}
    for st, rc in all_scans:
        by_type[st] = by_type.get(st, 0) + 1
        by_risk[rc] = by_risk.get(rc, 0) + 1

    return {
        "total_users": total_users,
        "total_scans": total_scans,
        "threat_detections": high_or_critical,
        "pending_moderation_reports": pending_reports,
        "risk_distribution": by_risk,
        "scan_type_distribution": by_type,
        "integrations": settings.integration_status(),
    }


@router.get("/moderation/reports")
def admin_list_moderation_queue(
    status_filter: str | None = None,
    mod: User = Depends(require_moderator_or_admin),
    db: Session = Depends(get_db),
):
    query = db.query(CommunityReport)
    if status_filter:
        query = query.filter(CommunityReport.status == status_filter)
    rows = query.order_by(CommunityReport.created_at.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "report_type": r.report_type,
            "category": r.category,
            "target_value": r.target_value,
            "description": r.description,
            "evidence_notes": r.evidence_notes,
            "status": r.status,
            "report_count": r.report_count,
            "moderator_notes": r.moderator_notes,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.patch("/moderation/reports/{report_id}")
def admin_moderate_report(
    report_id: str,
    payload: CommunityModerationUpdate,
    request: Request,
    mod: User = Depends(require_moderator_or_admin),
    db: Session = Depends(get_db),
):
    report = db.query(CommunityReport).filter(CommunityReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    report.status = payload.status
    report.moderator_notes = payload.moderator_notes.strip()
    report.reviewed_by = mod.id
    report.reviewed_at = datetime.now(timezone.utc)
    db.commit()

    record_audit_log(
        db,
        action="community_report_moderated",
        resource_type="community_report",
        resource_id=report.id,
        actor_user_id=mod.id,
        ip_address=get_client_ip(request),
        details={"new_status": payload.status},
    )
    return {"id": report.id, "status": report.status, "moderator_notes": report.moderator_notes}


@router.post("/directory", status_code=status.HTTP_201_CREATED)
def admin_add_verified_contact(
    payload: VerifiedContactCreate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    contact = VerifiedContact(
        name=payload.name.strip(),
        institution_type=payload.institution_type,
        is_official_government=payload.is_official_government,
        phone_number=payload.phone_number,
        toll_free_number=payload.toll_free_number,
        official_website=payload.official_website.strip(),
        reporting_portal=payload.reporting_portal,
        state=payload.state,
        city=payload.city,
        services_description=payload.services_description.strip(),
        source_url=payload.source_url.strip(),
    )
    db.add(contact)
    db.commit()
    db.refresh(contact)

    record_audit_log(
        db,
        action="verified_contact_created",
        resource_type="verified_contact",
        resource_id=contact.id,
        actor_user_id=admin.id,
        ip_address=get_client_ip(request),
    )
    return {"id": contact.id, "name": contact.name}


@router.delete("/directory/{contact_id}")
def admin_deactivate_verified_contact(
    contact_id: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    contact = db.query(VerifiedContact).filter(VerifiedContact.id == contact_id).first()
    if not contact:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Contact not found.")
    contact.is_active = False
    db.commit()
    record_audit_log(
        db,
        action="verified_contact_deactivated",
        resource_type="verified_contact",
        resource_id=contact.id,
        actor_user_id=admin.id,
        ip_address=get_client_ip(request),
    )
    return {"message": "Verified contact deactivated."}


@router.get("/users")
def admin_list_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.created_at.desc()).limit(100).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "is_verified": u.is_verified,
            "created_at": u.created_at,
        }
        for u in users
    ]


@router.patch("/users/{user_id}")
def admin_update_user(
    user_id: str,
    payload: AdminUserUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if user.id == admin.id and payload.is_active is False:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Admin cannot deactivate self.")

    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.is_verified is not None:
        user.is_verified = payload.is_verified
    if payload.is_active is False or payload.role is not None:
        from app.models.models import UserSession

        db.query(UserSession).filter(UserSession.user_id == user.id).update({"revoked": True})
    db.commit()

    record_audit_log(
        db,
        action="admin_user_updated",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=admin.id,
        ip_address=get_client_ip(request),
        severity="warning",
        details={"role": user.role, "is_active": user.is_active},
    )
    return {"id": user.id, "role": user.role, "is_active": user.is_active, "is_verified": user.is_verified}


@router.get("/audit-logs")
def admin_audit_logs(
    limit: int = 80,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(limit, 200)).all()
    return [
        {
            "id": l.id,
            "actor_user_id": l.actor_user_id,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "ip_address": l.ip_address,
            "severity": l.severity,
            "details": l.details_json,
            "created_at": l.created_at,
        }
        for l in logs
    ]


@router.get("/feedback")
def admin_feedback_list(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = db.query(FeedbackEntry).order_by(FeedbackEntry.created_at.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "topic": r.topic,
            "scan_ref": r.scan_ref,
            "message": r.message,
            "status": r.status,
            "created_at": r.created_at,
        }
        for r in rows
    ]

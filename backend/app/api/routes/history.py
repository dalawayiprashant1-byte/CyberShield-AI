from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_guest_session_id, get_optional_user
from app.core.database import get_db
from app.models.models import ScanRecord, User
from app.services.pdf_report import generate_scan_pdf_bytes
from app.services.scan_service import delete_stored_scan_file, serialize_scan_record

router = APIRouter(prefix="/history", tags=["Scan History & Reports"])


def _apply_owner_filter(query, user: User | None, guest_session_id: str | None):
    if user is not None:
        return query.filter(ScanRecord.user_id == user.id)
    if guest_session_id:
        return query.filter(ScanRecord.user_id.is_(None), ScanRecord.guest_session_id == guest_session_id)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Sign in or supply a guest session header to access scan history.",
    )


def _assert_scan_access(record: ScanRecord, user: User | None, guest_session_id: str | None) -> None:
    if user is not None:
        if record.user_id == user.id or user.role == "admin":
            return
        if record.user_id is None and guest_session_id and record.guest_session_id == guest_session_id:
            return
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to this scan record.")
    if record.user_id is None and guest_session_id and record.guest_session_id == guest_session_id:
        return
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required for this scan.")


@router.get("")
def list_history(
    q: str | None = Query(default=None, max_length=120),
    scan_type: str | None = Query(default=None, max_length=24),
    risk_category: str | None = Query(default=None, max_length=32),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    query = _apply_owner_filter(db.query(ScanRecord), user, guest_session_id)

    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (ScanRecord.title.ilike(like))
            | (ScanRecord.input_summary.ilike(like))
            | (ScanRecord.scan_ref.ilike(like))
        )
    if scan_type:
        query = query.filter(ScanRecord.scan_type == scan_type)
    if risk_category:
        query = query.filter(ScanRecord.risk_category == risk_category)
    if date_from:
        query = query.filter(ScanRecord.created_at >= date_from)
    if date_to:
        query = query.filter(ScanRecord.created_at <= date_to)

    total = query.count()
    items = query.order_by(ScanRecord.created_at.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [serialize_scan_record(item) for item in items],
    }


@router.get("/{scan_ref}")
def get_history_item(
    scan_ref: str,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    record = db.query(ScanRecord).filter(ScanRecord.scan_ref == scan_ref.strip()).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    _assert_scan_access(record, user, guest_session_id)
    return serialize_scan_record(record)


@router.get("/{scan_ref}/report.pdf")
def download_scan_pdf(
    scan_ref: str,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    record = db.query(ScanRecord).filter(ScanRecord.scan_ref == scan_ref.strip()).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    _assert_scan_access(record, user, guest_session_id)

    pdf_bytes = generate_scan_pdf_bytes(record)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="CyberShield-Report-{record.scan_ref}.pdf"',
            "Cache-Control": "no-store",
        },
    )


@router.delete("/{scan_ref}")
def delete_history_item(
    scan_ref: str,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    record = db.query(ScanRecord).filter(ScanRecord.scan_ref == scan_ref.strip()).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    _assert_scan_access(record, user, guest_session_id)
    delete_stored_scan_file(record)
    db.delete(record)
    db.commit()
    return {"message": f"Scan {scan_ref} and any associated stored file were permanently deleted."}


@router.delete("")
def clear_all_history(
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    query = _apply_owner_filter(db.query(ScanRecord), user, guest_session_id)
    records = query.all()
    count = len(records)
    for rec in records:
        delete_stored_scan_file(rec)
        db.delete(rec)
    db.commit()
    return {"message": f"Permanently deleted {count} scan record(s) and associated files."}

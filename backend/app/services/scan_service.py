from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from fastapi import UploadFile
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import utcnow
from app.models.models import ScanRecord, User
from app.risk_engine.recommendations import build_recommendations
from app.risk_engine.scorer import compute_risk_score
from app.threat_intelligence.base import EngineCheckResult

DISCLAIMER_TEXT = (
    "Automated risk assessment only — never a 100% guarantee of safety or a legal determination. "
    "Always verify financial or credential requests through verified official channels."
)


async def read_validated_upload(file: UploadFile, max_bytes: int) -> tuple[bytes, str]:
    """Read an uploaded file stream safely with strict byte-size enforcement and sanitized filename."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 64 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Uploaded file exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.")
        chunks.append(chunk)

    data = b"".join(chunks)
    if not data:
        raise ValueError("Uploaded file is empty.")

    raw_name = Path(file.filename or "uploaded_file").name
    safe_name = "".join(c if c.isalnum() or c in {".", "-", "_"} else "_" for c in raw_name)[:120]
    if not safe_name:
        safe_name = "uploaded_file"
    return data, safe_name


def persist_quarantined_file_if_needed(
    data: bytes,
    scan_ref: str,
    ext: str,
    save_to_history: bool,
) -> str | None:
    """Only retain quarantined bytes if user explicitly saves history; never execute."""
    if not save_to_history:
        return None
    settings = get_settings()
    target_dir = Path(settings.upload_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_ext = "".join(c for c in ext.lower() if c.isalnum())[:10] or "bin"
    out_path = target_dir / f"{scan_ref}.{safe_ext}.quarantine"
    out_path.write_bytes(data)
    return str(out_path)


def delete_stored_scan_file(scan: ScanRecord) -> None:
    """Permanently wipe any stored quarantined file associated with a scan record."""
    if scan.stored_file_path:
        try:
            p = Path(scan.stored_file_path)
            if p.exists() and p.is_file():
                os.remove(p)
        except OSError:
            pass


def finalize_and_store_scan(
    db: Session,
    *,
    scan_type: str,
    title: str,
    input_summary: str,
    engines: list[EngineCheckResult],
    ai_payload: dict,
    scam_category: str,
    user: User | None,
    guest_session_id: str | None,
    save_to_history: bool,
    external_intel_used: bool,
    file_sha256: str | None = None,
    stored_file_path: str | None = None,
) -> dict:
    """Score multi-engine outputs, build multilingual recommendations, and persist scan history."""
    settings = get_settings()
    scored = compute_risk_score(engines, ai_scam_category=scam_category)
    recommendations = build_recommendations(
        scam_category=scam_category,
        indicators=scored.deduplicated_indicators,
        risk_score=scored.risk_score,
    )

    scan_ref = f"CS-{secrets.token_hex(4).upper()}"
    should_save = bool(save_to_history and (user.save_scan_history if user else True))
    expires_at = (
        utcnow() + timedelta(hours=settings.guest_scan_retention_hours)
        if user is None
        else utcnow() + timedelta(days=settings.default_user_retention_days)
    )

    engine_dicts = [e.to_engine_report() for e in engines]
    # Serialize datetimes inside engines_json cleanly for SQLite/PostgreSQL JSON columns
    serializable_engines = []
    for ed in engine_dicts:
        copy = dict(ed)
        if hasattr(copy.get("checked_at"), "isoformat"):
            copy["checked_at"] = copy["checked_at"].isoformat()
        serializable_engines.append(copy)

    record = ScanRecord(
        scan_ref=scan_ref,
        user_id=user.id if (user and should_save) else None,
        guest_session_id=guest_session_id if (user is None and should_save) else None,
        scan_type=scan_type,
        title=title[:250],
        input_summary=input_summary[:500],
        stored_file_path=stored_file_path if should_save else None,
        file_sha256=file_sha256,
        risk_score=scored.risk_score,
        risk_category=scored.risk_category,
        confidence_level=scored.confidence_level,
        scam_category=scam_category,
        summary_en=ai_payload["summary_en"],
        summary_kn=ai_payload["summary_kn"],
        summary_hi=ai_payload["summary_hi"],
        indicators_json=scored.deduplicated_indicators,
        engines_json=serializable_engines,
        recommendations_json=recommendations,
        ai_analysis_json=ai_payload,
        uncertainty_notice=scored.uncertainty_notice,
        external_intel_used=external_intel_used,
        saved_by_user=should_save,
        expires_at=expires_at,
    )

    if should_save:
        db.add(record)
        db.commit()
        db.refresh(record)
    else:
        # Still provide transient response without retaining DB or file trace
        delete_stored_scan_file(record)
        record.id = f"ephemeral-{scan_ref}"
        record.created_at = utcnow()

    return serialize_scan_record(record, scored_override=scored)


def serialize_scan_record(record: ScanRecord, scored_override=None) -> dict:
    """Format a ScanRecord ORM model into the standardized ScanResultResponse payload."""
    color_map = {
        "LOW_RISK": ("green", "LOW RISK"),
        "CAUTION": ("yellow_green", "CAUTION"),
        "MEDIUM_RISK": ("orange", "MEDIUM RISK — BE CAREFUL"),
        "HIGH_RISK": ("red", "HIGH RISK — DANGEROUS"),
        "CRITICAL_RISK": ("dark_red", "CRITICAL RISK — SEVERE THREAT"),
    }
    risk_color, risk_label = color_map.get(record.risk_category, ("orange", "CAUTION"))
    engines = record.engines_json or []
    sources_checked = (
        scored_override.sources_checked
        if scored_override
        else [e.get("engine_name", "") for e in engines if e.get("status") == "completed"]
    )
    sources_unavailable = (
        scored_override.sources_unavailable
        if scored_override
        else [
            f"{e.get('engine_name', '')} ({e.get('status')}: {e.get('error_reason') or e.get('status')})"
            for e in engines
            if e.get("status") != "completed"
        ]
    )

    return {
        "id": record.id,
        "scan_ref": record.scan_ref,
        "scan_type": record.scan_type,
        "title": record.title,
        "input_summary": record.input_summary,
        "risk_score": record.risk_score,
        "risk_category": record.risk_category,
        "risk_color": risk_color,
        "risk_label": risk_label,
        "confidence_level": record.confidence_level,
        "scam_category": record.scam_category,
        "summary_en": record.summary_en,
        "summary_kn": record.summary_kn,
        "summary_hi": record.summary_hi,
        "indicators": record.indicators_json or [],
        "engines": engines,
        "sources_checked": sources_checked,
        "sources_unavailable": sources_unavailable,
        "recommendations": record.recommendations_json,
        "ai_analysis": record.ai_analysis_json,
        "uncertainty_notice": record.uncertainty_notice,
        "disclaimer": DISCLAIMER_TEXT,
        "external_intel_used": record.external_intel_used,
        "saved_by_user": record.saved_by_user,
        "created_at": record.created_at,
    }

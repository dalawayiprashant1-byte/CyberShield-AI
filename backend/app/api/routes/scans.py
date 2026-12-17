from __future__ import annotations

import secrets

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.ai.assistant import answer_scan_question
from app.api.deps import (
    enforce_rate_limit,
    get_client_ip,
    get_guest_session_id,
    get_optional_user,
    record_audit_log,
)
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.ssrf import SSRFBlockedError
from app.models.models import ScanJob, ScanRecord, User
from app.scanners.image_scanner import scan_image_bytes
from app.scanners.message_scanner import scan_message_content
from app.scanners.pdf_scanner import scan_pdf_bytes
from app.scanners.phone_scanner import scan_phone_number
from app.scanners.qr_scanner import scan_qr_image_bytes
from app.scanners.upi_scanner import scan_upi_request
from app.scanners.url_scanner import scan_url_target
from app.scanners.video_scanner import scan_video_bytes
from app.schemas.scan import (
    AssistantAnswerResponse,
    AssistantQuestionRequest,
    MessageScanRequest,
    PhoneScanRequest,
    ScanJobStatusResponse,
    ScanResultResponse,
    UPIScanRequest,
    URLScanRequest,
)
from app.services.scan_service import (
    finalize_and_store_scan,
    persist_quarantined_file_if_needed,
    read_validated_upload,
    serialize_scan_record,
)

router = APIRouter(prefix="/scans", tags=["Threat Scanners"])
settings = get_settings()


@router.get("/integrations")
def get_integrations_status():
    """Return honest configuration & readiness status of external AI and threat intel engines."""
    return {
        "integrations": settings.integration_status(),
        "privacy_notice": (
            "External URL/AI/hash lookups only run if configured AND consented. "
            "Private uploaded files are NEVER uploaded to public malware databases."
        ),
    }


@router.post(
    "/url",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_url(
    payload: URLScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    allow_ext = payload.allow_external_lookup or bool(user and user.allow_external_intel)
    try:
        title, summary, engines, meta = await scan_url_target(
            payload.url, db=db, allow_external_lookup=allow_ext
        )
    except SSRFBlockedError as exc:
        record_audit_log(
            db,
            action="ssrf_blocked_url",
            resource_type="scan",
            actor_user_id=user.id if user else None,
            ip_address=get_client_ip(request),
            severity="warning",
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return finalize_and_store_scan(
        db,
        scan_type="url",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=payload.save_to_history,
        external_intel_used=allow_ext,
    )


@router.post(
    "/phone",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_phone(
    payload: PhoneScanRequest,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    title, summary, engines, meta = await scan_phone_number(
        payload.phone_number, payload.country_hint, db
    )
    return finalize_and_store_scan(
        db,
        scan_type="phone",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=payload.save_to_history,
        external_intel_used=False,
    )


@router.post(
    "/upi",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_upi(
    payload: UPIScanRequest,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    title, summary, engines, meta = await scan_upi_request(
        payload.upi_id, payload.request_type, payload.amount_inr, payload.note, db
    )
    return finalize_and_store_scan(
        db,
        scan_type="upi",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=payload.save_to_history,
        external_intel_used=False,
    )


@router.post(
    "/message",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_message(
    payload: MessageScanRequest,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    allow_ext = payload.allow_external_lookup or bool(user and user.allow_external_intel)
    title, summary, engines, meta = await scan_message_content(
        payload.content,
        payload.channel,
        payload.sender,
        db,
        allow_external_lookup=allow_ext,
    )
    return finalize_and_store_scan(
        db,
        scan_type="message",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=payload.save_to_history,
        external_intel_used=allow_ext,
    )


@router.post(
    "/pdf",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_pdf(
    file: UploadFile = File(...),
    allow_external_lookup: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    try:
        data, safe_name = await read_validated_upload(file, settings.max_upload_bytes)
        allow_ext = allow_external_lookup or bool(user and user.allow_external_intel)
        title, summary, engines, meta = await scan_pdf_bytes(
            data, safe_name, db=db, allow_external_lookup=allow_ext
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    should_save = bool(save_to_history and (user.save_scan_history if user else True))
    q_path = persist_quarantined_file_if_needed(
        data, f"PDF-{secrets.token_hex(4).upper()}", "pdf", should_save
    )
    return finalize_and_store_scan(
        db,
        scan_type="pdf",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=save_to_history,
        external_intel_used=allow_ext,
        file_sha256=meta.get("file_sha256"),
        stored_file_path=q_path,
    )


@router.post(
    "/image",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_image(
    file: UploadFile = File(...),
    caption: str = Form(default=""),
    allow_external_lookup: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    try:
        data, safe_name = await read_validated_upload(file, settings.max_upload_bytes)
        allow_ext = allow_external_lookup or bool(user and user.allow_external_intel)
        title, summary, engines, meta = await scan_image_bytes(
            data,
            safe_name,
            db=db,
            allow_external_lookup=allow_ext,
            context_caption=caption[:2000],
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    should_save = bool(save_to_history and (user.save_scan_history if user else True))
    ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "img"
    q_path = persist_quarantined_file_if_needed(
        data, f"IMG-{secrets.token_hex(4).upper()}", ext, should_save
    )
    return finalize_and_store_scan(
        db,
        scan_type="image",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=save_to_history,
        external_intel_used=allow_ext,
        file_sha256=meta.get("file_sha256"),
        stored_file_path=q_path,
    )


@router.post(
    "/qr",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_qr(
    file: UploadFile = File(...),
    allow_external_lookup: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    try:
        data, safe_name = await read_validated_upload(file, settings.max_upload_bytes)
        allow_ext = allow_external_lookup or bool(user and user.allow_external_intel)
        title, summary, engines, meta = await scan_qr_image_bytes(
            data, safe_name, db=db, allow_external_lookup=allow_ext
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    should_save = bool(save_to_history and (user.save_scan_history if user else True))
    ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "qr"
    q_path = persist_quarantined_file_if_needed(
        data, f"QR-{secrets.token_hex(4).upper()}", ext, should_save
    )
    return finalize_and_store_scan(
        db,
        scan_type="qr",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=save_to_history,
        external_intel_used=allow_ext,
        file_sha256=meta.get("file_sha256"),
        stored_file_path=q_path,
    )


@router.post(
    "/video",
    response_model=ScanResultResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_video(
    file: UploadFile = File(...),
    transcript_hint: str = Form(default=""),
    allow_external_lookup: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    try:
        data, safe_name = await read_validated_upload(file, settings.max_video_bytes)
        allow_ext = allow_external_lookup or bool(user and user.allow_external_intel)
        title, summary, engines, meta = await scan_video_bytes(
            data, safe_name, transcript_hint[:6000], db=db, allow_external_lookup=allow_ext
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    should_save = bool(save_to_history and (user.save_scan_history if user else True))
    ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "mp4"
    q_path = persist_quarantined_file_if_needed(
        data, f"VID-{secrets.token_hex(4).upper()}", ext, should_save
    )
    return finalize_and_store_scan(
        db,
        scan_type="video",
        title=title,
        input_summary=summary,
        engines=engines,
        ai_payload=meta["ai"],
        scam_category=meta["scam_category"],
        user=user,
        guest_session_id=guest_session_id,
        save_to_history=save_to_history,
        external_intel_used=allow_ext,
        file_sha256=meta.get("file_sha256"),
        stored_file_path=q_path,
    )


async def _run_video_background_job(
    job_id: str,
    data: bytes,
    safe_name: str,
    transcript_hint: str,
    allow_ext: bool,
    save_to_history: bool,
    user_id: str | None,
    guest_session_id: str | None,
) -> None:
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return
        job.status = "processing"
        job.progress = 35
        job.status_message = "Extracting video frames, QR codes, and transcript signals..."
        db.commit()

        user = db.query(User).filter(User.id == user_id).first() if user_id else None
        title, summary, engines, meta = await scan_video_bytes(
            data, safe_name, transcript_hint[:6000], db=db, allow_external_lookup=allow_ext
        )
        job.progress = 80
        job.status_message = "Computing explainable risk score..."
        db.commit()

        result_dict = finalize_and_store_scan(
            db,
            scan_type="video",
            title=title,
            input_summary=summary,
            engines=engines,
            ai_payload=meta["ai"],
            scam_category=meta["scam_category"],
            user=user,
            guest_session_id=guest_session_id,
            save_to_history=save_to_history,
            external_intel_used=allow_ext,
            file_sha256=meta.get("file_sha256"),
        )
        job.status = "completed"
        job.progress = 100
        job.status_message = "Scan completed."
        if save_to_history:
            job.scan_record_id = result_dict["id"]
        db.commit()
    except Exception as exc:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if job:
            job.status = "failed"
            job.progress = 100
            job.error_message = str(exc)
            job.status_message = "Background scan failed."
            db.commit()
    finally:
        db.close()


@router.post(
    "/video/async",
    response_model=ScanJobStatusResponse,
    dependencies=[Depends(enforce_rate_limit("scan", settings.scan_rate_limit_per_minute))],
)
async def scan_video_async(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    transcript_hint: str = Form(default=""),
    allow_external_lookup: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    try:
        data, safe_name = await read_validated_upload(file, settings.max_video_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    allow_ext = allow_external_lookup or bool(user and user.allow_external_intel)
    job = ScanJob(
        status="queued",
        progress=10,
        status_message="Video uploaded; queued for isolated frame & transcript inspection.",
        scan_type="video",
        user_id=user.id if user else None,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    background_tasks.add_task(
        _run_video_background_job,
        job.id,
        data,
        safe_name,
        transcript_hint,
        allow_ext,
        save_to_history,
        user.id if user else None,
        guest_session_id,
    )
    return ScanJobStatusResponse(
        job_id=job.id,
        status=job.status,
        progress=job.progress,
        status_message=job.status_message,
        scan_type=job.scan_type,
    )


@router.get("/jobs/{job_id}", response_model=ScanJobStatusResponse)
def get_scan_job(
    job_id: str,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found.")
    if job.user_id and (user is None or (user.id != job.user_id and user.role != "admin")):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to this scan job.")

    result = None
    if job.scan_record_id:
        record = db.query(ScanRecord).filter(ScanRecord.id == job.scan_record_id).first()
        if record:
            result = serialize_scan_record(record)

    return ScanJobStatusResponse(
        job_id=job.id,
        status=job.status,  # type: ignore[arg-type]
        progress=job.progress,
        status_message=job.status_message,
        scan_type=job.scan_type,
        result=result,
        error_message=job.error_message,
    )


@router.post("/assistant/ask", response_model=AssistantAnswerResponse)
async def ask_ai_assistant(
    payload: AssistantQuestionRequest,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
    guest_session_id: str | None = Depends(get_guest_session_id),
):
    scan = None
    if payload.scan_ref:
        scan = db.query(ScanRecord).filter(ScanRecord.scan_ref == payload.scan_ref.strip()).first()
        if scan:
            # Verify ownership before exposing scan evidence
            if scan.user_id:
                if user is None or (user.id != scan.user_id and user.role != "admin"):
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized for this scan.")
            elif scan.guest_session_id and guest_session_id and scan.guest_session_id != guest_session_id:
                if user is None or user.role != "admin":
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized for this guest scan.")

    answer = await answer_scan_question(
        payload.question,
        payload.language,
        scan,
        history=[{"role": h.role, "content": h.content} for h in payload.history],
    )
    return AssistantAnswerResponse(**answer)

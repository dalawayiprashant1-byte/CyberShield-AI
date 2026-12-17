from __future__ import annotations

import hashlib
import os
import re
import tempfile

import cv2
from sqlalchemy.orm import Session

from app.ai.classifier import classify_with_ai_and_heuristics
from app.core.config import get_settings
from app.scanners.url_scanner import scan_url_target
from app.core.ssrf import SSRFBlockedError
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem
from app.threat_intelligence.clamav import scan_bytes_with_clamav
from app.threat_intelligence.virustotal import check_virustotal_file_hash


URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)


def is_valid_video_magic(data: bytes) -> bool:
    if len(data) < 12:
        return False
    # MP4 / MOV ISO Base Media File Format ('ftyp' at byte offset 4)
    if data[4:8] == b"ftyp":
        return True
    # WebM / Matroska EBML header
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return True
    # AVI RIFF
    if data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        return True
    return False


async def scan_video_bytes(
    data: bytes,
    filename: str,
    transcript_hint: str,
    db: Session,
    allow_external_lookup: bool = False,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Safely inspect video container metadata, sample keyframes for QR codes, and analyze transcript."""
    if not is_valid_video_magic(data):
        raise ValueError("Invalid video magic bytes: only MP4, MOV, WebM, or AVI containers are allowed.")

    sha256 = hashlib.sha256(data).hexdigest()
    settings = get_settings()

    frame_qr_payloads: list[str] = []
    duration_sec = 0.0
    fps = 0.0
    frame_count = 0
    resolution = "unknown"
    sampled_frames = 0
    video_err: str | None = None

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".mp4")
        with os.fdopen(fd, "wb") as f:
            f.write(data)

        cap = cv2.VideoCapture(tmp_path)
        if not cap.isOpened():
            video_err = "Could not decode video stream via OpenCV."
        else:
            fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
            frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
            h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
            if w and h:
                resolution = f"{w}x{h}"
            if fps > 0 and frame_count > 0:
                duration_sec = round(frame_count / fps, 2)

            detector = cv2.QRCodeDetector()
            step = max(1, frame_count // 10) if frame_count > 0 else 15
            max_samples = 10
            pos = 0
            while sampled_frames < max_samples and (frame_count == 0 or pos < frame_count):
                cap.set(cv2.CAP_PROP_POS_FRAMES, pos)
                ok, frame = cap.read()
                if not ok or frame is None:
                    break
                sampled_frames += 1
                try:
                    txt, _pts, _ = detector.detectAndDecode(frame)
                    if txt and txt.strip():
                        frame_qr_payloads.append(txt.strip())
                except Exception:
                    pass
                pos += step
            cap.release()
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    frame_qr_payloads = list(dict.fromkeys(frame_qr_payloads))
    video_indicators: list[IndicatorItem] = []

    for idx, qr in enumerate(frame_qr_payloads):
        if qr.lower().startswith(("http://", "https://")):
            try:
                _t, _s, sub_engines, _m = await scan_url_target(
                    qr, db=db, allow_external_lookup=allow_external_lookup
                )
                for se in sub_engines:
                    if se.engine_id == "url_structural":
                        for ind in se.indicators:
                            video_indicators.append(
                                IndicatorItem(
                                    id=f"vid-qr-{idx}-{ind.id}",
                                    dedup_key=ind.dedup_key,
                                    correlation_group=ind.correlation_group,
                                    title=f"Video Frame QR Link: {ind.title}",
                                    description=f"QR found inside video frame ('{qr}') triggered: {ind.description}",
                                    severity=ind.severity,
                                    weight=ind.weight,
                                    confidence=ind.confidence,
                                    source_reliability=ind.source_reliability,
                                    freshness_factor=ind.freshness_factor,
                                    engine="Video Frame & QR Inspector",
                                    evidence=qr,
                                )
                            )
            except SSRFBlockedError:
                pass
        elif qr.lower().startswith("upi://"):
            video_indicators.append(
                IndicatorItem(
                    id=f"vid-qr-upi-{idx}",
                    dedup_key="qr:upi_payment_code",
                    correlation_group="payment_collect_risk",
                    title="UPI Payment QR Displayed in Video Frame",
                    description=f"Video displays UPI QR ({qr[:100]}). Never scan a QR code from a video to receive prizes or refunds.",
                    severity="medium",
                    weight=44.0,
                    confidence=0.9,
                    source_reliability=0.9,
                    freshness_factor=1.0,
                    engine="Video Frame & QR Inspector",
                    evidence=qr[:140],
                )
            )

    # Extract URLs from provided transcript/spoken text
    for idx, u in enumerate(URL_RE.findall(transcript_hint)[:3]):
        try:
            _t, _s, sub_engines, _m = await scan_url_target(
                u, db=db, allow_external_lookup=allow_external_lookup
            )
            for se in sub_engines:
                if se.engine_id == "url_structural":
                    for ind in se.indicators:
                        video_indicators.append(
                            IndicatorItem(
                                id=f"vid-txt-url-{idx}-{ind.id}",
                                dedup_key=ind.dedup_key,
                                correlation_group=ind.correlation_group,
                                title=f"Transcript Link: {ind.title}",
                                description=ind.description,
                                severity=ind.severity,
                                weight=ind.weight,
                                confidence=ind.confidence,
                                source_reliability=ind.source_reliability,
                                freshness_factor=ind.freshness_factor,
                                engine="Video Frame & QR Inspector",
                                evidence=u,
                            )
                        )
        except SSRFBlockedError:
            pass

    frame_engine = EngineCheckResult(
        engine_id="video_frame_inspector",
        engine_name="Video Frame & QR Inspector",
        status="completed" if not video_err else "error",
        source="OpenCV Keyframe & QR Analyzer",
        confidence=0.82 if not video_err else 0.2,
        raw_summary=(
            f"Inspected {sampled_frames} sampled frame(s) ({resolution}, {duration_sec}s, {fps:.1f} FPS); "
            f"QR codes detected={len(frame_qr_payloads)}."
            if not video_err
            else video_err
        ),
        indicators=video_indicators,
        error_reason=video_err,
        metadata={
            "resolution": resolution,
            "duration_seconds": duration_sec,
            "sampled_frames": sampled_frames,
            "qr_payloads": frame_qr_payloads,
            "sha256": sha256,
        },
    )

    # Speech-to-text & deepfake indicator boundary (never falsifies authenticity claims)
    stt_configured = bool(settings.whisper_api_enabled and settings.openai_api_key.strip())
    if transcript_hint.strip():
        stt_engine = EngineCheckResult(
            engine_id="video_stt",
            engine_name="Video Transcript & Speech Analyzer",
            status="completed",
            source="User-Submitted Transcript / Spoken Context",
            confidence=0.78,
            raw_summary="Analyzed supplied spoken transcript text. Note: automated checks cannot conclusively prove video authenticity or deepfake status.",
        )
    elif not stt_configured:
        stt_engine = EngineCheckResult(
            engine_id="video_stt",
            engine_name="Video Transcript & Speech Analyzer",
            status="unavailable",
            source="Whisper Speech-to-Text (Unconfigured)",
            confidence=0.0,
            raw_summary="Automatic audio speech-to-text is not configured (WHISPER_API_ENABLED=false); paste spoken audio notes or transcript to analyze speech claims.",
            error_reason="WHISPER_API_ENABLED=false or OPENAI_API_KEY missing.",
        )
    else:
        stt_engine = EngineCheckResult(
            engine_id="video_stt",
            engine_name="Video Transcript & Speech Analyzer",
            status="skipped",
            source="Whisper Speech-to-Text (Demuxer Optional)",
            confidence=0.0,
            raw_summary="Audio track transcription skipped without external media upload consent or ffmpeg demuxer.",
            error_reason="Audio extraction requires ffmpeg + external upload consent.",
        )

    deepfake_engine = EngineCheckResult(
        engine_id="deepfake_advisory",
        engine_name="Impersonation & Deepfake Indicator Guard",
        status="completed",
        source="Heuristic Behavioral Guard (Cannot conclusively verify authenticity)",
        confidence=0.6,
        raw_summary=(
            "Important: No automated AI detector can conclusively establish whether a video is genuine or synthetic. "
            "Always verify urgent money or arrest demands through an independently known contact."
        ),
    )

    clam_engine = scan_bytes_with_clamav(data, filename)
    vt_engine = await check_virustotal_file_hash(sha256, allow_external_lookup)

    combined_text = "\n".join(
        p for p in [f"Video Filename: {filename}", transcript_hint, "\n".join(frame_qr_payloads)] if p
    )
    ai_payload, ai_engine = await classify_with_ai_and_heuristics(
        combined_text,
        context_hint="Video call / clip scam and impersonation analysis",
        allow_external_lookup=allow_external_lookup,
    )

    return (
        f"Video Scan: {filename}",
        f"{filename} ({resolution}, {duration_sec}s)",
        [frame_engine, stt_engine, deepfake_engine, clam_engine, vt_engine, ai_engine],
        {"ai": ai_payload, "scam_category": ai_payload["scam_category"], "file_sha256": sha256},
    )

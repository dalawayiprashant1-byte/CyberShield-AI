from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import tempfile
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageOps

from app.ai.classifier import classify_with_ai_and_heuristics
from app.core.config import get_settings
from app.core.ssrf import SSRFBlockedError
from app.scanners.url_scanner import scan_url_target
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem
from app.threat_intelligence.clamav import scan_bytes_with_clamav
from app.threat_intelligence.virustotal import check_virustotal_file_hash
from sqlalchemy.orm import Session


# Decompression bomb guard (~25 MP max)
Image.MAX_IMAGE_PIXELS = 25_000_000


def is_valid_image_magic(data: bytes) -> bool:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if data.startswith(b"\xff\xd8\xff"):
        return True
    if data.startswith((b"GIF87a", b"GIF89a")):
        return True
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True
    if data.startswith(b"BM"):
        return True
    return False


def decode_qr_payloads_from_image_bytes(data: bytes) -> list[str]:
    """Safely decode one or more QR codes from raw image bytes using OpenCV."""
    arr = np.frombuffer(data, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    detector = cv2.QRCodeDetector()
    payloads: list[str] = []
    try:
        retval, decoded_info, _points, _straight = detector.detectAndDecodeMulti(img)
        if retval and decoded_info:
            for item in decoded_info:
                if item and item.strip():
                    payloads.append(item.strip())
    except Exception:
        pass

    if not payloads:
        try:
            text, _pts, _ = detector.detectAndDecode(img)
            if text and text.strip():
                payloads.append(text.strip())
        except Exception:
            pass

    return list(dict.fromkeys(payloads))


def _try_tesseract_ocr(img: Image.Image) -> tuple[str, str | None]:
    """Run local Tesseract OCR CLI safely if installed; returns (text, error_reason)."""
    settings = get_settings()
    exe = settings.tesseract_cmd.strip() or shutil.which("tesseract")
    if not exe or not Path(exe).exists():
        return "", "Tesseract OCR binary is not installed or TESSERACT_CMD is not configured."

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            img_path = Path(tmpdir) / "ocr_input.png"
            img.save(img_path, format="PNG")
            proc = subprocess.run(
                [exe, str(img_path), "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                return "", f"Tesseract exited with code {proc.returncode}"
            return proc.stdout.strip(), None
    except Exception as exc:
        return "", f"OCR execution failed: {type(exc).__name__}"


async def scan_image_bytes(
    data: bytes,
    filename: str,
    db: Session,
    allow_external_lookup: bool = False,
    context_caption: str = "",
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Analyze image integrity, metadata, embedded QR codes, optional OCR, AV, and scam text."""
    if not is_valid_image_magic(data):
        raise ValueError("Invalid image magic bytes: only PNG, JPEG, GIF, WEBP, or BMP images are allowed.")

    sha256 = hashlib.sha256(data).hexdigest()

    try:
        with Image.open(io.BytesIO(data)) as pil_img:
            pil_img = ImageOps.exif_transpose(pil_img)
            width, height = pil_img.size
            img_format = pil_img.format or "UNKNOWN"
            exif = pil_img.getexif()
            exif_tags = len(exif) if exif else 0
            ocr_img = pil_img.convert("RGB")
    except Image.DecompressionBombError as exc:
        raise ValueError("Image rejected: pixel dimensions exceed safe anti-bomb limit.") from exc
    except Exception as exc:
        raise ValueError(f"Corrupt or unreadable image file: {type(exc).__name__}") from exc

    qr_payloads = decode_qr_payloads_from_image_bytes(data)
    qr_indicators: list[IndicatorItem] = []
    for idx, payload in enumerate(qr_payloads):
        lower = payload.lower()
        if lower.startswith(("http://", "https://")):
            try:
                _t, _s, sub_engines, _m = await scan_url_target(
                    payload, db=db, allow_external_lookup=allow_external_lookup
                )
                for se in sub_engines:
                    if se.engine_id == "url_structural":
                        for ind in se.indicators:
                            qr_indicators.append(
                                IndicatorItem(
                                    id=f"img-qr-url-{idx}-{ind.id}",
                                    dedup_key=ind.dedup_key,
                                    correlation_group=ind.correlation_group,
                                    title=f"QR Code Link: {ind.title}",
                                    description=f"QR payload '{payload}' triggered: {ind.description}",
                                    severity=ind.severity,
                                    weight=ind.weight,
                                    confidence=ind.confidence,
                                    source_reliability=ind.source_reliability,
                                    freshness_factor=ind.freshness_factor,
                                    engine="Image & QR Code Inspector",
                                    evidence=f"qr_payload={payload}",
                                )
                            )
            except SSRFBlockedError:
                qr_indicators.append(
                    IndicatorItem(
                        id=f"img-qr-ssrf-{idx}",
                        dedup_key="url:internal_or_invalid_embedded_url",
                        correlation_group="url_obfuscation",
                        title="QR Code Targets Restricted or Internal Host",
                        description=f"Decoded QR URL '{payload}' points to an internal or invalid host.",
                        severity="medium",
                        weight=50.0,
                        confidence=0.88,
                        source_reliability=0.88,
                        freshness_factor=1.0,
                        engine="Image & QR Code Inspector",
                        evidence=payload,
                    )
                )
        elif lower.startswith("upi://"):
            qr_indicators.append(
                IndicatorItem(
                    id=f"img-qr-upi-{idx}",
                    dedup_key="qr:upi_payment_code",
                    correlation_group="payment_collect_risk",
                    title="Embedded UPI Payment QR Code Detected",
                    description=f"Image contains a UPI payment QR ('{payload[:100]}'). Remember: scanning a QR code sends money OUT, never in.",
                    severity="medium",
                    weight=36.0,
                    confidence=0.9,
                    source_reliability=0.92,
                    freshness_factor=1.0,
                    engine="Image & QR Code Inspector",
                    evidence=payload[:140],
                )
            )

    img_engine = EngineCheckResult(
        engine_id="image_inspector",
        engine_name="Image Integrity & QR Code Inspector",
        status="completed",
        source="Pillow + OpenCV QRCodeDetector",
        confidence=0.9,
        raw_summary=(
            f"Format={img_format}, dimensions={width}x{height}, EXIF tags={exif_tags}, "
            f"QR codes found={len(qr_payloads)}."
        ),
        indicators=qr_indicators,
        metadata={
            "format": img_format,
            "width": width,
            "height": height,
            "exif_tags": exif_tags,
            "qr_payloads": qr_payloads,
            "sha256": sha256,
        },
    )

    ocr_text, ocr_err = _try_tesseract_ocr(ocr_img)
    if ocr_err:
        ocr_engine = EngineCheckResult(
            engine_id="tesseract_ocr",
            engine_name="OCR Text Extractor",
            status="unavailable",
            source="Tesseract OCR (Not Installed)",
            confidence=0.0,
            raw_summary=f"OCR text extraction could not run: {ocr_err}",
            error_reason=ocr_err,
        )
    else:
        ocr_engine = EngineCheckResult(
            engine_id="tesseract_ocr",
            engine_name="OCR Text Extractor",
            status="completed",
            source="Local Tesseract OCR",
            confidence=0.82,
            raw_summary=f"Extracted {len(ocr_text)} character(s) of visible text from image.",
            metadata={"text_preview": ocr_text[:300]},
        )

    clam_engine = scan_bytes_with_clamav(data, filename)
    vt_engine = await check_virustotal_file_hash(sha256, allow_external_lookup)

    combined_text = "\n".join(
        p for p in [f"Filename: {filename}", context_caption, "\n".join(qr_payloads), ocr_text] if p
    )
    ai_payload, ai_engine = await classify_with_ai_and_heuristics(
        combined_text,
        context_hint="Screenshot / image scam analysis",
        allow_external_lookup=allow_external_lookup,
    )

    return (
        f"Image Scan: {filename}",
        f"{filename} ({img_format} {width}x{height}, QR={len(qr_payloads)})",
        [img_engine, ocr_engine, clam_engine, vt_engine, ai_engine],
        {
            "ai": ai_payload,
            "scam_category": ai_payload["scam_category"],
            "file_sha256": sha256,
            "qr_payloads": qr_payloads,
        },
    )

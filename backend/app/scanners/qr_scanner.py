from __future__ import annotations

import hashlib
from urllib.parse import parse_qs, urlparse

from sqlalchemy.orm import Session

from app.core.ssrf import SSRFBlockedError
from app.scanners.image_scanner import decode_qr_payloads_from_image_bytes, is_valid_image_magic
from app.scanners.phone_scanner import scan_phone_number
from app.scanners.upi_scanner import scan_upi_request
from app.scanners.url_scanner import scan_url_target
from app.scanners.message_scanner import scan_message_content
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


async def scan_qr_image_bytes(
    data: bytes,
    filename: str,
    db: Session,
    allow_external_lookup: bool = False,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Decode QR code(s) safely and chain decoded URL/UPI/phone payloads into specialized analyzers."""
    if not is_valid_image_magic(data):
        raise ValueError("Invalid image magic bytes for QR scan.")

    sha256 = hashlib.sha256(data).hexdigest()
    payloads = decode_qr_payloads_from_image_bytes(data)

    if not payloads:
        no_qr_engine = EngineCheckResult(
            engine_id="qr_decoder",
            engine_name="QR Code Payload Decoder",
            status="completed",
            source="OpenCV QRCodeDetector",
            confidence=0.85,
            raw_summary="No readable QR code was detected in the uploaded image.",
            metadata={"payloads": []},
        )
        return (
            f"QR Scan: {filename}",
            f"{filename} (No QR detected)",
            [no_qr_engine],
            {
                "ai": {
                    "provider": "local_qr_decoder",
                    "mode": "local_deterministic_fallback",
                    "scam_category": "benign_or_inconclusive",
                    "confidence": 0.7,
                    "manipulation_tactics": [],
                    "summary_en": "No QR code could be decoded from this image. Try cropping closer to the QR code with good contrast.",
                    "summary_kn": "ಈ ಚಿತ್ರದಲ್ಲಿ ಓದಬಹುದಾದ QR ಕೋಡ್ ಕಂಡುಬಂದಿಲ್ಲ.",
                    "summary_hi": "इस छवि में कोई पढ़ने योग्य QR कोड नहीं मिला।",
                    "error_reason": None,
                },
                "scam_category": "benign_or_inconclusive",
                "file_sha256": sha256,
            },
        )

    primary = payloads[0]
    lower = primary.lower()
    chained_engines: list[EngineCheckResult] = []
    meta_out: dict = {"ai": None, "scam_category": "phishing", "file_sha256": sha256, "qr_payloads": payloads}
    qr_indicators: list[IndicatorItem] = []

    if lower.startswith("upi://"):
        parsed = urlparse(primary)
        qs = parse_qs(parsed.query)
        pa = qs.get("pa", [""])[0]
        pn = qs.get("pn", [""])[0]
        am_raw = qs.get("am", [None])[0]
        tn = qs.get("tn", [None])[0]
        try:
            am_val = float(am_raw) if am_raw else None
        except ValueError:
            am_val = None

        qr_indicators.append(
            IndicatorItem(
                id="qr-upi-direction-warning",
                dedup_key="qr:upi_outbound_notice",
                correlation_group="payment_collect_risk",
                title="UPI Payment QR Code — Sends Money OUT",
                description=(
                    f"QR encodes payment to VPA '{pa}' (Payee label: '{pn or 'Unspecified'}', Amount: {am_raw or 'Open'}). "
                    "Never scan a QR code to receive money or refunds."
                ),
                severity="medium",
                weight=42.0,
                confidence=0.95,
                source_reliability=0.95,
                freshness_factor=1.0,
                engine="QR Code Payload Decoder",
                evidence=primary[:160],
            )
        )
        if pa:
            _t, _s, sub_engines, sub_meta = await scan_upi_request(pa, "qr", am_val, tn, db)
            chained_engines.extend(sub_engines)
            meta_out["ai"] = sub_meta["ai"]
            meta_out["scam_category"] = "upi_fraud"
    elif lower.startswith(("http://", "https://")):
        try:
            _t, _s, sub_engines, sub_meta = await scan_url_target(
                primary, db=db, allow_external_lookup=allow_external_lookup
            )
            chained_engines.extend(sub_engines)
            meta_out["ai"] = sub_meta["ai"]
            meta_out["scam_category"] = sub_meta["scam_category"]
        except SSRFBlockedError as exc:
            qr_indicators.append(
                IndicatorItem(
                    id="qr-blocked-url",
                    dedup_key="url:internal_or_invalid_embedded_url",
                    correlation_group="url_obfuscation",
                    title="QR Code Points to Restricted or Internal Address",
                    description=str(exc),
                    severity="high",
                    weight=72.0,
                    confidence=0.95,
                    source_reliability=0.95,
                    freshness_factor=1.0,
                    engine="QR Code Payload Decoder",
                    evidence=primary[:160],
                )
            )
    elif lower.startswith("tel:"):
        phone_val = primary[4:].strip()
        _t, _s, sub_engines, sub_meta = await scan_phone_number(phone_val, "IN", db)
        chained_engines.extend(sub_engines)
        meta_out["ai"] = sub_meta["ai"]
        meta_out["scam_category"] = sub_meta["scam_category"]
    else:
        _t, _s, sub_engines, sub_meta = await scan_message_content(
            primary, "other", None, db, allow_external_lookup=allow_external_lookup
        )
        chained_engines.extend(sub_engines)
        meta_out["ai"] = sub_meta["ai"]
        meta_out["scam_category"] = sub_meta["scam_category"]

    decoder_engine = EngineCheckResult(
        engine_id="qr_decoder",
        engine_name="QR Code Payload Decoder",
        status="completed",
        source="OpenCV QRCodeDetector",
        confidence=0.95,
        raw_summary=f"Decoded {len(payloads)} QR payload(s). Primary payload: {primary[:140]}",
        indicators=qr_indicators,
        metadata={"payloads": payloads},
    )

    if meta_out["ai"] is None:
        meta_out["ai"] = {
            "provider": "local_qr_decoder",
            "mode": "local_deterministic_fallback",
            "scam_category": meta_out["scam_category"],
            "confidence": 0.85,
            "manipulation_tactics": [],
            "summary_en": f"Decoded QR payload: {primary[:140]}",
            "summary_kn": f"QR ಕೋಡ್‌ನಲ್ಲಿರುವ ಮಾಹಿತಿ: {primary[:140]}",
            "summary_hi": f"QR कोड से प्राप्त सामग्री: {primary[:140]}",
            "error_reason": None,
        }

    return (
        f"QR Scan: {filename}",
        f"{filename} -> {primary[:100]}",
        [decoder_engine, *chained_engines],
        meta_out,
    )

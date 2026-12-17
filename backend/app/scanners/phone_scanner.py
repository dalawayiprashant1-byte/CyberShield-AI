from __future__ import annotations

import hashlib
import re

import phonenumbers
from phonenumbers import carrier, geocoder, number_type
from sqlalchemy.orm import Session

from app.models.models import CommunityReport, VerifiedContact
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


def _normalize_digits(value: str) -> str:
    return re.sub(r"\D+", "", value or "")


async def scan_phone_number(
    raw_phone: str,
    country_hint: str,
    db: Session,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Validate phone number metadata, official directory matches, and report history responsibly."""
    cleaned = raw_phone.strip()
    indicators: list[IndicatorItem] = []

    try:
        parsed = phonenumbers.parse(cleaned, country_hint.upper() or "IN")
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        region_code = phonenumbers.region_code_for_number(parsed) or country_hint.upper()
        location_desc = geocoder.description_for_number(parsed, "en") or "Unknown region"
        carrier_name = carrier.name_for_number(parsed, "en") or "Unavailable"
        ntype = number_type(parsed)
    except phonenumbers.NumberParseException as exc:
        err_engine = EngineCheckResult(
            engine_id="phone_metadata",
            engine_name="Phone Number Format & Carrier Analyzer",
            status="completed",
            source="Google libphonenumber Metadata",
            confidence=0.85,
            raw_summary=f"Invalid phone number format: {exc}",
            indicators=[
                IndicatorItem(
                    id="phone-invalid-format",
                    dedup_key="phone:invalid_format",
                    correlation_group="phone_metadata",
                    title="Invalid or Malformed Phone Number Format",
                    description="The submitted value does not conform to valid E.164 / regional numbering rules.",
                    severity="medium",
                    weight=36.0,
                    confidence=0.9,
                    source_reliability=0.92,
                    freshness_factor=1.0,
                    engine="Phone Number Format & Carrier Analyzer",
                    evidence=str(exc),
                )
            ],
        )
        return (
            f"Phone Check: {cleaned}",
            cleaned,
            [err_engine],
            {
                "ai": {
                    "provider": "local_phone_analyzer",
                    "mode": "local_deterministic_fallback",
                    "scam_category": "phishing",
                    "confidence": 0.75,
                    "manipulation_tactics": [],
                    "summary_en": "Submitted input is not a valid standard phone number.",
                    "summary_kn": "ನಮೂದಿಸಿದ ಸಂಖ್ಯೆ ಮಾನ್ಯ ಫೋನ್ ಸಂಖ್ಯೆಯ ಸ್ವರೂಪದಲ್ಲಿಲ್ಲ.",
                    "summary_hi": "दर्ज किया गया नंबर मान्य फोन नंबर प्रारूप में नहीं है।",
                    "error_reason": None,
                },
                "scam_category": "phishing",
            },
        )

    if not is_valid:
        indicators.append(
            IndicatorItem(
                id="phone-unassigned-format",
                dedup_key="phone:not_valid",
                correlation_group="phone_metadata",
                title="Unrecognized / Non-Standard Numbering Range",
                description=f"Number is possible={is_possible} but failed strict numbering plan validation.",
                severity="low",
                weight=28.0,
                confidence=0.75,
                source_reliability=0.85,
                freshness_factor=1.0,
                engine="Phone Number Format & Carrier Analyzer",
                evidence=f"e164={e164}, region={region_code}",
            )
        )

    if ntype == phonenumbers.PhoneNumberType.VOIP:
        indicators.append(
            IndicatorItem(
                id="phone-voip",
                dedup_key="phone:voip_line",
                correlation_group="phone_metadata",
                title="VoIP / Virtual Number Detected",
                description="Virtual VoIP numbers can be created rapidly online; Indian banks and police never initiate official legal action via disposable VoIP lines.",
                severity="medium",
                weight=38.0,
                confidence=0.8,
                source_reliability=0.82,
                freshness_factor=0.95,
                engine="Phone Number Format & Carrier Analyzer",
                evidence=f"type=VOIP, carrier={carrier_name}",
            )
        )

    if region_code != "IN" and cleaned.startswith("+") and not cleaned.startswith("+91"):
        indicators.append(
            IndicatorItem(
                id="phone-foreign-origin",
                dedup_key=f"phone:foreign_origin:{region_code}",
                correlation_group="phone_metadata",
                title=f"International Number Origin ({region_code})",
                description=(
                    f"This number is registered in {region_code} ({location_desc}). "
                    "Be extremely skeptical if the caller claims to be Indian police, CBI, TRAI, RBI, or a local bank."
                ),
                severity="medium",
                weight=42.0,
                confidence=0.88,
                source_reliability=0.9,
                freshness_factor=1.0,
                engine="Phone Number Format & Carrier Analyzer",
                evidence=f"country={region_code}, location={location_desc}",
            )
        )

    # Check Verified Bank & Police Directory FIRST so short official helplines (1930, 112, 1800...)
    # are recognized and never flagged for short-code E.164 validation failure
    digits = _normalize_digits(cleaned)
    last10 = digits[-10:] if len(digits) >= 10 else digits
    contacts = db.query(VerifiedContact).filter(VerifiedContact.is_active.is_(True)).all()
    matched_contact = None
    for c in contacts:
        for field_val in (c.phone_number or "", c.toll_free_number or ""):
            for part in re.split(r"[/,;]", field_val):
                cdigits = _normalize_digits(part)
                cdigits_no_trunk = cdigits.lstrip("0")
                if cdigits and (
                    cdigits == digits
                    or (len(cdigits) >= 4 and cdigits == _normalize_digits(e164))
                    or (len(cdigits_no_trunk) >= 8 and cdigits_no_trunk == last10)
                ):
                    matched_contact = c
                    break
            if matched_contact:
                break
        if matched_contact:
            break

    if matched_contact:
        indicators = [i for i in indicators if i.dedup_key != "phone:not_valid"]

    meta_engine = EngineCheckResult(
        engine_id="phone_metadata",
        engine_name="Phone Number Format & Carrier Analyzer",
        status="completed",
        source="libphonenumber Regional & Carrier Registry (Owner identity not claimed)",
        confidence=0.85,
        raw_summary=(
            f"Normalized={e164}, valid={is_valid}, region={region_code} ({location_desc}), "
            f"carrier={carrier_name}. Note: Carrier metadata does not identify the individual owner."
        ),
        indicators=indicators,
        metadata={
            "e164": e164,
            "region": region_code,
            "location": location_desc,
            "carrier": carrier_name,
            "is_valid": is_valid,
        },
    )

    dir_engine = EngineCheckResult(
        engine_id="verified_directory",
        engine_name="Verified Official Contact Directory",
        status="completed",
        source="CyberShield Verified Bank & Police Registry",
        confidence=0.95 if matched_contact else 0.75,
        raw_summary=(
            f"Matched verified official contact: {matched_contact.name} ({matched_contact.official_website})."
            if matched_contact
            else "Number does not match any pre-verified bank/government helpline in the directory (could be an ordinary private or unlisted number)."
        ),
        metadata={"verified_entity": matched_contact.name if matched_contact else None},
    )

    # Check Community Scam Reports (with strict anti-defamation / unverified distinction)
    target_hash_e164 = hashlib.sha256(e164.encode("utf-8")).hexdigest()
    target_hash_last10 = hashlib.sha256(last10.encode("utf-8")).hexdigest()
    reports = (
        db.query(CommunityReport)
        .filter(CommunityReport.report_type == "phone")
        .filter(CommunityReport.target_hash.in_([target_hash_e164, target_hash_last10]))
        .all()
    )
    verified_reps = sum(r.report_count for r in reports if r.status == "verified")
    unverified_reps = sum(r.report_count for r in reports if r.status in {"unverified", "under_review"})

    comm_inds: list[IndicatorItem] = []
    if verified_reps > 0:
        comm_inds.append(
            IndicatorItem(
                id="phone-verified-reports",
                dedup_key="community:verified_phone",
                correlation_group="community_intelligence",
                title=f"Moderator-Verified Fraud Reports ({verified_reps})",
                description="This phone number matches verified scam reports. Note: scammers frequently spoof caller IDs, so verify independently.",
                severity="high",
                weight=72.0,
                confidence=0.85,
                source_reliability=0.84,
                freshness_factor=0.95,
                engine="Community Scam Reports Database",
                evidence=f"verified_reports={verified_reps}",
            )
        )
    elif unverified_reps > 0:
        comm_inds.append(
            IndicatorItem(
                id="phone-unverified-reports",
                dedup_key="community:unverified_phone",
                correlation_group="community_intelligence",
                title=f"Unverified Community Reports ({unverified_reps}) — Requires Verification",
                description=(
                    "Unverified user reports exist for this number. Unverified reports never prove fraud or guilt; "
                    "exercise standard caution and verify independently."
                ),
                severity="low",
                weight=24.0,
                confidence=0.45,
                source_reliability=0.42,
                freshness_factor=0.9,
                engine="Community Scam Reports Database",
                evidence=f"unverified_reports={unverified_reps}",
            )
        )

    comm_engine = EngineCheckResult(
        engine_id="community_phone_db",
        engine_name="Community Scam Reports Database",
        status="completed",
        source="CyberShield Moderated Phone Reports",
        confidence=0.75,
        raw_summary=f"Verified reports: {verified_reps}; Unverified reports: {unverified_reps}.",
        indicators=comm_inds,
    )

    scam_cat = "benign_or_inconclusive"
    if verified_reps > 0 or (region_code != "IN" and cleaned.startswith("+")):
        scam_cat = "digital_arrest" if region_code != "IN" else "phishing"

    if matched_contact:
        sum_en = f"Number matches verified official helpline for {matched_contact.name}. Always verify you dialed it yourself rather than trusting incoming caller ID (which can be spoofed)."
        sum_kn = f"ಈ ಸಂಖ್ಯೆಯು {matched_contact.name} ರ ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಗೆ ಹೊಂದಾಣಿಕೆಯಾಗುತ್ತದೆ. ಒಳಬರುವ ಕರೆಗಳನ್ನು ನಂಬದೆ ನೀವೇ ಕರೆ ಮಾಡಿ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ."
        sum_hi = f"यह नंबर {matched_contact.name} की आधिकारिक हेल्पलाइन से मेल खाता है। कॉलर आईडी स्पूफ हो सकती है, इसलिए हमेशा खुद डायल करके पुष्टि करें।"
    else:
        sum_en = (
            f"Analyzed {e164} ({region_code} / {location_desc}, carrier: {carrier_name}). "
            f"Verified reports: {verified_reps}, Unverified reports: {unverified_reps}. Owner identity is not inferred."
        )
        sum_kn = (
            f"{e164} ({region_code} / {location_desc}, ವಾಹಕ: {carrier_name}) ಸಂಖ್ಯೆಯನ್ನು ಪರಿಶೀಲಿಸಲಾಗಿದೆ. "
            f"ದೃಢೀಕೃತ ದೂರುಗಳು: {verified_reps}, ಅಪರಿಶೀಲಿತ ದೂರುಗಳು: {unverified_reps}."
        )
        sum_hi = (
            f"{e164} ({region_code} / {location_desc}, कैरियर: {carrier_name}) की जांच की गई। "
            f"सत्यापित रिपोर्ट: {verified_reps}, असत्यापित रिपोर्ट: {unverified_reps}।"
        )

    ai_payload = {
        "provider": "local_phone_analyzer",
        "mode": "local_deterministic_fallback",
        "scam_category": scam_cat,
        "confidence": 0.82,
        "manipulation_tactics": [],
        "summary_en": sum_en,
        "summary_kn": sum_kn,
        "summary_hi": sum_hi,
        "error_reason": None,
    }

    return (
        f"Phone Check: {e164}",
        e164,
        [meta_engine, dir_engine, comm_engine],
        {"ai": ai_payload, "scam_category": scam_cat},
    )

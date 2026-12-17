from __future__ import annotations

import re

from sqlalchemy.orm import Session

from app.ai.classifier import classify_with_ai_and_heuristics
from app.core.ssrf import SSRFBlockedError
from app.scanners.url_scanner import scan_url_target
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'()]+|(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|co\.in|gov\.in|bit\.ly|top|xyz|click|icu)(?:/[^\s<>\"'()]*)?", re.IGNORECASE)
UPI_EXTRACT_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}\b")
PHONE_EXTRACT_RE = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{9}\b|\+\d{1,3}[\s-]?\d{6,12}")
EMAIL_DOMAINS_FREE = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "rediffmail.com"}


async def scan_message_content(
    content: str,
    channel: str,
    sender: str | None,
    db: Session,
    allow_external_lookup: bool = False,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Analyze suspicious SMS, WhatsApp, email, or Telegram messages across AI, URL, and entity engines."""
    extracted_urls = list(dict.fromkeys(URL_EXTRACT_RE.findall(content)))[:3]
    extracted_upis = [
        u for u in dict.fromkeys(UPI_EXTRACT_RE.findall(content))
        if not any(u.lower().endswith("@" + d) for d in EMAIL_DOMAINS_FREE)
    ][:3]
    extracted_phones = list(dict.fromkeys(PHONE_EXTRACT_RE.findall(content)))[:3]

    entity_indicators: list[IndicatorItem] = []

    # Check sender spoofing (e.g., official institution claiming to use free webmail)
    if sender and "@" in sender:
        sender_domain = sender.split("@", 1)[-1].lower().strip()
        if sender_domain in EMAIL_DOMAINS_FREE and any(
            kw in content.lower() for kw in ("sbi", "hdfc", "icici", "rbi", "cbi", "income tax", "police", "kyc", "hr department")
        ):
            entity_indicators.append(
                IndicatorItem(
                    id="msg-free-email-impersonation",
                    dedup_key="sender:free_email_impersonation",
                    correlation_group="brand_impersonation",
                    title="Official Institution Claiming to Send From Free Webmail",
                    description=f"Sender '{sender}' uses public webmail (@{sender_domain}) while referencing banking/government/corporate matters.",
                    severity="high",
                    weight=72.0,
                    confidence=0.9,
                    source_reliability=0.9,
                    freshness_factor=1.0,
                    engine="Message Entity & Link Extractor",
                    evidence=f"sender={sender}",
                )
            )

    # Check embedded URLs safely through URL scanner
    url_sub_engines: list[EngineCheckResult] = []
    for idx, url_item in enumerate(extracted_urls):
        try:
            _t, _s, sub_engines, _meta = await scan_url_target(
                url_item, db=db, allow_external_lookup=allow_external_lookup
            )
            for se in sub_engines:
                if se.engine_id == "url_structural" and se.indicators:
                    for ind in se.indicators:
                        entity_indicators.append(
                            IndicatorItem(
                                id=f"msg-url-{idx}-{ind.id}",
                                dedup_key=ind.dedup_key,
                                correlation_group=ind.correlation_group,
                                title=f"Embedded Link: {ind.title}",
                                description=f"URL '{url_item}' triggered: {ind.description}",
                                severity=ind.severity,
                                weight=ind.weight,
                                confidence=ind.confidence,
                                source_reliability=ind.source_reliability,
                                freshness_factor=ind.freshness_factor,
                                engine="Message Entity & Link Extractor",
                                evidence=f"url={url_item} | {ind.evidence}",
                            )
                        )
                elif se.engine_id in {"google_safe_browsing", "virustotal"} and se.indicators:
                    url_sub_engines.append(se)
        except SSRFBlockedError:
            entity_indicators.append(
                IndicatorItem(
                    id=f"msg-ssrf-link-{idx}",
                    dedup_key="url:internal_or_invalid_embedded_url",
                    correlation_group="url_obfuscation",
                    title="Embedded Link Targets Restricted or Invalid Host",
                    description=f"Embedded link '{url_item}' points to a restricted, internal, or malformed host.",
                    severity="medium",
                    weight=48.0,
                    confidence=0.85,
                    source_reliability=0.88,
                    freshness_factor=1.0,
                    engine="Message Entity & Link Extractor",
                    evidence=url_item,
                )
            )

    if extracted_urls and any(k in content.lower() for k in ("kyc", "otp", "verify", "urgent", "block", "suspend", "reward", "challan")):
        entity_indicators.append(
            IndicatorItem(
                id="msg-urgent-link-combo",
                dedup_key="message:urgent_action_link",
                correlation_group="credential_harvesting",
                title="Urgent Call-to-Action Paired With External Link",
                description="Phishing messages frequently combine urgent warnings with an embedded link to rush victims before verifying.",
                severity="high",
                weight=62.0,
                confidence=0.85,
                source_reliability=0.85,
                freshness_factor=1.0,
                engine="Message Entity & Link Extractor",
                evidence=f"urls={len(extracted_urls)}, channel={channel}",
            )
        )

    entity_engine = EngineCheckResult(
        engine_id="message_entity_extractor",
        engine_name="Message Entity & Link Extractor",
        status="completed",
        source=f"Channel={channel.upper()} Structural & Entity Parser",
        confidence=0.88,
        raw_summary=(
            f"Extracted {len(extracted_urls)} URL(s), {len(extracted_upis)} UPI handle(s), "
            f"and {len(extracted_phones)} phone number(s) from {channel} message."
        ),
        indicators=entity_indicators,
        metadata={
            "urls": extracted_urls,
            "upi_ids": extracted_upis,
            "phones": extracted_phones,
        },
    )

    ai_payload, ai_engine = await classify_with_ai_and_heuristics(
        content,
        context_hint=f"Channel: {channel}, Sender: {sender or 'unknown'}",
        allow_external_lookup=allow_external_lookup,
    )

    preview = re.sub(r"\s+", " ", content).strip()[:120]
    engines = [entity_engine, ai_engine, *url_sub_engines]
    return (
        f"{channel.upper()} Message Analysis",
        preview + ("..." if len(content.strip()) > 120 else ""),
        engines,
        {"ai": ai_payload, "scam_category": ai_payload["scam_category"]},
    )

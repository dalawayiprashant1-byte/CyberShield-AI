from __future__ import annotations

import httpx

from app.core.config import get_settings
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


async def check_google_safe_browsing(
    url: str,
    allow_external_lookup: bool = False,
) -> EngineCheckResult:
    """Query Google Safe Browsing Lookup API v4 when configured and user consented."""
    settings = get_settings()
    api_key = settings.google_safe_browsing_api_key.strip()

    if not api_key:
        return EngineCheckResult(
            engine_id="google_safe_browsing",
            engine_name="Google Safe Browsing v4",
            status="unavailable",
            source="Google Safe Browsing API (Unconfigured)",
            confidence=0.0,
            raw_summary="Google Safe Browsing check could not run because GOOGLE_SAFE_BROWSING_API_KEY is not configured.",
            error_reason="Missing GOOGLE_SAFE_BROWSING_API_KEY environment variable.",
        )

    if not allow_external_lookup:
        return EngineCheckResult(
            engine_id="google_safe_browsing",
            engine_name="Google Safe Browsing v4",
            status="skipped",
            source="Google Safe Browsing API (Consent Required)",
            confidence=0.0,
            raw_summary="External URL reputation lookup skipped because external intelligence consent was not enabled for this scan.",
            error_reason="User did not opt in to external third-party URL lookup.",
        )

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "cybershield-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=8.0, trust_env=False) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return EngineCheckResult(
                    engine_id="google_safe_browsing",
                    engine_name="Google Safe Browsing v4",
                    status="error",
                    source="Google Safe Browsing API",
                    confidence=0.0,
                    raw_summary=f"Google Safe Browsing returned HTTP {resp.status_code}.",
                    error_reason=f"API status {resp.status_code}",
                )
            data = resp.json()
    except httpx.HTTPError as exc:
        return EngineCheckResult(
            engine_id="google_safe_browsing",
            engine_name="Google Safe Browsing v4",
            status="error",
            source="Google Safe Browsing API",
            confidence=0.0,
            raw_summary="Google Safe Browsing API request failed or timed out.",
            error_reason=type(exc).__name__,
        )

    matches = data.get("matches", [])
    indicators: list[IndicatorItem] = []
    for idx, m in enumerate(matches):
        threat_type = str(m.get("threatType", "SOCIAL_ENGINEERING"))
        indicators.append(
            IndicatorItem(
                id=f"gsb-{idx}",
                dedup_key=f"ti_blacklist:{threat_type.lower()}",
                correlation_group="threat_intelligence_blacklist",
                title=f"Google Safe Browsing Match: {threat_type.replace('_', ' ').title()}",
                description=(
                    f"Google Safe Browsing flagged this URL under category '{threat_type}'."
                ),
                severity="critical",
                weight=88.0,
                confidence=0.95,
                source_reliability=0.95,
                freshness_factor=1.0,
                engine="Google Safe Browsing v4",
                evidence=f"threatType={threat_type}, platformType={m.get('platformType', 'ANY')}",
            )
        )

    summary = (
        f"Google Safe Browsing found {len(matches)} active threat match(es)."
        if matches
        else "Google Safe Browsing returned no matches at check time (not a guarantee of safety)."
    )
    return EngineCheckResult(
        engine_id="google_safe_browsing",
        engine_name="Google Safe Browsing v4",
        status="completed",
        source="Google Safe Browsing API v4",
        confidence=0.9,
        raw_summary=summary,
        indicators=indicators,
        metadata={"matches_count": len(matches)},
    )

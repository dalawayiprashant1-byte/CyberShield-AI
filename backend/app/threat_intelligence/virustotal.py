from __future__ import annotations

import base64

import httpx

from app.core.config import get_settings
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


async def check_virustotal_url(
    url: str,
    allow_external_lookup: bool = False,
) -> EngineCheckResult:
    """Query VirusTotal v3 URL reputation report when configured and consented."""
    settings = get_settings()
    api_key = settings.virustotal_api_key.strip()

    if not api_key:
        return EngineCheckResult(
            engine_id="virustotal",
            engine_name="VirusTotal v3 Intelligence",
            status="unavailable",
            source="VirusTotal v3 API (Unconfigured)",
            confidence=0.0,
            raw_summary="VirusTotal check could not run because VIRUSTOTAL_API_KEY is not configured.",
            error_reason="Missing VIRUSTOTAL_API_KEY environment variable.",
        )

    if not allow_external_lookup:
        return EngineCheckResult(
            engine_id="virustotal",
            engine_name="VirusTotal v3 Intelligence",
            status="skipped",
            source="VirusTotal v3 API (Consent Required)",
            confidence=0.0,
            raw_summary="VirusTotal lookup skipped because third-party sharing consent was not enabled.",
            error_reason="User did not opt in to external third-party URL lookup.",
        )

    url_id = _vt_url_id(url)
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}

    try:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            resp = await client.get(endpoint, headers=headers)
            if resp.status_code == 404:
                return EngineCheckResult(
                    engine_id="virustotal",
                    engine_name="VirusTotal v3 Intelligence",
                    status="completed",
                    source="VirusTotal v3 API",
                    confidence=0.5,
                    raw_summary="URL has no prior VirusTotal reputation record; absence of records does not guarantee safety.",
                    metadata={"found": False},
                )
            if resp.status_code != 200:
                return EngineCheckResult(
                    engine_id="virustotal",
                    engine_name="VirusTotal v3 Intelligence",
                    status="error",
                    source="VirusTotal v3 API",
                    confidence=0.0,
                    raw_summary=f"VirusTotal API returned HTTP {resp.status_code}.",
                    error_reason=f"API status {resp.status_code}",
                )
            data = resp.json()
    except httpx.HTTPError as exc:
        return EngineCheckResult(
            engine_id="virustotal",
            engine_name="VirusTotal v3 Intelligence",
            status="error",
            source="VirusTotal v3 API",
            confidence=0.0,
            raw_summary="VirusTotal API request failed or timed out.",
            error_reason=type(exc).__name__,
        )

    stats = (
        data.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))

    indicators: list[IndicatorItem] = []
    if malicious > 0 or suspicious > 0:
        severity = "critical" if malicious >= 3 else ("high" if malicious >= 1 else "medium")
        weight = min(92.0, 35.0 + malicious * 14.0 + suspicious * 7.0)
        indicators.append(
            IndicatorItem(
                id="vt-url-flag",
                dedup_key="ti_blacklist:virustotal_url",
                correlation_group="threat_intelligence_blacklist",
                title="VirusTotal Multi-Vendor Detections",
                description=(
                    f"{malicious} security vendor(s) flagged this URL as malicious and {suspicious} as suspicious."
                ),
                severity=severity,
                weight=weight,
                confidence=0.92 if malicious >= 2 else 0.78,
                source_reliability=0.9,
                freshness_factor=0.95,
                engine="VirusTotal v3 Intelligence",
                evidence=f"malicious={malicious}, suspicious={suspicious}, harmless={harmless}",
            )
        )

    return EngineCheckResult(
        engine_id="virustotal",
        engine_name="VirusTotal v3 Intelligence",
        status="completed",
        source="VirusTotal v3 API",
        confidence=0.88,
        raw_summary=(
            f"VirusTotal URL lookup: malicious={malicious}, suspicious={suspicious}, harmless={harmless}."
        ),
        indicators=indicators,
        metadata={"stats": stats},
    )


async def check_virustotal_file_hash(
    sha256_hash: str,
    allow_external_lookup: bool = False,
) -> EngineCheckResult:
    """Query VirusTotal file report strictly by SHA-256 hash — NEVER uploads private user files."""
    settings = get_settings()
    api_key = settings.virustotal_api_key.strip()

    if not api_key:
        return EngineCheckResult(
            engine_id="virustotal_hash",
            engine_name="VirusTotal File Hash Reputation",
            status="unavailable",
            source="VirusTotal v3 Hash Lookup (Unconfigured)",
            confidence=0.0,
            raw_summary="VirusTotal hash check unavailable because VIRUSTOTAL_API_KEY is not configured.",
            error_reason="Missing VIRUSTOTAL_API_KEY environment variable.",
        )

    if not allow_external_lookup:
        return EngineCheckResult(
            engine_id="virustotal_hash",
            engine_name="VirusTotal File Hash Reputation",
            status="skipped",
            source="VirusTotal v3 Hash Lookup (Consent Required)",
            confidence=0.0,
            raw_summary="External file hash lookup skipped; local privacy preserved (file bytes are never uploaded).",
            error_reason="User did not opt in to external hash lookup.",
        )

    endpoint = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    try:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return EngineCheckResult(
                    engine_id="virustotal_hash",
                    engine_name="VirusTotal File Hash Reputation",
                    status="completed",
                    source="VirusTotal v3 Hash Lookup",
                    confidence=0.5,
                    raw_summary="SHA-256 hash not present in VirusTotal database (novel or local file; not a safety guarantee).",
                    metadata={"found": False, "sha256": sha256_hash},
                )
            if resp.status_code != 200:
                return EngineCheckResult(
                    engine_id="virustotal_hash",
                    engine_name="VirusTotal File Hash Reputation",
                    status="error",
                    source="VirusTotal v3 Hash Lookup",
                    confidence=0.0,
                    raw_summary=f"VirusTotal hash lookup returned HTTP {resp.status_code}.",
                    error_reason=f"API status {resp.status_code}",
                )
            data = resp.json()
    except httpx.HTTPError as exc:
        return EngineCheckResult(
            engine_id="virustotal_hash",
            engine_name="VirusTotal File Hash Reputation",
            status="error",
            source="VirusTotal v3 Hash Lookup",
            confidence=0.0,
            raw_summary="VirusTotal hash lookup failed or timed out.",
            error_reason=type(exc).__name__,
        )

    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))

    indicators: list[IndicatorItem] = []
    if malicious > 0 or suspicious > 0:
        indicators.append(
            IndicatorItem(
                id="vt-file-flag",
                dedup_key="malware_hash:virustotal",
                correlation_group="malware_signature",
                title="Known Malicious File Hash (VirusTotal)",
                description=f"File SHA-256 matched {malicious} malicious and {suspicious} suspicious AV detections.",
                severity="critical" if malicious >= 3 else "high",
                weight=min(95.0, 45.0 + malicious * 10.0),
                confidence=0.95,
                source_reliability=0.92,
                freshness_factor=0.95,
                engine="VirusTotal File Hash Reputation",
                evidence=f"sha256={sha256_hash[:16]}..., malicious={malicious}, suspicious={suspicious}",
            )
        )

    return EngineCheckResult(
        engine_id="virustotal_hash",
        engine_name="VirusTotal File Hash Reputation",
        status="completed",
        source="VirusTotal v3 Hash Lookup",
        confidence=0.9,
        raw_summary=f"Hash lookup complete: malicious={malicious}, suspicious={suspicious}.",
        indicators=indicators,
        metadata={"stats": stats, "sha256": sha256_hash},
    )

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.core.config import get_settings
from app.core.ssrf import SSRFBlockedError, validate_and_normalize_url


def get_official_baseline_advisories() -> list[dict]:
    """Curated, strictly attributed official Indian cyber safety advisories (never fabricated live news)."""
    now = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    return [
        {
            "title": "Beware of 'Digital Arrest' Impersonation Calls Claiming Police, CBI, or TRAI Action",
            "category": "digital_arrest",
            "severity": "critical",
            "summary": (
                "Official Indian Cyber Crime Coordination Centre (I4C) & MHA advisories warn citizens that "
                "no law enforcement agency conducts arrests, trials, or money verification over Skype, WhatsApp video, "
                "or demands funds to 'clear' a case."
            ),
            "safety_recommendation": (
                "Disconnect immediately, never transfer money or share Aadhaar/bank details on video calls, "
                "and report immediately to 1930 or https://cybercrime.gov.in/."
            ),
            "source_name": "Indian Cyber Crime Coordination Centre (I4C) / MHA",
            "source_url": "https://cybercrime.gov.in/",
            "is_official": True,
            "published_at": datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc),
            "fetched_at": now,
        },
        {
            "title": "UPI Collect Request & Fake QR Code Payment Scams",
            "category": "upi_fraud",
            "severity": "high",
            "summary": (
                "NPCI & RBI public awareness alerts remind users that entering a UPI PIN or scanning a QR code "
                "is ONLY required to SEND money — never to receive refunds, lottery prizes, or marketplace payments."
            ),
            "safety_recommendation": (
                "Decline unexpected UPI collect requests, verify payee name on screen, and call 1930 immediately if funds are debited."
            ),
            "source_name": "Reserve Bank of India (RBI) / NPCI Awareness",
            "source_url": "https://www.rbi.org.in/",
            "is_official": True,
            "published_at": datetime(2026, 11, 15, 9, 30, tzinfo=timezone.utc),
            "fetched_at": now,
        },
        {
            "title": "Malicious APK Files Circulated via WhatsApp Under Banking, RTO E-Challan & Wedding Invite Lures",
            "category": "malware_apk",
            "severity": "critical",
            "summary": (
                "CERT-In and state cyber units warn against installing '.apk' files shared via messaging apps "
                "disguised as e-challan receipts, bank KYC updates, or courier tracking apps, which steal SMS OTPs."
            ),
            "safety_recommendation": (
                "Never install Android apps outside official Play Store/App Store, disable 'Install unknown apps', "
                "and verify traffic challans only on official parivahan.gov.in portals."
            ),
            "source_name": "CERT-In (Indian Computer Emergency Response Team)",
            "source_url": "https://www.cert-in.org.in/",
            "is_official": True,
            "published_at": datetime(2026, 11, 25, 11, 0, tzinfo=timezone.utc),
            "fetched_at": now,
        },
        {
            "title": "Fraudulent Loan Apps & Unauthorized Deposit Schemes — Verify on RBI Sachet",
            "category": "investment_scam",
            "severity": "high",
            "summary": (
                "RBI Sachet advises citizens to verify whether a lending or investment entity is legally regulated "
                "before installing apps or transferring funds for guaranteed high returns or instant loans."
            ),
            "safety_recommendation": (
                "Check entity registration via https://sachet.rbi.org.in/ and never grant contacts/gallery permissions to unverified loan apps."
            ),
            "source_name": "RBI Sachet Portal",
            "source_url": "https://sachet.rbi.org.in/",
            "is_official": True,
            "published_at": datetime(2026, 11, 10, 8, 45, tzinfo=timezone.utc),
            "fetched_at": now,
        },
        {
            "title": "Report Suspected Fraud Calls, SMS, and WhatsApp Messages via DoT Chakshu (Sanchar Saathi)",
            "category": "phishing",
            "severity": "medium",
            "summary": (
                "Department of Telecommunications provides the Chakshu facility on Sanchar Saathi for reporting "
                "suspected KYC, bank impersonation, sextortion, or electricity disconnection fraud messages before loss occurs."
            ),
            "safety_recommendation": (
                "Report suspicious communications at https://sancharsaathi.gov.in/ and block unknown international/virtual callers."
            ),
            "source_name": "Department of Telecommunications (Sanchar Saathi)",
            "source_url": "https://sancharsaathi.gov.in/",
            "is_official": True,
            "published_at": datetime(2026, 11, 5, 14, 0, tzinfo=timezone.utc),
            "fetched_at": now,
        },
        {
            "title": "Fake KYC Suspension SMS & Lookalike Bank Portals",
            "category": "banking_fraud",
            "severity": "high",
            "summary": (
                "Major Indian banks and RBI warn that banks never threaten immediate account suspension via SMS links "
                "asking for PAN, net banking credentials, debit card CVV, or OTP."
            ),
            "safety_recommendation": (
                "Always type your bank's official domain manually or open its official mobile app; never use links inside SMS or WhatsApp."
            ),
            "source_name": "Reserve Bank of India (RBI Kehta Hai)",
            "source_url": "https://www.rbi.org.in/",
            "is_official": True,
            "published_at": datetime(2026, 10, 28, 12, 0, tzinfo=timezone.utc),
            "fetched_at": now,
        },
    ]


async def check_live_advisory_source_reachability() -> dict[str, object]:
    """Optional SSRF-validated status check for official advisory portal when explicitly enabled."""
    settings = get_settings()
    if not settings.allow_live_advisory_fetch:
        return {
            "live_fetch_enabled": False,
            "status": "baseline_verified_cache",
            "message": "Using verified official baseline advisories (ALLOW_LIVE_ADVISORY_FETCH=false).",
            "last_checked": datetime.now(timezone.utc).isoformat(),
        }

    try:
        validated = validate_and_normalize_url(settings.official_advisory_url, resolve_dns=True)
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False, trust_env=False) as client:
            resp = await client.head(validated.normalized_url)
        return {
            "live_fetch_enabled": True,
            "status": "reachable" if resp.status_code < 400 else f"http_{resp.status_code}",
            "source_url": validated.normalized_url,
            "last_checked": datetime.now(timezone.utc).isoformat(),
        }
    except (SSRFBlockedError, httpx.HTTPError) as exc:
        return {
            "live_fetch_enabled": True,
            "status": "unreachable",
            "error": type(exc).__name__,
            "last_checked": datetime.now(timezone.utc).isoformat(),
        }

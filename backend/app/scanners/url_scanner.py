from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from urllib.parse import parse_qs, urlparse

from sqlalchemy.orm import Session

from app.ai.classifier import classify_with_ai_and_heuristics
from app.core.config import get_settings
from app.core.ssrf import SSRFBlockedError, safe_head_or_redirect_trace, validate_and_normalize_url
from app.models.models import CommunityReport
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem
from app.threat_intelligence.safe_browsing import check_google_safe_browsing
from app.threat_intelligence.virustotal import check_virustotal_url


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "surl.li",
    "clck.ru",
    "v.gd",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "xyz",
    "click",
    "icu",
    "vip",
    "work",
    "buzz",
    "loan",
    "rest",
    "cam",
    "fit",
    "zip",
    "mov",
}

PROTECTED_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com", "icici.bank.in"),
    "axis": ("axisbank.com", "axis.bank.in"),
    "kotak": ("kotak.com", "kotak.bank.in"),
    "pnb": ("pnbindia.in", "pnb.bank.in"),
    "canara": ("canarabank.com", "canarabank.bank.in"),
    "bob": ("bankofbaroda.in", "bankofbaroda.bank.in"),
    "paytm": ("paytm.com", "paytmbank.com"),
    "phonepe": ("phonepe.com",),
    "googlepay": ("pay.google.com", "google.com"),
    "npci": ("npci.org.in",),
    "rbi": ("rbi.org.in", "sachet.rbi.org.in", "cms.rbi.org.in"),
    "cybercrime": ("cybercrime.gov.in",),
    "cert-in": ("cert-in.org.in",),
    "uidai": ("uidai.gov.in", "myaadhaar.uidai.gov.in"),
    "incometax": ("incometax.gov.in",),
    "parivahan": ("parivahan.gov.in",),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
}

HIGH_RISK_QUERY_KEYS = {"otp", "pin", "cvv", "password", "passwd", "netbanking", "cardno", "kyc", "redirect", "next", "url"}
DANGEROUS_EXT_RE = re.compile(r"\.(apk|exe|scr|bat|cmd|ps1|msi|vbs|hta|jar)(?:$|\?)", re.IGNORECASE)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(label: str) -> str:
    return (
        label.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _is_official_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    return any(hostname == d or hostname.endswith("." + d) for d in official_domains)


def _registrable_domain(hostname: str) -> str:
    parts = hostname.split(".")
    if len(parts) >= 3 and parts[-1] == "in" and parts[-2] in {"co", "gov", "org", "nic", "ac", "bank"}:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def _inspect_tls_cert(hostname: str, ip_str: str, port: int, timeout: int) -> dict[str, object]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip_str, port), timeout=float(timeout)) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
                return {
                    "verified": True,
                    "issuer_org": issuer.get("organizationName", "Unknown"),
                    "subject_cn": subject.get("commonName", hostname),
                    "not_after": cert.get("notAfter") if cert else None,
                }
    except Exception as exc:
        return {"verified": False, "error": type(exc).__name__}


async def scan_url_target(
    raw_url: str,
    db: Session,
    allow_external_lookup: bool = False,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Run SSRF-hardened multi-engine analysis on a submitted URL."""
    settings = get_settings()
    validated = validate_and_normalize_url(raw_url, resolve_dns=True)
    parsed = urlparse(validated.normalized_url)
    host = validated.hostname
    reg_domain = _registrable_domain(host)
    query_params = parse_qs(parsed.query)

    heuristic_indicators: list[IndicatorItem] = []

    # 1. URL Shortener
    if host in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
        heuristic_indicators.append(
            IndicatorItem(
                id="url-shortener",
                dedup_key="url:shortener",
                correlation_group="url_obfuscation",
                title="Shortened URL Conceals Final Destination",
                description=f"'{host}' is a URL shortener that hides the true destination domain until expanded.",
                severity="medium",
                weight=48.0,
                confidence=0.95,
                source_reliability=0.9,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"shortener_domain={host}",
            )
        )

    # 2. Literal IP URL
    try:
        ipaddress.ip_address(host.strip("[]"))
        heuristic_indicators.append(
            IndicatorItem(
                id="url-literal-ip",
                dedup_key="url:literal_ip",
                correlation_group="url_obfuscation",
                title="Raw IP Address Used Instead of Registered Domain",
                description="Legitimate banking and consumer services rarely send login links pointing directly to raw IP addresses.",
                severity="high",
                weight=68.0,
                confidence=0.95,
                source_reliability=0.9,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"host={host}",
            )
        )
    except ValueError:
        pass

    # 3. IDN / Punycode homograph
    if "xn--" in host:
        heuristic_indicators.append(
            IndicatorItem(
                id="url-punycode",
                dedup_key="url:punycode",
                correlation_group="brand_impersonation",
                title="Punycode / Internationalized Lookalike Domain",
                description="Domain contains Punycode encoding ('xn--'), commonly used in homograph spoofing attacks.",
                severity="high",
                weight=70.0,
                confidence=0.9,
                source_reliability=0.88,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"ascii_host={host}",
            )
        )

    # 4. Brand Impersonation & Typosquatting
    host_norm = _normalize_homoglyphs(host)
    short_acronym_brands = {"sbi", "bob", "rbi", "pnb", "hdfc", "icici", "axis", "npci"}
    suspicious_path_context = any(
        kw in parsed.path.lower() for kw in ("login", "signin", "kyc", "verify", "update", "bank", "refund", "claim", "auth")
    )
    for brand_key, official_domains in PROTECTED_BRAND_DOMAINS.items():
        if _is_official_domain(host, official_domains):
            break

        if brand_key in short_acronym_brands:
            token_re = re.compile(rf"(?:^|[-.]){re.escape(brand_key)}(?:[-.]|$)")
            host_hit = bool(token_re.search(host) or token_re.search(host_norm))
            path_token_re = re.compile(rf"(?:^|[/_-]){re.escape(brand_key)}(?:[/_-]|$)")
            path_hit = suspicious_path_context and bool(path_token_re.search(parsed.path.lower()))
        else:
            host_hit = brand_key in host or brand_key in host_norm
            path_hit = suspicious_path_context and (brand_key in parsed.path.lower())

        # Brand appears on non-official domain (e.g. sbi-kyc-update.top) or impersonation path
        if host_hit or path_hit:
            heuristic_indicators.append(
                IndicatorItem(
                    id=f"url-impersonation-{brand_key}",
                    dedup_key=f"brand_impersonation:{brand_key}",
                    correlation_group="brand_impersonation",
                    title=f"Possible {brand_key.upper()} Brand Impersonation",
                    description=(
                        f"URL references '{brand_key}' on an unofficial domain '{reg_domain}' "
                        f"(official domains include {', '.join(official_domains)})."
                    ),
                    severity="critical",
                    weight=82.0,
                    confidence=0.9,
                    source_reliability=0.9,
                    freshness_factor=1.0,
                    engine="URL Structural & Reputation Analyzer",
                    evidence=f"host={host}, expected={official_domains[0]}",
                )
            )
            break

        # Edit-distance typosquatting on main domain label (e.g. hdfcbankk.com, sbi-in.com)
        domain_label = reg_domain.split(".")[0]
        norm_label = _normalize_homoglyphs(domain_label)
        for official in official_domains:
            off_label = official.split(".")[0]
            if len(off_label) >= 4 and (
                0 < _levenshtein(domain_label, off_label) <= 2
                or (norm_label == off_label and domain_label != off_label)
            ):
                heuristic_indicators.append(
                    IndicatorItem(
                        id=f"url-typosquat-{brand_key}",
                        dedup_key=f"brand_impersonation:{brand_key}",
                        correlation_group="brand_impersonation",
                        title=f"Typosquatting / Lookalike Domain for {brand_key.upper()}",
                        description=(
                            f"Domain '{reg_domain}' closely mimics official domain '{official}' by 1-2 characters or homoglyphs."
                        ),
                        severity="critical",
                        weight=84.0,
                        confidence=0.88,
                        source_reliability=0.88,
                        freshness_factor=1.0,
                        engine="URL Structural & Reputation Analyzer",
                        evidence=f"domain={reg_domain}, official={official}",
                    )
                )
                break

    # 5. Suspicious TLD
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        heuristic_indicators.append(
            IndicatorItem(
                id="url-suspicious-tld",
                dedup_key=f"url:tld:{tld}",
                correlation_group="domain_reputation",
                title=f"High-Abuse Top-Level Domain (.{tld})",
                description=f"The '.{tld}' domain extension is frequently abused for disposable phishing campaigns.",
                severity="medium",
                weight=42.0,
                confidence=0.75,
                source_reliability=0.78,
                freshness_factor=0.95,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"tld=.{tld}",
            )
        )

    # 6. Plain HTTP without TLS
    if validated.scheme == "http":
        heuristic_indicators.append(
            IndicatorItem(
                id="url-no-https",
                dedup_key="url:no_https",
                correlation_group="transport_security",
                title="Unencrypted HTTP Connection (No TLS/SSL)",
                description="Traffic over plain HTTP is unencrypted and should never be used for logins, banking, or payments.",
                severity="medium",
                weight=38.0,
                confidence=0.95,
                source_reliability=0.95,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence="scheme=http",
            )
        )

    # 7. Excessive subdomains
    if len(host.split(".")) >= 4:
        heuristic_indicators.append(
            IndicatorItem(
                id="url-deep-subdomains",
                dedup_key="url:deep_subdomains",
                correlation_group="url_obfuscation",
                title="Excessive Subdomain Nesting",
                description="Deeply nested subdomains are often used to push deceptive brand names to the left of the real domain.",
                severity="low",
                weight=28.0,
                confidence=0.72,
                source_reliability=0.8,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"subdomain_depth={len(host.split('.'))}",
            )
        )

    # 8. Dangerous executable/APK download path
    if DANGEROUS_EXT_RE.search(validated.path_and_query):
        heuristic_indicators.append(
            IndicatorItem(
                id="url-executable-download",
                dedup_key="malware_delivery:executable_url",
                correlation_group="malware_delivery",
                title="Direct Executable or Android APK Download Link",
                description="Link points directly to an APK or executable file, a primary vector for SMS-stealing banking malware.",
                severity="critical",
                weight=84.0,
                confidence=0.92,
                source_reliability=0.9,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"path={parsed.path}",
            )
        )

    # 9. Suspicious query parameters
    matched_q = [k for k in query_params if k.lower() in HIGH_RISK_QUERY_KEYS]
    if matched_q:
        heuristic_indicators.append(
            IndicatorItem(
                id="url-suspicious-query",
                dedup_key="url:suspicious_query_params",
                correlation_group="credential_harvesting",
                title="Sensitive or Redirect Query Parameters",
                description=f"URL includes sensitive/redirect query keys ({', '.join(matched_q)}), common in open-redirect or credential capture links.",
                severity="medium",
                weight=40.0,
                confidence=0.78,
                source_reliability=0.82,
                freshness_factor=1.0,
                engine="URL Structural & Reputation Analyzer",
                evidence=f"params={','.join(matched_q)}",
            )
        )

    # 10. Official domain informational note (does NOT exempt other signals, just informs)
    is_known_official = any(_is_official_domain(host, doms) for doms in PROTECTED_BRAND_DOMAINS.values())

    url_engine = EngineCheckResult(
        engine_id="url_structural",
        engine_name="URL Structural & Reputation Analyzer",
        status="completed",
        source="Local URL Lexical, Typosquatting & DNS Inspector",
        confidence=0.9,
        raw_summary=(
            f"Inspected '{validated.normalized_url}' (registrable domain '{reg_domain}', "
            f"DNS resolved={validated.dns_resolved})."
            + (" Matched known official domain list." if is_known_official else "")
        ),
        indicators=heuristic_indicators,
        metadata={
            "normalized_url": validated.normalized_url,
            "hostname": host,
            "registrable_domain": reg_domain,
            "resolved_ips": validated.resolved_ips,
            "is_known_official_domain": is_known_official,
        },
    )

    # 11. Active TLS / Redirect inspection (only if explicitly enabled via ALLOW_ACTIVE_URL_FETCH)
    if settings.allow_active_url_fetch:
        trace = safe_head_or_redirect_trace(
            validated.normalized_url,
            max_hops=settings.max_redirect_hops,
            timeout_seconds=settings.url_fetch_timeout_seconds,
        )
        tls_info = (
            _inspect_tls_cert(host, validated.resolved_ips[0], validated.port, settings.url_fetch_timeout_seconds)
            if validated.scheme == "https" and validated.resolved_ips
            else {"verified": False, "note": "Not HTTPS or unresolved"}
        )
        active_inds: list[IndicatorItem] = []
        if validated.scheme == "https" and validated.resolved_ips and not tls_info.get("verified"):
            active_inds.append(
                IndicatorItem(
                    id="url-tls-failure",
                    dedup_key="url:tls_verification_failed",
                    correlation_group="transport_security",
                    title="SSL/TLS Certificate Validation Failed",
                    description="Target HTTPS certificate failed verification or could not establish a valid TLS handshake.",
                    severity="high",
                    weight=62.0,
                    confidence=0.85,
                    source_reliability=0.9,
                    freshness_factor=1.0,
                    engine="SSRF-Guarded TLS & Redirect Inspector",
                    evidence=str(tls_info.get("error", "tls_failed")),
                )
            )
        if int(trace.get("redirect_count", 0)) >= 2:
            active_inds.append(
                IndicatorItem(
                    id="url-redirect-chain",
                    dedup_key="url:multi_redirect",
                    correlation_group="url_obfuscation",
                    title=f"Multi-Hop Redirect Chain ({trace.get('redirect_count')} hops)",
                    description=f"URL redirects across multiple hops to '{trace.get('final_url')}'.",
                    severity="medium",
                    weight=46.0,
                    confidence=0.85,
                    source_reliability=0.88,
                    freshness_factor=1.0,
                    engine="SSRF-Guarded TLS & Redirect Inspector",
                    evidence=f"final_url={trace.get('final_url')}",
                )
            )
        tls_engine = EngineCheckResult(
            engine_id="tls_redirect",
            engine_name="SSRF-Guarded TLS & Redirect Inspector",
            status="completed" if trace.get("completed") else "error",
            source="Pinned-IP HEAD & TLS Handshake",
            confidence=0.85 if trace.get("completed") else 0.2,
            raw_summary=f"Trace completed={trace.get('completed')}; TLS verified={tls_info.get('verified')}.",
            indicators=active_inds,
            error_reason=str(trace.get("reason")) if not trace.get("completed") else None,
            metadata={"trace": trace, "tls": tls_info},
        )
    else:
        tls_engine = EngineCheckResult(
            engine_id="tls_redirect",
            engine_name="SSRF-Guarded TLS & Redirect Inspector",
            status="skipped",
            source="Pinned-IP Active Probing (Disabled by Policy)",
            confidence=0.0,
            raw_summary="Active HTTP HEAD & live TLS certificate probing is disabled (ALLOW_ACTIVE_URL_FETCH=false) to preserve strict zero-egress isolation.",
            error_reason="ALLOW_ACTIVE_URL_FETCH=false",
        )

    # 12. Community reports DB lookup (never auto-condemns from single unverified report)
    target_hash = hashlib.sha256(reg_domain.encode("utf-8")).hexdigest()
    url_hash = hashlib.sha256(validated.normalized_url.lower().encode("utf-8")).hexdigest()
    reports = (
        db.query(CommunityReport)
        .filter(CommunityReport.target_hash.in_([target_hash, url_hash]))
        .all()
    )
    comm_inds: list[IndicatorItem] = []
    verified_count = sum(r.report_count for r in reports if r.status == "verified")
    unverified_count = sum(r.report_count for r in reports if r.status in {"unverified", "under_review"})
    if verified_count > 0:
        comm_inds.append(
            IndicatorItem(
                id="comm-verified-url",
                dedup_key="community:verified_report",
                correlation_group="community_intelligence",
                title="Verified Community Scam Report Match",
                description=f"Domain/URL matches {verified_count} moderator-verified scam report(s).",
                severity="high",
                weight=72.0,
                confidence=0.86,
                source_reliability=0.85,
                freshness_factor=0.95,
                engine="Community Threat Database",
                evidence=f"verified_reports={verified_count}",
            )
        )
    elif unverified_count > 0:
        comm_inds.append(
            IndicatorItem(
                id="comm-unverified-url",
                dedup_key="community:unverified_report",
                correlation_group="community_intelligence",
                title="Unverified Community Reports Exist (Caution Only)",
                description=(
                    f"{unverified_count} unverified community report(s) mention this domain/URL. "
                    "Unverified reports require corroboration and do not prove malicious intent alone."
                ),
                severity="low",
                weight=22.0,
                confidence=0.45,
                source_reliability=0.45,
                freshness_factor=0.9,
                engine="Community Threat Database",
                evidence=f"unverified_reports={unverified_count}",
            )
        )

    comm_engine = EngineCheckResult(
        engine_id="community_db",
        engine_name="Community Threat Database",
        status="completed",
        source="CyberShield Moderated Community Registry",
        confidence=0.75,
        raw_summary=f"Found {verified_count} verified and {unverified_count} unverified community report(s).",
        indicators=comm_inds,
    )

    # 13. External Threat Intelligence + AI Classifier
    gsb_engine = await check_google_safe_browsing(validated.normalized_url, allow_external_lookup)
    vt_engine = await check_virustotal_url(validated.normalized_url, allow_external_lookup)
    ai_payload, ai_engine = await classify_with_ai_and_heuristics(
        f"URL: {validated.normalized_url}\nDomain: {reg_domain}\nPath: {validated.path_and_query}",
        context_hint="URL threat classification",
        allow_external_lookup=allow_external_lookup,
    )

    # Determine primary scam category cleanly
    scam_category = ai_payload["scam_category"]
    if any(i.dedup_key == "malware_delivery:executable_url" for i in heuristic_indicators):
        scam_category = "malware_apk"
    elif any(i.correlation_group == "brand_impersonation" for i in heuristic_indicators):
        if any(b in host for b in ("sbi", "hdfc", "icici", "axis", "kotak", "pnb", "canara", "bob", "rbi")):
            scam_category = "banking_fraud"
        else:
            scam_category = "phishing"
    elif heuristic_indicators and scam_category == "benign_or_inconclusive":
        scam_category = "phishing"

    return (
        f"URL Scan: {host}",
        validated.normalized_url,
        [url_engine, tls_engine, gsb_engine, vt_engine, comm_engine, ai_engine],
        {"ai": ai_payload, "scam_category": scam_category, "metadata": {"normalized_url": validated.normalized_url}},
    )

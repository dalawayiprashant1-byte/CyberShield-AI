from __future__ import annotations

import hashlib
import io
import re

from pypdf import PdfReader
from pypdf.errors import PdfReadError
from sqlalchemy.orm import Session

from app.ai.classifier import classify_with_ai_and_heuristics
from app.core.ssrf import SSRFBlockedError
from app.scanners.url_scanner import scan_url_target
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem
from app.threat_intelligence.clamav import scan_bytes_with_clamav
from app.threat_intelligence.virustotal import check_virustotal_file_hash


PDF_URL_RE = re.compile(r"https?://[^\s<>\"'()\]\\]+", re.IGNORECASE)

DANGEROUS_PDF_TOKENS: list[tuple[bytes, str, str, float, str]] = [
    (
        b"/JavaScript",
        "pdf:javascript_action",
        "Embedded JavaScript inside PDF",
        82.0,
        "PDF files containing /JavaScript can attempt browser/viewer exploits or deceptive prompts.",
    ),
    (
        b"/JS",
        "pdf:javascript_action",
        "Embedded /JS Script Action inside PDF",
        80.0,
        "Compact /JS script token detected inside PDF object stream.",
    ),
    (
        b"/OpenAction",
        "pdf:auto_open_action",
        "Automatic Action Triggered on Document Open (/OpenAction)",
        74.0,
        "Document defines an automatic action that fires immediately when opened in a viewer.",
    ),
    (
        b"/AA",
        "pdf:additional_actions",
        "PDF Additional Event Actions (/AA)",
        56.0,
        "Document defines additional automatic event handlers (/AA).",
    ),
    (
        b"/Launch",
        "pdf:launch_command",
        "External Program Launch Action (/Launch)",
        92.0,
        "Critical threat indicator: /Launch instructs PDF viewers to execute external system commands or files.",
    ),
    (
        b"/EmbeddedFile",
        "pdf:embedded_file",
        "Embedded File Attachment Inside PDF",
        64.0,
        "PDF embeds secondary files, a technique sometimes used to smuggle malware payloads.",
    ),
    (
        b"/SubmitForm",
        "pdf:submit_form",
        "External Form Submission Action (/SubmitForm)",
        52.0,
        "PDF can exfiltrate filled fields to an external remote endpoint.",
    ),
]


def is_valid_pdf_magic(data: bytes) -> bool:
    return data.lstrip()[:5] == b"%PDF-"


async def scan_pdf_bytes(
    data: bytes,
    filename: str,
    db: Session,
    allow_external_lookup: bool = False,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Inspect PDF structure, active scripts, embedded URIs, metadata, AV, and AI text classification."""
    if not is_valid_pdf_magic(data):
        raise ValueError("Invalid PDF file signature: file does not start with %PDF- magic bytes.")

    sha256 = hashlib.sha256(data).hexdigest()
    struct_indicators: list[IndicatorItem] = []

    # 1. Raw structural token check (safe bounded byte scan, never executes JS/PDF)
    for token, dkey, title, weight, desc in DANGEROUS_PDF_TOKENS:
        if token in data:
            sev = "critical" if weight >= 80 else ("high" if weight >= 64 else "medium")
            struct_indicators.append(
                IndicatorItem(
                    id=f"pdf-{dkey.replace(':', '-')}",
                    dedup_key=dkey,
                    correlation_group="document_script_threat",
                    title=title,
                    description=desc,
                    severity=sev,  # type: ignore[arg-type]
                    weight=weight,
                    confidence=0.92,
                    source_reliability=0.92,
                    freshness_factor=1.0,
                    engine="PDF Structure & Object Analyzer",
                    evidence=f"token={token.decode('ascii', errors='ignore')}",
                )
            )

    # 2. Safe pypdf parsing with strict page cap against decompression bombs
    extracted_text_parts: list[str] = []
    extracted_uris: list[str] = []
    metadata_info: dict[str, str] = {}
    page_count = 0
    parse_error: str | None = None

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            struct_indicators.append(
                IndicatorItem(
                    id="pdf-encrypted",
                    dedup_key="pdf:encrypted",
                    correlation_group="document_obfuscation",
                    title="Password-Protected / Encrypted PDF",
                    description="Encrypted PDF hides its contents from automated inspection; verify source before unlocking.",
                    severity="medium",
                    weight=36.0,
                    confidence=0.88,
                    source_reliability=0.9,
                    freshness_factor=1.0,
                    engine="PDF Structure & Object Analyzer",
                    evidence="is_encrypted=True",
                )
            )
        else:
            if reader.metadata:
                for k, v in reader.metadata.items():
                    metadata_info[str(k)] = str(v)[:160]

            page_count = len(reader.pages)
            for idx in range(min(page_count, 50)):
                page = reader.pages[idx]
                text = page.extract_text() or ""
                if text:
                    extracted_text_parts.append(text[:4000])
                annots = page.get("/Annots") or []
                try:
                    for annot in annots:
                        obj = annot.get_object()
                        action = obj.get("/A")
                        if action and "/URI" in action:
                            uri = str(action["/URI"]).strip()
                            if uri:
                                extracted_uris.append(uri)
                except Exception:
                    pass
    except (PdfReadError, Exception) as exc:
        parse_error = f"PDF parser warning: {type(exc).__name__}"
        struct_indicators.append(
            IndicatorItem(
                id="pdf-malformed",
                dedup_key="pdf:malformed_structure",
                correlation_group="document_obfuscation",
                title="Malformed or Corrupt PDF Structure",
                description="Document failed strict PDF parsing; malformed containers are sometimes crafted to evade inspection.",
                severity="medium",
                weight=45.0,
                confidence=0.78,
                source_reliability=0.82,
                freshness_factor=1.0,
                engine="PDF Structure & Object Analyzer",
                evidence=parse_error,
            )
        )

    full_text = "\n".join(extracted_text_parts)
    for match in PDF_URL_RE.findall(full_text):
        extracted_uris.append(match.rstrip(".,);"))
    unique_urls = list(dict.fromkeys(extracted_uris))[:5]

    # Evaluate embedded URLs via URL analyzer
    for idx, url_item in enumerate(unique_urls):
        lower_uri = url_item.lower().strip()
        if lower_uri.startswith(("javascript:", "vbscript:", "data:")):
            struct_indicators.append(
                IndicatorItem(
                    id=f"pdf-script-uri-{idx}",
                    dedup_key="pdf:javascript_action",
                    correlation_group="document_script_threat",
                    title="Dangerous Script Scheme URI in PDF Annotation",
                    description=f"Embedded PDF link uses dangerous active scheme '{lower_uri.split(':', 1)[0]}:'.",
                    severity="critical",
                    weight=84.0,
                    confidence=0.95,
                    source_reliability=0.95,
                    freshness_factor=1.0,
                    engine="PDF Structure & Object Analyzer",
                    evidence=url_item[:120],
                )
            )
            continue
        try:
            _t, _s, sub_engines, _m = await scan_url_target(
                url_item, db=db, allow_external_lookup=allow_external_lookup
            )
            for se in sub_engines:
                if se.engine_id == "url_structural":
                    for ind in se.indicators:
                        struct_indicators.append(
                            IndicatorItem(
                                id=f"pdf-url-{idx}-{ind.id}",
                                dedup_key=ind.dedup_key,
                                correlation_group=ind.correlation_group,
                                title=f"Embedded PDF Link: {ind.title}",
                                description=f"URL '{url_item}' inside PDF triggered: {ind.description}",
                                severity=ind.severity,
                                weight=ind.weight,
                                confidence=ind.confidence,
                                source_reliability=ind.source_reliability,
                                freshness_factor=ind.freshness_factor,
                                engine="PDF Structure & Object Analyzer",
                                evidence=f"url={url_item} | {ind.evidence}",
                            )
                        )
        except SSRFBlockedError:
            struct_indicators.append(
                IndicatorItem(
                    id=f"pdf-url-blocked-{idx}",
                    dedup_key="url:internal_or_invalid_embedded_url",
                    correlation_group="url_obfuscation",
                    title="PDF Contains Link to Internal or Restricted Host",
                    description=f"Embedded PDF URI '{url_item}' targets an internal/private or invalid address.",
                    severity="medium",
                    weight=50.0,
                    confidence=0.85,
                    source_reliability=0.85,
                    freshness_factor=1.0,
                    engine="PDF Structure & Object Analyzer",
                    evidence=url_item,
                )
            )

    pdf_engine = EngineCheckResult(
        engine_id="pdf_structure",
        engine_name="PDF Structure & Object Analyzer",
        status="completed",
        source="Isolated PyPDF & Byte-Stream Inspector",
        confidence=0.92,
        raw_summary=(
            f"Inspected '{filename}' ({len(data)} bytes, {page_count} page(s), "
            f"{len(unique_urls)} embedded link(s), SHA-256={sha256[:12]}...)."
            + (f" {parse_error}" if parse_error else "")
        ),
        indicators=struct_indicators,
        metadata={
            "sha256": sha256,
            "page_count": page_count,
            "embedded_urls": unique_urls,
            "pdf_metadata": metadata_info,
        },
    )

    clam_engine = scan_bytes_with_clamav(data, filename)
    vt_engine = await check_virustotal_file_hash(sha256, allow_external_lookup)

    ai_input = (
        f"PDF Filename: {filename}\n"
        f"Embedded URLs: {', '.join(unique_urls) if unique_urls else 'None'}\n"
        f"Extracted Text:\n{full_text[:5000] if full_text.strip() else '[No extractable text]'}"
    )
    ai_payload, ai_engine = await classify_with_ai_and_heuristics(
        ai_input,
        context_hint="PDF document safety scan",
        allow_external_lookup=allow_external_lookup,
    )

    scam_cat = ai_payload["scam_category"]
    if any(i.correlation_group == "document_script_threat" for i in struct_indicators):
        scam_cat = "malware_apk"

    return (
        f"PDF Scan: {filename}",
        f"{filename} ({len(data) // 1024} KB, SHA-256 {sha256[:12]}...)",
        [pdf_engine, clam_engine, vt_engine, ai_engine],
        {"ai": ai_payload, "scam_category": scam_cat, "file_sha256": sha256},
    )

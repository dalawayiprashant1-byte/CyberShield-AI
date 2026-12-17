from __future__ import annotations

import socket
import struct

from app.core.config import get_settings
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


def scan_bytes_with_clamav(data: bytes, filename_label: str = "uploaded_file") -> EngineCheckResult:
    """Scan raw bytes via ClamAV clamd INSTREAM protocol when enabled and reachable."""
    settings = get_settings()
    if not settings.clamav_enabled:
        return EngineCheckResult(
            engine_id="clamav",
            engine_name="ClamAV Antivirus Engine",
            status="unavailable",
            source="ClamAV clamd (Disabled)",
            confidence=0.0,
            raw_summary="ClamAV antivirus engine is not enabled (CLAMAV_ENABLED=false).",
            error_reason="ClamAV daemon disabled in configuration.",
        )

    try:
        with socket.create_connection((settings.clamav_host, settings.clamav_port), timeout=8.0) as sock:
            sock.sendall(b"zINSTREAM\x00")
            chunk_size = 8192
            for offset in range(0, len(data), chunk_size):
                chunk = data[offset : offset + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))

            response_chunks: list[bytes] = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                response_chunks.append(buf)
                if b"\x00" in buf:
                    break

        reply = b"".join(response_chunks).replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
    except OSError as exc:
        return EngineCheckResult(
            engine_id="clamav",
            engine_name="ClamAV Antivirus Engine",
            status="unavailable",
            source=f"ClamAV ({settings.clamav_host}:{settings.clamav_port})",
            confidence=0.0,
            raw_summary="ClamAV daemon could not be reached for signature scanning.",
            error_reason=f"Connection error: {type(exc).__name__}",
        )

    indicators: list[IndicatorItem] = []
    if "FOUND" in reply:
        signature = reply.split(":", 1)[-1].replace("FOUND", "").strip()
        indicators.append(
            IndicatorItem(
                id="clamav-signature-match",
                dedup_key=f"malware_signature:clamav:{signature}",
                correlation_group="malware_signature",
                title=f"ClamAV Malware Signature Detected: {signature}",
                description=f"ClamAV antivirus flagged '{filename_label}' with signature '{signature}'.",
                severity="critical",
                weight=95.0,
                confidence=0.98,
                source_reliability=0.95,
                freshness_factor=0.95,
                engine="ClamAV Antivirus Engine",
                evidence=reply,
            )
        )
        summary = f"ClamAV detected malware signature: {signature}"
    elif reply.endswith("OK"):
        summary = "ClamAV scanned the file stream and found no known signatures (heuristic/new threats remain possible)."
    else:
        return EngineCheckResult(
            engine_id="clamav",
            engine_name="ClamAV Antivirus Engine",
            status="error",
            source="ClamAV clamd",
            confidence=0.0,
            raw_summary=f"Unexpected ClamAV response: {reply}",
            error_reason=reply,
        )

    return EngineCheckResult(
        engine_id="clamav",
        engine_name="ClamAV Antivirus Engine",
        status="completed",
        source=f"ClamAV ({settings.clamav_host}:{settings.clamav_port})",
        confidence=0.9,
        raw_summary=summary,
        indicators=indicators,
        metadata={"reply": reply},
    )

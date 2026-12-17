from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunparse

import httpx


class SSRFBlockedError(ValueError):
    """Raised when a URL fails SSRF, scheme, or private-network validation."""


CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
METADATA_IPS = {"169.254.169.254", "169.254.170.2", "fd00:ec2::254"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "kubernetes.default.svc",
}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".home.arpa", ".corp", ".lan")


@dataclass(frozen=True)
class ValidatedURL:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    resolved_ips: list[str]
    dns_resolved: bool


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is private, loopback, link-local, reserved, CGNAT, or metadata."""
    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if str(ip_obj) in METADATA_IPS:
        return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True
    return False


def _parse_c_int(token: str) -> int:
    """Parse decimal, 0x-hex, or C-style leading-zero octal (e.g. 0177) integers."""
    if token.lower().startswith("0x"):
        return int(token, 16)
    if len(token) > 1 and token.startswith("0"):
        return int(token, 8)
    return int(token, 10)


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect direct IPs including integer, hex, or C-style octal IPv4 notations."""
    clean = host.strip("[]")
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Pure integer IPv4 (decimal, 0x-hex, or leading-zero octal)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)", clean):
        try:
            val = _parse_c_int(clean)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass

    # Dotted octal / hex / shorthand 2-3 part inet_aton IPv4 (e.g. 127.1, 0177.0.0.1, 0x7f.1)
    parts = clean.split(".")
    if 2 <= len(parts) <= 4:
        try:
            octets = [_parse_c_int(p) for p in parts]
            if len(octets) == 2 and 0 <= octets[0] <= 255 and 0 <= octets[1] <= 0xFFFFFF:
                val = (octets[0] << 24) | octets[1]
                return ipaddress.IPv4Address(val)
            if len(octets) == 3 and 0 <= octets[0] <= 255 and 0 <= octets[1] <= 255 and 0 <= octets[2] <= 0xFFFF:
                val = (octets[0] << 24) | (octets[1] << 16) | octets[2]
                return ipaddress.IPv4Address(val)
            if len(octets) == 4 and all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(".".join(str(o) for o in octets))
        except ValueError:
            pass

    return None


def validate_and_normalize_url(raw_url: str, resolve_dns: bool = True) -> ValidatedURL:
    """Validate URL syntax, enforce http(s), prevent SSRF & private IP access."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise SSRFBlockedError("URL cannot be empty.")
    if len(candidate) > 2048:
        raise SSRFBlockedError("URL exceeds maximum allowed length (2048 characters).")
    if any(ch in candidate for ch in ("\r", "\n", "\x00", "\t")):
        raise SSRFBlockedError("URL contains forbidden control characters.")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("URLs containing embedded credentials (userinfo@host) are blocked.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL is missing a valid hostname.")

    # Convert IDN to ASCII punycode safely
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFBlockedError("Invalid internationalized domain name.") from exc

    if ascii_host in BLOCKED_HOSTNAMES or any(ascii_host.endswith(s) for s in BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Access to internal or reserved hostname '{ascii_host}' is blocked.")

    obfuscated_ip = _parse_obfuscated_ip(ascii_host)
    if obfuscated_ip is not None:
        if _is_forbidden_ip(obfuscated_ip):
            raise SSRFBlockedError(f"Access to private/restricted IP address '{obfuscated_ip}' is blocked.")
        # Normalize literal public IPv4/IPv6
        resolved_ips = [str(obfuscated_ip)]
        dns_resolved = True
    else:
        if "." not in ascii_host:
            raise SSRFBlockedError(f"Single-label internal hostname '{ascii_host}' is blocked.")
        resolved_ips = []
        dns_resolved = False

    port = parsed.port or (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise SSRFBlockedError("Invalid port number in URL.")

    if resolve_dns and obfuscated_ip is None:
        try:
            addr_infos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
            seen: list[str] = []
            for info in addr_infos:
                ip_str = info[4][0].split("%")[0]
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_forbidden_ip(ip_obj):
                    raise SSRFBlockedError(
                        f"Domain '{ascii_host}' resolved to restricted IP address '{ip_obj}'."
                    )
                if str(ip_obj) not in seen:
                    seen.append(str(ip_obj))
            resolved_ips = seen
            dns_resolved = bool(seen)
        except SSRFBlockedError:
            raise
        except socket.gaierror:
            # DNS resolution can legitimately fail offline or for dead phishing domains
            resolved_ips = []
            dns_resolved = False

    netloc = ascii_host
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        netloc = f"{ascii_host}:{port}"

    path = parsed.path or "/"
    normalized_url = urlunparse((scheme, netloc, path, "", parsed.query, ""))
    path_and_query = path + (f"?{parsed.query}" if parsed.query else "")

    return ValidatedURL(
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=ascii_host,
        port=port,
        path_and_query=path_and_query,
        resolved_ips=resolved_ips,
        dns_resolved=dns_resolved,
    )


def safe_head_or_redirect_trace(
    raw_url: str,
    max_hops: int = 4,
    timeout_seconds: int = 5,
) -> dict[str, object]:
    """Safely trace HTTP redirects using IP pinning & strict per-hop SSRF validation.

    Uses HEAD requests with no body download or execution, strictly bounded hops,
    and pins the validated public IP via SNI/Host override to prevent DNS rebinding.
    """
    current_url = raw_url
    chain: list[dict[str, object]] = []

    for hop in range(max_hops + 1):
        validated = validate_and_normalize_url(current_url, resolve_dns=True)
        if not validated.resolved_ips:
            return {
                "completed": False,
                "reason": f"DNS did not resolve for {validated.hostname}",
                "chain": chain,
                "final_url": validated.normalized_url,
            }

        pinned_ip = validated.resolved_ips[0]
        ip_obj = ipaddress.ip_address(pinned_ip)
        if _is_forbidden_ip(ip_obj):
            raise SSRFBlockedError(f"Blocked restricted IP {pinned_ip} prior to connect.")

        target_host_literal = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
        pinned_netloc = f"{target_host_literal}:{validated.port}"
        pinned_url = f"{validated.scheme}://{pinned_netloc}{validated.path_and_query}"

        headers = {"Host": validated.hostname, "User-Agent": "CyberShield-SafeInspector/1.0"}
        extensions = {"sni_hostname": validated.hostname} if validated.scheme == "https" else {}

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=httpx.Timeout(timeout_seconds),
                verify=True,
                trust_env=False,
            ) as client:
                response = client.request(
                    "HEAD",
                    pinned_url,
                    headers=headers,
                    extensions=extensions,
                )
        except httpx.HTTPError as exc:
            return {
                "completed": False,
                "reason": f"Network inspection halted at hop {hop}: {type(exc).__name__}",
                "chain": chain,
                "final_url": validated.normalized_url,
            }

        chain.append(
            {
                "hop": hop,
                "url": validated.normalized_url,
                "resolved_ip": pinned_ip,
                "status_code": response.status_code,
            }
        )

        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if not location:
                break
            next_url = urljoin(validated.normalized_url, location)
            # Validate next hop immediately before iterating
            validate_and_normalize_url(next_url, resolve_dns=True)
            current_url = next_url
            continue

        return {
            "completed": True,
            "chain": chain,
            "final_url": validated.normalized_url,
            "final_status": response.status_code,
            "redirect_count": len(chain) - 1,
        }

    return {
        "completed": False,
        "reason": f"Exceeded maximum redirect limit ({max_hops}).",
        "chain": chain,
        "final_url": current_url,
        "redirect_count": len(chain),
    }

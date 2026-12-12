"""
Layer 2: Domain WHOIS age lookup, TLS certificate inspection, and SSRF-safe
HTTP redirect chain tracing.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import ssl
import tempfile
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse

import httpx
import tldextract
import whois

from app.schemas import EvidenceItem, NetworkMetadata
from ml.feature_extractor import normalize_url

_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=os.path.join(tempfile.gettempdir(), "tldextract_cache")
)
MAX_REDIRECTS = 5
USER_AGENT = "PhishGuardXAI-SecurityScanner/1.0 (+https://github.com)"


def _is_forbidden_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def _validate_target_ssrf(url: str) -> tuple[bool, str | None]:
    """
    Validate scheme and resolve DNS to ensure no target address points to
    internal or reserved IP space.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Blocked non-HTTP scheme: {parsed.scheme}"

    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname in URL"

    if hostname.lower() in {"localhost", "metadata.google.internal"}:
        return False, f"Blocked restricted internal hostname: {hostname}"

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False, "DNS resolution failed for hostname"

    if not addr_info:
        return False, "No DNS A/AAAA records resolved"

    for entry in addr_info:
        resolved_ip = entry[4][0]
        if _is_forbidden_ip(resolved_ip):
            return False, f"SSRF protection blocked private/reserved IP ({resolved_ip})"

    return True, None


def _sync_whois_lookup(registered_domain: str) -> tuple[int | None, str | None]:
    """Blocking WHOIS lookup executed in a bounded worker thread."""
    try:
        record = whois.whois(registered_domain)
        creation = record.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        age_days: int | None = None
        if isinstance(creation, datetime):
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=UTC)
            delta = datetime.now(UTC) - creation
            age_days = max(0, delta.days)
        registrar = record.registrar if isinstance(record.registrar, str) else None
        return age_days, registrar
    except Exception:
        return None, None


def _sync_ssl_check(hostname: str) -> tuple[bool | None, str | None]:
    """Inspect TLS certificate validity and issuer on port 443."""
    try:
        ctx = ssl.create_default_context()
        with (
            socket.create_connection((hostname, 443), timeout=3.0) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock,
        ):
            cert = tls_sock.getpeercert()
            if not cert:
                return False, None
            issuer_parts = dict(item[0] for item in cert.get("issuer", ()))
            issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
            return True, issuer
    except ssl.SSLError:
        return False, "Invalid or untrusted TLS certificate"
    except Exception:
        return None, None


async def _trace_redirects_safely(start_url: str) -> tuple[str, list[str], str | None]:
    """
    Follow HTTP redirects manually up to MAX_REDIRECTS while re-running SSRF
    validation on every single hop.
    """
    current_url = start_url
    hops: list[str] = [start_url]
    timeout = httpx.Timeout(4.0, connect=2.5)

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        headers={"User-Agent": USER_AGENT},
        verify=True,
    ) as client:
        for _ in range(MAX_REDIRECTS):
            allowed, reason = await asyncio.to_thread(_validate_target_ssrf, current_url)
            if not allowed:
                return current_url, hops, reason

            try:
                response = await client.head(current_url)
                if response.status_code in {403, 405}:
                    response = await client.get(current_url)
            except httpx.HTTPError:
                break

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    break
                next_url = urljoin(current_url, location)
                if next_url in hops:
                    break
                hops.append(next_url)
                current_url = next_url
            else:
                break

    return current_url, hops, None


async def inspect_network_and_domain(
    raw_url: str,
) -> tuple[int, list[EvidenceItem], NetworkMetadata]:
    """
    Execute Layer 2 checks concurrently with strict timeouts and SSRF protection.
    Returns (layer2_score_0_to_100, evidence_items, network_metadata).
    """
    normalized = normalize_url(raw_url)
    evidence: list[EvidenceItem] = []
    score = 0

    allowed, block_reason = await asyncio.to_thread(_validate_target_ssrf, normalized)
    if not allowed:
        is_ssrf = bool(block_reason and "SSRF" in block_reason)
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Network Probe Halted",
                status="fail" if is_ssrf else "warn",
                detail=block_reason or "Target could not be safely reached.",
                impact_score=30 if is_ssrf else 10,
            )
        )
        meta = NetworkMetadata(
            final_url=normalized,
            redirect_hops=[normalized],
            domain_age_days=None,
            registrar=None,
            ssl_valid=None,
            ssl_issuer=None,
            ssrf_blocked=is_ssrf,
            ssrf_reason=block_reason,
        )
        return (30 if is_ssrf else 10), evidence, meta

    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    ext = _EXTRACTOR(hostname)
    registered_domain = f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else hostname

    whois_task = asyncio.wait_for(
        asyncio.to_thread(_sync_whois_lookup, registered_domain), timeout=4.5
    )
    ssl_task = asyncio.wait_for(asyncio.to_thread(_sync_ssl_check, hostname), timeout=3.5)
    redirect_task = _trace_redirects_safely(normalized)

    results = await asyncio.gather(whois_task, ssl_task, redirect_task, return_exceptions=True)

    domain_age_days, registrar = (None, None)
    if isinstance(results[0], tuple):
        domain_age_days, registrar = results[0]

    ssl_valid, ssl_issuer = (None, None)
    if isinstance(results[1], tuple):
        ssl_valid, ssl_issuer = results[1]

    final_url, hops, hop_block_reason = (normalized, [normalized], None)
    if isinstance(results[2], tuple):
        final_url, hops, hop_block_reason = results[2]

    if domain_age_days is not None:
        if domain_age_days < 30:
            score += 35
            evidence.append(
                EvidenceItem(
                    layer="Layer 2: Domain & Network",
                    title="Newly Registered Domain",
                    status="fail",
                    detail=f"Domain is only {domain_age_days} days old (threshold: 30 days).",
                    impact_score=35,
                )
            )
        elif domain_age_days < 180:
            score += 12
            evidence.append(
                EvidenceItem(
                    layer="Layer 2: Domain & Network",
                    title="Young Domain Age",
                    status="warn",
                    detail=f"Domain registered {domain_age_days} days ago.",
                    impact_score=12,
                )
            )
        else:
            evidence.append(
                EvidenceItem(
                    layer="Layer 2: Domain & Network",
                    title="Established Domain Age",
                    status="pass",
                    detail=f"Domain has been active for {domain_age_days} days.",
                    impact_score=0,
                )
            )
    else:
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="WHOIS Age Unavailable",
                status="info",
                detail="Registry WHOIS record omitted creation date or timed out.",
                impact_score=0,
            )
        )

    if ssl_valid is True:
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Valid TLS Certificate",
                status="pass",
                detail=f"Verified TLS certificate issued by {ssl_issuer or 'trusted CA'}.",
                impact_score=0,
            )
        )
    elif ssl_valid is False:
        score += 25
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Invalid TLS Certificate",
                status="fail",
                detail="TLS handshake failed due to untrusted, expired, or mismatched certificate.",
                impact_score=25,
            )
        )

    hop_count = max(0, len(hops) - 1)
    if hop_block_reason:
        score += 30
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Unsafe Redirect Blocked",
                status="fail",
                detail=hop_block_reason,
                impact_score=30,
            )
        )
    elif hop_count >= 2:
        score += 18
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Multi-Hop Redirect Chain",
                status="warn",
                detail=f"URL redirected {hop_count} times before reaching {final_url}.",
                impact_score=18,
            )
        )
    elif hop_count == 1:
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Single Redirect Detected",
                status="info",
                detail=f"Redirected once to {final_url}.",
                impact_score=0,
            )
        )
    else:
        evidence.append(
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Direct Destination",
                status="pass",
                detail="No intermediate HTTP redirects detected.",
                impact_score=0,
            )
        )

    metadata = NetworkMetadata(
        final_url=final_url,
        redirect_hops=hops,
        domain_age_days=domain_age_days,
        registrar=registrar,
        ssl_valid=ssl_valid,
        ssl_issuer=ssl_issuer,
        ssrf_blocked=bool(hop_block_reason and "SSRF" in hop_block_reason),
        ssrf_reason=hop_block_reason,
    )
    return min(score, 100), evidence, metadata

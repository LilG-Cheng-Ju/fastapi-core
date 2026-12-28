"""Outbound SSRF protection verifying resolved public IP addresses."""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.IPv6Network("2002::/16"),  # 6to4 transition prefix
    ipaddress.IPv6Network("2001::/32"),  # Teredo transition prefix
)


def is_public_ip(raw_ip: str) -> bool:
    """Return True only when raw_ip parses to a globally routable public IP."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif any(addr in network for network in _BLOCKED_IPV6_NETWORKS):
            return False

    return addr.is_global and not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


async def ensure_public_url_target(hostname: str | None) -> None:
    """Reject hostnames resolving to loopback, link-local, or private IP ranges."""
    if not hostname:
        raise ValueError("Missing target hostname")

    host = hostname.strip().rstrip(".")
    if not host:
        raise ValueError("Missing target hostname")

    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1].strip()
        try:
            parsed_ip = ipaddress.ip_address(inner)
        except ValueError as exc:
            raise ValueError(f"Invalid target IP address: {host}") from exc
        if not isinstance(parsed_ip, ipaddress.IPv6Address):
            raise ValueError(f"Invalid bracketed IPv6 literal: {host}")
        if not is_public_ip(inner):
            raise ValueError("Target IP address is not publicly routable")
        return

    # Literal IP hostnames can be checked without DNS resolution.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not is_public_ip(host):
            raise ValueError("Target IP address is not publicly routable")
        return

    loop = asyncio.get_running_loop()
    try:
        addr_info = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve target hostname: {host}") from exc

    resolved_ips = [str(entry[4][0]) for entry in addr_info if entry[4]]
    if not resolved_ips or any(not is_public_ip(ip) for ip in resolved_ips):
        raise ValueError(f"Target hostname resolves to non-public address: {host}")


async def ensure_public_url(
    url: str,
    *,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
) -> str:
    """Validate URL scheme and ensure its hostname resolves strictly to public IPs."""
    parsed = urlsplit(url)
    normalized_schemes = {scheme.lower() for scheme in allowed_schemes}
    if not parsed.scheme or parsed.scheme.lower() not in normalized_schemes:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme or '<none>'}")
    if not parsed.hostname:
        raise ValueError("Missing target hostname")

    await ensure_public_url_target(parsed.hostname)
    return url


__all__ = [
    "ensure_public_url",
    "ensure_public_url_target",
    "is_public_ip",
]

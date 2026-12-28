"""Unit tests for outbound SSRF protection helpers."""

import asyncio
import socket
from unittest.mock import patch

import pytest

from fastapi_core.security.ssrf import (
    ensure_public_url,
    ensure_public_url_target,
    is_public_ip,
)


@pytest.mark.parametrize(
    "raw_ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        " 8.8.4.4 ",
        "2606:4700:4700::1111",
        "::ffff:8.8.8.8",
    ],
)
def test_is_public_ip_allows_globally_routable_addresses(raw_ip: str) -> None:
    assert is_public_ip(raw_ip) is True


@pytest.mark.parametrize(
    "raw_ip",
    [
        "",
        "not-an-ip",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",  # RFC 6598 CGNAT
        "100.127.255.254",  # RFC 6598 CGNAT upper bound
        "0.0.0.0",
        "224.0.0.1",
        "192.0.2.1",  # TEST-NET-1
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "64:ff9b::7f00:1",  # NAT64 well-known prefix
        "64:ff9b::8.8.8.8",  # NAT64 well-known prefix
        "64:ff9b:1::1",  # NAT64 local-use prefix
        "2002:7f00:0001::1",  # 6to4 transition prefix
        "2002:0808:0808::1",  # 6to4 transition prefix
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",  # Teredo transition prefix
    ],
)
def test_is_public_ip_rejects_non_public_and_special_addresses(raw_ip: str) -> None:
    assert is_public_ip(raw_ip) is False


@pytest.mark.asyncio
async def test_ensure_public_url_target_literals_and_brackets() -> None:
    await ensure_public_url_target("8.8.8.8")
    await ensure_public_url_target("8.8.8.8.")
    await ensure_public_url_target("2606:4700:4700::1111")
    await ensure_public_url_target("[2606:4700:4700::1111]")
    await ensure_public_url_target(" [2606:4700:4700::1111]. ")

    for bad_target in (
        None,
        "",
        "   ",
        ".",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "::1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[127.0.0.1]",
        "[8.8.8.8]",
        "[not-an-ip]",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
    ):
        with pytest.raises(ValueError):
            await ensure_public_url_target(bad_target)


@pytest.mark.asyncio
async def test_ensure_public_url_target_dns_resolution_edge_cases() -> None:
    loop = asyncio.get_running_loop()

    async def _all_public(
        *_args: object, **_kwargs: object
    ) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:4700:4700::1111", 0, 0, 0),
            ),
        ]

    with patch.object(loop, "getaddrinfo", side_effect=_all_public):
        await ensure_public_url_target("public.example.test.")

    async def _mixed_rebind(
        *_args: object, **_kwargs: object
    ) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 0)),
        ]

    with (
        patch.object(loop, "getaddrinfo", side_effect=_mixed_rebind),
        pytest.raises(ValueError, match="non-public"),
    ):
        await ensure_public_url_target("rebind.example.test")

    async def _empty_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return []

    with (
        patch.object(loop, "getaddrinfo", side_effect=_empty_dns),
        pytest.raises(ValueError, match="non-public"),
    ):
        await ensure_public_url_target("empty.example.test")

    with (
        patch.object(
            loop,
            "getaddrinfo",
            side_effect=socket.gaierror("DNS failure"),
        ),
        pytest.raises(ValueError, match="Could not resolve"),
    ):
        await ensure_public_url_target("broken.example.test")


@pytest.mark.asyncio
async def test_ensure_public_url_validates_scheme_host_and_target() -> None:
    url = "https://8.8.8.8/dns-query"
    assert await ensure_public_url(url) == url

    custom = "ws://[2606:4700:4700::1111]:8080/stream"
    assert (
        await ensure_public_url(custom, allowed_schemes=frozenset({"ws", "wss"}))
        == custom
    )

    for bad_url in (
        "ftp://8.8.8.8/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "//8.8.8.8/no-scheme",
        "https:///missing-host",
        "http://127.0.0.1:8000/secret",
        "http://[::1]:8000/secret",
        "http://[::ffff:127.0.0.1]/secret",
        "http://100.64.0.1/internal",
        "http://[64:ff9b::7f00:1]/nat64",
    ):
        with pytest.raises(ValueError):
            await ensure_public_url(bad_url)

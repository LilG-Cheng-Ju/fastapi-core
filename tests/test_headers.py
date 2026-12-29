"""Unit and ASGI integration tests for EdgeSecurityMiddleware and headers."""

from collections.abc import AsyncGenerator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse, StreamingResponse
from httpx import ASGITransport, AsyncClient
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fastapi_core.observability.logging import get_request_id
from fastapi_core.security.headers import (
    REQUEST_ID_PATTERN,
    EdgeSecurityConfig,
    EdgeSecurityMiddleware,
    apply_security_headers,
    install_edge_middleware,
)


def test_request_id_pattern_validation() -> None:
    assert REQUEST_ID_PATTERN.fullmatch("req-123_abc.xyz")
    assert REQUEST_ID_PATTERN.fullmatch("a" * 64)
    assert not REQUEST_ID_PATTERN.fullmatch("")
    assert not REQUEST_ID_PATTERN.fullmatch("a" * 65)
    assert not REQUEST_ID_PATTERN.fullmatch("bad id!@#")
    assert not REQUEST_ID_PATTERN.fullmatch("line\nbreak")


def test_apply_security_headers_prefix_boundaries_and_defaults() -> None:
    config = EdgeSecurityConfig(
        is_dev=True,
        no_store_prefixes=("/api/", "/mcp", "/oauth/"),
        no_store_exclude_prefixes=("/api/v1/public/",),
        pragma_no_cache_prefixes=("/oauth/",),
        relaxed_csp_paths=("/docs", "/redoc"),
    )

    # "/mcp" and "/mcp/messages" match; "/mcp-other" must NOT match.
    for path, expect_no_store in (
        ("/mcp", True),
        ("/mcp/messages", True),
        ("/mcp-other", False),
        ("/api/v1/items", True),
        ("/api/v1/public/static", False),
    ):
        headers = MutableHeaders()
        apply_security_headers(path, headers, config=config)
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert headers["Content-Security-Policy"] == (
            "default-src 'none'; frame-ancestors 'none'"
        )
        assert ("Cache-Control" in headers) is expect_no_store

    # OAuth prefix emits both Cache-Control: no-store and Pragma: no-cache.
    oauth_headers = MutableHeaders()
    apply_security_headers("/oauth/token", oauth_headers, config=config)
    assert oauth_headers["Cache-Control"] == "no-store"
    assert oauth_headers["Pragma"] == "no-cache"

    # Root prefix "/" matches every path.
    root_headers = MutableHeaders()
    apply_security_headers(
        "/anything",
        root_headers,
        config=EdgeSecurityConfig(no_store_prefixes=("/",)),
    )
    assert root_headers["Cache-Control"] == "no-store"

    # Explicit headers set by handlers are preserved.
    preset = MutableHeaders({"Cache-Control": "public, max-age=60"})
    apply_security_headers("/api/v1/items", preset, config=config)
    assert preset["Cache-Control"] == "public, max-age=60"


@pytest.mark.asyncio
async def test_edge_middleware_request_id_context_and_masked_500() -> None:
    app = FastAPI()
    install_edge_middleware(app, is_dev=False)

    @app.get("/api/ok")
    async def _ok() -> dict[str, str]:
        return {"request_id": get_request_id()}

    @app.get("/api/boom")
    async def _boom() -> None:
        raise RuntimeError("secret db password")

    assert get_request_id() == "-"
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        ok = await client.get("/api/ok", headers={"X-Request-ID": "trace-ok_1"})
        assert ok.status_code == 200
        assert ok.headers["X-Request-ID"] == "trace-ok_1"
        assert ok.json() == {"request_id": "trace-ok_1"}
        assert ok.headers["Cache-Control"] == "no-store"
        assert ok.headers["X-Content-Type-Options"] == "nosniff"
        assert get_request_id() == "-"

        # Unsafe request ID is replaced with generated 16-char hex ID.
        bad = await client.get("/api/ok", headers={"X-Request-ID": "bad id!"})
        assert bad.status_code == 200
        generated_id = bad.headers["X-Request-ID"]
        assert generated_id != "bad id!"
        assert len(generated_id) == 16
        assert bad.json() == {"request_id": generated_id}

        # Masked 500 carries X-Request-ID AND edge security headers.
        boom = await client.get("/api/boom", headers={"X-Request-ID": "trace-500"})
        assert boom.status_code == 500
        assert boom.json() == {
            "detail": "Internal server error",
            "request_id": "trace-500",
        }
        assert "secret" not in boom.text
        assert boom.headers["X-Request-ID"] == "trace-500"
        assert boom.headers["X-Content-Type-Options"] == "nosniff"
        assert boom.headers["X-Frame-Options"] == "DENY"
        assert boom.headers["Cache-Control"] == "no-store"
        assert (
            boom.headers["Content-Security-Policy"]
            == "default-src 'none'; frame-ancestors 'none'"
        )
        assert get_request_id() == "-"


@pytest.mark.asyncio
async def test_edge_middleware_dev_docs_csp_relaxation() -> None:
    app = FastAPI()
    install_edge_middleware(
        app,
        config=EdgeSecurityConfig(
            is_dev=True,
            relaxed_csp_paths=("/docs", "/redoc"),
            no_store_prefixes=("/api/",),
        ),
    )

    @app.get("/docs")
    async def _docs() -> JSONResponse:
        return JSONResponse({"docs": True})

    @app.get("/other")
    async def _other() -> JSONResponse:
        return JSONResponse({"other": True})

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        docs_resp = await client.get("/docs")
        assert docs_resp.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
        assert "Cache-Control" not in docs_resp.headers

        other_resp = await client.get("/other")
        assert (
            other_resp.headers["Content-Security-Policy"]
            == "default-src 'none'; frame-ancestors 'none'"
        )


@pytest.mark.asyncio
async def test_edge_middleware_reraises_when_unmasked_or_response_started() -> None:
    unmasked_app = FastAPI()
    install_edge_middleware(unmasked_app, mask_unhandled_exceptions=False)

    @unmasked_app.get("/boom")
    async def _boom() -> None:
        raise RuntimeError("visible boom")

    async with AsyncClient(
        transport=ASGITransport(app=unmasked_app),
        base_url="http://test",
    ) as client:
        with pytest.raises(RuntimeError, match="visible boom"):
            await client.get("/boom", headers={"X-Request-ID": "trace-unmasked"})
    assert get_request_id() == "-"

    streaming_app = FastAPI()
    install_edge_middleware(streaming_app, mask_unhandled_exceptions=True)

    @streaming_app.get("/stream-boom")
    async def _stream_boom() -> StreamingResponse:
        async def _gen() -> AsyncGenerator[bytes, None]:
            yield b"first-chunk"
            raise RuntimeError("mid-stream failure")

        return StreamingResponse(_gen(), media_type="text/plain")

    async with AsyncClient(
        transport=ASGITransport(app=streaming_app),
        base_url="http://test",
    ) as client:
        with pytest.raises(RuntimeError, match="mid-stream failure"):
            await client.get("/stream-boom")
    assert get_request_id() == "-"


@pytest.mark.asyncio
async def test_edge_middleware_passes_non_http_scopes_through() -> None:
    seen_scopes: list[str] = []

    async def _inner(scope: Scope, receive: Receive, send: Send) -> None:
        del receive, send
        seen_scopes.append(scope["type"])

    middleware: ASGIApp = EdgeSecurityMiddleware(_inner)

    async def _noop_receive() -> Message:
        return {"type": "lifespan.startup"}

    async def _noop_send(_message: Message) -> None:
        return None

    await middleware({"type": "lifespan"}, _noop_receive, _noop_send)
    await middleware({"type": "websocket"}, _noop_receive, _noop_send)
    assert seen_scopes == ["lifespan", "websocket"]
    assert get_request_id() == "-"


def test_default_config_omits_optional_headers_matching_v0_1_0() -> None:
    for policy in (None, ""):
        headers = MutableHeaders()
        apply_security_headers(
            "/api/v1/items",
            headers,
            config=EdgeSecurityConfig(permissions_policy=policy),
        )
        assert "Permissions-Policy" not in headers
        assert set(headers.keys()) == {
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "content-security-policy",
            "cache-control",
        }


def test_apply_security_headers_permissions_policy_and_extra_headers() -> None:
    policy = "geolocation=(), microphone=(), camera=()"
    config = EdgeSecurityConfig(
        permissions_policy=policy,
        extra_headers=(
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("X-Custom-Edge", "enabled"),
        ),
    )

    headers = MutableHeaders()
    apply_security_headers("/healthz", headers, config=config)
    assert headers["Permissions-Policy"] == policy
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert headers["X-Custom-Edge"] == "enabled"
    assert headers["X-Frame-Options"] == "DENY"

    # Explicit handler headers must never be overwritten.
    preset = MutableHeaders(
        {
            "Permissions-Policy": "camera=(self)",
            "Cross-Origin-Opener-Policy": "unsafe-none",
            "X-Custom-Edge": "route-override",
        }
    )
    apply_security_headers("/healthz", preset, config=config)
    assert preset["Permissions-Policy"] == "camera=(self)"
    assert preset["Cross-Origin-Opener-Policy"] == "unsafe-none"
    assert preset["X-Custom-Edge"] == "route-override"


def test_extra_headers_normalized_to_hashable_tuples() -> None:
    raw_list: Any = [["X-One", "1"], ("X-Two", "2")]
    cfg = EdgeSecurityConfig(extra_headers=raw_list)
    assert cfg.extra_headers == (("X-One", "1"), ("X-Two", "2"))
    assert isinstance(hash(cfg), int)


@pytest.mark.asyncio
async def test_install_edge_middleware_forwards_optional_headers_and_masked_500() -> (
    None
):
    policy = "geolocation=(), microphone=(), camera=()"
    app = FastAPI()
    install_edge_middleware(
        app,
        permissions_policy=policy,
        extra_headers=(
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("X-Edge-Tag", "v2"),
        ),
    )

    @app.get("/api/items")
    async def _items() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/api/custom")
    async def _custom() -> JSONResponse:
        return JSONResponse(
            {"ok": True},
            headers={
                "Permissions-Policy": "geolocation=(self)",
                "X-Edge-Tag": "custom",
            },
        )

    @app.get("/api/boom")
    async def _boom() -> None:
        raise RuntimeError("internal failure")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        ok = await client.get("/api/items")
        assert ok.status_code == 200
        assert ok.headers["Permissions-Policy"] == policy
        assert ok.headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert ok.headers["X-Edge-Tag"] == "v2"

        custom = await client.get("/api/custom")
        assert custom.status_code == 200
        assert custom.headers["Permissions-Policy"] == "geolocation=(self)"
        assert custom.headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert custom.headers["X-Edge-Tag"] == "custom"

        boom = await client.get("/api/boom", headers={"X-Request-ID": "trace-opt-500"})
        assert boom.status_code == 500
        assert boom.json() == {
            "detail": "Internal server error",
            "request_id": "trace-opt-500",
        }
        assert boom.headers["X-Request-ID"] == "trace-opt-500"
        assert boom.headers["Permissions-Policy"] == policy
        assert boom.headers["Cross-Origin-Resource-Policy"] == "same-origin"
        assert boom.headers["X-Edge-Tag"] == "v2"
        assert boom.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_install_edge_middleware_defaults_and_config_precedence() -> None:
    app = FastAPI()
    install_edge_middleware(app)

    @app.get("/ping")
    async def _ping() -> dict[str, str]:
        return {"status": "ok"}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        resp = await client.get("/ping")
        assert resp.status_code == 200
        assert "Permissions-Policy" not in resp.headers

    # Explicit config= takes precedence over keyword options.
    override_app = FastAPI()
    install_edge_middleware(
        override_app,
        config=EdgeSecurityConfig(permissions_policy="camera=()"),
        permissions_policy="microphone=()",
        extra_headers=(("X-Ignored", "1"),),
    )

    @override_app.get("/ping")
    async def _ping_override() -> dict[str, str]:
        return {"status": "ok"}

    async with AsyncClient(
        transport=ASGITransport(app=override_app),
        base_url="http://test",
    ) as client:
        resp = await client.get("/ping")
        assert resp.headers["Permissions-Policy"] == "camera=()"
        assert "X-Ignored" not in resp.headers


@pytest.mark.parametrize(
    "kwargs",
    [
        {"permissions_policy": "camera=()\r\nX-Injected: 1"},
        {"permissions_policy": "camera=()\nX-Injected: 1"},
        {"permissions_policy": "camera=()\x00"},
        {"permissions_policy": "camera=()\u2603"},
        {"permissions_policy": "   "},
        {"permissions_policy": " camera=()"},
        {"permissions_policy": "camera=() "},
        {"extra_headers": (("", "value"),)},
        {"extra_headers": (("Bad Name", "value"),)},
        {"extra_headers": (("X-Bad:Name", "value"),)},
        {"extra_headers": (("X-Bad\r\nName", "value"),)},
        {"extra_headers": (("X-Good", "bad\r\nvalue"),)},
        {"extra_headers": (("X-Good", "bad\nvalue"),)},
        {"extra_headers": (("X-Good", "bad\x00value"),)},
        {"extra_headers": (("X-Good", "non-latin1-\u2603"),)},
        {"extra_headers": (("X-Good", " leading"),)},
        {"extra_headers": (("X-Good", "trailing "),)},
        {"extra_headers": (("X-Good", "\tval"),)},
        {"extra_headers": (("X-Dup", "1"), ("x-dup", "2"))},
        {"extra_headers": (("X-Frame-Options", "SAMEORIGIN"),)},
        {"extra_headers": (("x-content-type-options", "nosniff"),)},
        {"extra_headers": (("Permissions-Policy", "camera=()"),)},
        {"extra_headers": (("Cache-Control", "no-store"),)},
        {"extra_headers": (("Pragma", "no-cache"),)},
        {"extra_headers": (("Referrer-Policy", "no-referrer"),)},
        {"extra_headers": (("Content-Security-Policy", "default-src 'self'"),)},
        {"extra_headers": (("X-Request-ID", "fixed"),)},
        {
            "request_id_header": "X-Correlation-ID",
            "extra_headers": (("x-correlation-id", "fixed"),),
        },
        {"extra_headers": (("Content-Length", "0"),)},
        {"extra_headers": (("Transfer-Encoding", "chunked"),)},
        {"extra_headers": (("Connection", "close"),)},
        {"extra_headers": (("Keep-Alive", "timeout=5"),)},
        {"extra_headers": (("Upgrade", "h2c"),)},
        {"extra_headers": (("TE", "trailers"),)},
        {"extra_headers": (("Trailer", "Expires"),)},
        {"extra_headers": (("Host", "example.com"),)},
        {"extra_headers": (("Proxy-Connection", "keep-alive"),)},
    ],
)
def test_edge_security_config_rejects_invalid_headers(
    kwargs: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        EdgeSecurityConfig(**kwargs)  # type: ignore[arg-type]

"""Pure ASGI edge security headers, request correlation ID, and 500 masking."""

import logging
import re
import uuid
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fastapi_core.observability.logging import request_id_ctx

logger = logging.getLogger(__name__)

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass(frozen=True, slots=True)
class EdgeSecurityConfig:
    """Configuration for API edge security headers, request IDs, and 500 masking."""

    is_dev: bool = False
    no_store_prefixes: tuple[str, ...] = ("/api/", "/mcp", "/oauth/")
    no_store_exclude_prefixes: tuple[str, ...] = ()
    pragma_no_cache_prefixes: tuple[str, ...] = ("/oauth/",)
    relaxed_csp_paths: tuple[str, ...] = ("/docs", "/redoc")
    default_csp: str = "default-src 'none'; frame-ancestors 'none'"
    relaxed_csp: str = "frame-ancestors 'none'"
    referrer_policy: str = "strict-origin-when-cross-origin"
    frame_options: str = "DENY"
    mask_unhandled_exceptions: bool = True
    request_id_header: str = "X-Request-ID"


def _matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(f"{prefix}/")


def apply_security_headers(
    path: str,
    headers: MutableHeaders,
    *,
    config: EdgeSecurityConfig,
) -> None:
    """Attach baseline API edge security headers without overwriting explicit values."""
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", config.frame_options)
    headers.setdefault("Referrer-Policy", config.referrer_policy)

    if config.is_dev and path in config.relaxed_csp_paths:
        headers.setdefault("Content-Security-Policy", config.relaxed_csp)
    else:
        headers.setdefault("Content-Security-Policy", config.default_csp)

    is_no_store = any(
        _matches_prefix(path, prefix) for prefix in config.no_store_prefixes
    )
    is_excluded = any(
        _matches_prefix(path, prefix) for prefix in config.no_store_exclude_prefixes
    )
    if is_no_store and not is_excluded:
        headers.setdefault("Cache-Control", "no-store")

    if any(
        _matches_prefix(path, prefix) for prefix in config.pragma_no_cache_prefixes
    ):
        headers.setdefault("Pragma", "no-cache")


class EdgeSecurityMiddleware:
    """Pure ASGI middleware for request IDs, security headers, and 500 masking."""

    def __init__(
        self,
        app: ASGIApp,
        config: EdgeSecurityConfig | None = None,
    ) -> None:
        self.app = app
        self.config = config if config is not None else EdgeSecurityConfig()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = Headers(scope=scope).get(self.config.request_id_header, "").strip()
        req_id = (
            incoming
            if REQUEST_ID_PATTERN.fullmatch(incoming)
            else uuid.uuid4().hex[:16]
        )
        path = str(scope.get("path", ""))
        token = request_id_ctx.set(req_id)
        response_started = False

        async def _send_wrapper(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers[self.config.request_id_header] = req_id
                apply_security_headers(path, response_headers, config=self.config)
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        except Exception as exc:
            if not self.config.mask_unhandled_exceptions or response_started:
                raise
            logger.exception("Unhandled exception: %s", type(exc).__name__)
            error_response = JSONResponse(
                status_code=500,
                content={
                    "detail": "Internal server error",
                    "request_id": req_id,
                },
            )
            await error_response(scope, receive, _send_wrapper)
        finally:
            request_id_ctx.reset(token)


def install_edge_middleware(
    app: FastAPI,
    *,
    config: EdgeSecurityConfig | None = None,
    is_dev: bool = False,
    no_store_prefixes: tuple[str, ...] = ("/api/", "/mcp", "/oauth/"),
    no_store_exclude_prefixes: tuple[str, ...] = (),
    pragma_no_cache_prefixes: tuple[str, ...] = ("/oauth/",),
    relaxed_csp_paths: tuple[str, ...] = ("/docs", "/redoc"),
    mask_unhandled_exceptions: bool = True,
) -> None:
    """Install EdgeSecurityMiddleware onto a FastAPI application."""
    resolved_config = (
        config
        if config is not None
        else EdgeSecurityConfig(
            is_dev=is_dev,
            no_store_prefixes=no_store_prefixes,
            no_store_exclude_prefixes=no_store_exclude_prefixes,
            pragma_no_cache_prefixes=pragma_no_cache_prefixes,
            relaxed_csp_paths=relaxed_csp_paths,
            mask_unhandled_exceptions=mask_unhandled_exceptions,
        )
    )
    app.add_middleware(EdgeSecurityMiddleware, config=resolved_config)


__all__ = [
    "REQUEST_ID_PATTERN",
    "EdgeSecurityConfig",
    "EdgeSecurityMiddleware",
    "apply_security_headers",
    "install_edge_middleware",
]

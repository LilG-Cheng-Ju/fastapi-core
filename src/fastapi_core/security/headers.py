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
_HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_INVALID_HEADER_VALUE_PATTERN = re.compile(r"[\r\n\x00-\x08\x0b-\x1f\x7f]")
_MANAGED_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "content-security-policy",
        "cache-control",
        "pragma",
        "permissions-policy",
    }
)
_FORBIDDEN_EXTRA_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "host",
        "proxy-connection",
    }
)


def _validate_header_name(name: str, *, field_name: str) -> None:
    if not name or not _HEADER_NAME_PATTERN.fullmatch(name):
        raise ValueError(f"Invalid HTTP header name in {field_name}: {name!r}")


def _validate_header_value(value: str, *, field_name: str) -> None:
    if _INVALID_HEADER_VALUE_PATTERN.search(value):
        raise ValueError(
            f"Invalid control character in HTTP header value for {field_name}"
        )
    if value != value.strip():
        raise ValueError(
            f"HTTP header value for {field_name} must not have leading or "
            "trailing whitespace"
        )
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"HTTP header value for {field_name} must be latin-1 encodable"
        ) from exc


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
    permissions_policy: str | None = None
    extra_headers: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.permissions_policy is not None:
            if not isinstance(self.permissions_policy, str):
                raise ValueError("permissions_policy must be a string or None")
            _validate_header_value(
                self.permissions_policy, field_name="permissions_policy"
            )

        managed = _MANAGED_HEADER_NAMES | {self.request_id_header.lower()}
        seen_names: set[str] = set()
        normalized: list[tuple[str, str]] = []
        for entry in self.extra_headers:
            if not isinstance(entry, (tuple, list)) or len(entry) != 2:
                raise ValueError(
                    "Each extra_headers entry must be a (name, value) pair"
                )
            header_name, header_value = entry
            if not isinstance(header_name, str) or not isinstance(header_value, str):
                raise ValueError("extra_headers names and values must be strings")
            _validate_header_name(header_name, field_name="extra_headers")
            _validate_header_value(
                header_value, field_name=f"extra_headers[{header_name}]"
            )
            lower_name = header_name.lower()
            if lower_name in managed:
                raise ValueError(
                    f"Header {header_name!r} is managed by EdgeSecurityConfig; "
                    "configure it via its dedicated field instead"
                )
            if lower_name in _FORBIDDEN_EXTRA_HEADER_NAMES:
                raise ValueError(
                    f"Header {header_name!r} is a framing/hop-by-hop header and "
                    "is not allowed in extra_headers"
                )
            if lower_name in seen_names:
                raise ValueError(
                    f"Duplicate header name in extra_headers: {header_name!r}"
                )
            seen_names.add(lower_name)
            normalized.append((header_name, header_value))
        object.__setattr__(self, "extra_headers", tuple(normalized))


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

    if config.permissions_policy and config.permissions_policy.strip():
        headers.setdefault("Permissions-Policy", config.permissions_policy)

    for header_name, header_value in config.extra_headers:
        headers.setdefault(header_name, header_value)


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
    permissions_policy: str | None = None,
    extra_headers: tuple[tuple[str, str], ...] = (),
) -> None:
    """Install EdgeSecurityMiddleware onto a FastAPI application.

    When ``config`` is provided, individual keyword options are ignored.
    """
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
            permissions_policy=permissions_policy,
            extra_headers=extra_headers,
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

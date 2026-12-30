"""Security primitives: SSRF protection, rate limiting, origin helpers, and headers."""

from fastapi_core.security.headers import (
    REQUEST_ID_PATTERN,
    EdgeSecurityConfig,
    EdgeSecurityMiddleware,
    apply_security_headers,
    install_edge_middleware,
)
from fastapi_core.security.origin import (
    resolve_public_origin,
    validate_http_origin,
)
from fastapi_core.security.ratelimit import (
    DEFAULT_MAX_TRACKED_KEYS,
    RateLimitConfig,
    SlidingWindowRateLimiter,
    enforce_key_rate_limit,
    extract_client_ip,
    get_default_rate_limiter,
    rate_limit_by_ip,
    rate_limit_by_key,
    reset_rate_limiters,
)
from fastapi_core.security.ssrf import (
    ensure_public_url,
    ensure_public_url_target,
    is_public_ip,
)

__all__ = [
    "DEFAULT_MAX_TRACKED_KEYS",
    "REQUEST_ID_PATTERN",
    "EdgeSecurityConfig",
    "EdgeSecurityMiddleware",
    "RateLimitConfig",
    "SlidingWindowRateLimiter",
    "apply_security_headers",
    "enforce_key_rate_limit",
    "ensure_public_url",
    "ensure_public_url_target",
    "extract_client_ip",
    "get_default_rate_limiter",
    "install_edge_middleware",
    "is_public_ip",
    "rate_limit_by_ip",
    "rate_limit_by_key",
    "reset_rate_limiters",
    "resolve_public_origin",
    "validate_http_origin",
]

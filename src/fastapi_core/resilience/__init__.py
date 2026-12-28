"""Outbound resilience primitives: shared HTTP pool, retries, and circuit breaker."""

from fastapi_core.resilience.http import (
    DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
    DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC,
    DEFAULT_HTTP_POOL_MAX_CONNECTIONS,
    DEFAULT_HTTP_POOL_MAX_KEEPALIVE,
    DEFAULT_HTTP_RETRY_BACKOFF_SEC,
    DEFAULT_HTTP_RETRY_MAX_ATTEMPTS,
    DEFAULT_HTTP_TIMEOUT_SEC,
    DEFAULT_RETRYABLE_STATUS_CODES,
    CircuitBreaker,
    UpstreamUnavailableError,
    close_shared_http_client,
    get_circuit_breaker,
    get_shared_http_client,
    request_with_resilience,
    reset_circuit_breakers,
)

__all__ = [
    "DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC",
    "DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC",
    "DEFAULT_HTTP_POOL_MAX_CONNECTIONS",
    "DEFAULT_HTTP_POOL_MAX_KEEPALIVE",
    "DEFAULT_HTTP_RETRY_BACKOFF_SEC",
    "DEFAULT_HTTP_RETRY_MAX_ATTEMPTS",
    "DEFAULT_HTTP_TIMEOUT_SEC",
    "DEFAULT_RETRYABLE_STATUS_CODES",
    "CircuitBreaker",
    "UpstreamUnavailableError",
    "close_shared_http_client",
    "get_circuit_breaker",
    "get_shared_http_client",
    "request_with_resilience",
    "reset_circuit_breakers",
]

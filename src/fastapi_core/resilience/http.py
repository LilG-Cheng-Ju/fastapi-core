"""Shared async HTTP client lifecycle, bounded retries, and circuit breakers."""

import asyncio
import math
import random
import time as time
from typing import Any

import httpx

from fastapi_core.resilience.circuit_breaker import (
    DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
    CircuitBreaker,
    UpstreamUnavailableError,
    get_circuit_breaker,
    reset_circuit_breakers,
)
from fastapi_core.resilience.circuit_breaker import (
    _circuit_breakers as _circuit_breakers,
)

DEFAULT_HTTP_TIMEOUT_SEC = 5.0
DEFAULT_HTTP_POOL_MAX_CONNECTIONS = 40
DEFAULT_HTTP_POOL_MAX_KEEPALIVE = 15
DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC = 30.0
DEFAULT_HTTP_RETRY_MAX_ATTEMPTS = 2
DEFAULT_HTTP_RETRY_BACKOFF_SEC = 0.15
DEFAULT_HTTP_RETRY_BACKOFF_FACTOR = 1.0
DEFAULT_HTTP_RETRY_JITTER_SEC = 0.0
DEFAULT_HTTP_MAX_RETRY_AFTER_SEC = 5.0
DEFAULT_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 502, 503, 504})

_shared_client: httpx.AsyncClient | None = None
_shared_loop: asyncio.AbstractEventLoop | None = None


def get_shared_http_client(
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SEC,
    max_connections: int = DEFAULT_HTTP_POOL_MAX_CONNECTIONS,
    max_keepalive_connections: int = DEFAULT_HTTP_POOL_MAX_KEEPALIVE,
    keepalive_expiry: float = DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC,
    trust_env: bool = False,
) -> httpx.AsyncClient:
    """Return a lazily initialized httpx AsyncClient bound to the active event loop."""
    global _shared_client, _shared_loop
    current_loop = asyncio.get_running_loop()
    if (
        _shared_client is None
        or _shared_client.is_closed
        or _shared_loop is not current_loop
    ):
        _shared_client = httpx.AsyncClient(
            timeout=timeout,
            trust_env=trust_env,
            limits=httpx.Limits(
                max_connections=max_connections,
                max_keepalive_connections=max_keepalive_connections,
                keepalive_expiry=keepalive_expiry,
            ),
        )
        _shared_loop = current_loop
    return _shared_client


async def close_shared_http_client() -> None:
    """Close the shared HTTP client gracefully during application shutdown."""
    global _shared_client, _shared_loop
    if _shared_client is not None and not _shared_client.is_closed:
        await _shared_client.aclose()
    _shared_client = None
    _shared_loop = None
    reset_circuit_breakers()


_IDEMPOTENT_METHODS: frozenset[str] = frozenset(
    {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}
)
_PRE_SEND_ERRORS: tuple[type[Exception], ...] = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
)


def _compute_retry_delay(
    attempt: int,
    *,
    backoff_sec: float,
    backoff_factor: float,
    max_backoff_sec: float | None,
    jitter_sec: float,
) -> float:
    if backoff_sec == 0:
        delay = 0.0
    else:
        try:
            delay = backoff_sec * (backoff_factor**attempt)
        except OverflowError:
            delay = float("inf")
    if jitter_sec > 0 and math.isfinite(delay):
        delay += random.uniform(0.0, jitter_sec)
    if max_backoff_sec is not None:
        delay = min(delay, max_backoff_sec)
    return delay


def _parse_retry_after_sec(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        parsed = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(parsed) or parsed < 0:
        return None
    return parsed


async def request_with_resilience(
    upstream: str,
    method: str,
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    max_attempts: int = DEFAULT_HTTP_RETRY_MAX_ATTEMPTS,
    backoff_sec: float = DEFAULT_HTTP_RETRY_BACKOFF_SEC,
    backoff_factor: float = DEFAULT_HTTP_RETRY_BACKOFF_FACTOR,
    max_backoff_sec: float | None = None,
    jitter_sec: float = DEFAULT_HTTP_RETRY_JITTER_SEC,
    respect_retry_after: bool = True,
    max_retry_after_sec: float = DEFAULT_HTTP_MAX_RETRY_AFTER_SEC,
    retryable_status_codes: frozenset[int] = DEFAULT_RETRYABLE_STATUS_CODES,
    retry_non_idempotent: bool = False,
    **kwargs: Any,
) -> httpx.Response:
    """Send an HTTP request with bounded transient retries and circuit breaking.

    Idempotent methods (GET, HEAD, OPTIONS, PUT, DELETE) retry on transient status
    codes and timeout/transport errors. Non-idempotent methods (e.g. POST, PATCH)
    only retry on pre-send errors (ConnectError, ConnectTimeout, PoolTimeout) unless
    retry_non_idempotent=True is explicitly specified.
    """
    if isinstance(max_attempts, bool):
        raise ValueError("max_attempts must be an integer")
    if (
        isinstance(backoff_sec, bool)
        or not math.isfinite(backoff_sec)
        or backoff_sec < 0
    ):
        raise ValueError("backoff_sec must be finite and >= 0")
    if (
        isinstance(backoff_factor, bool)
        or not math.isfinite(backoff_factor)
        or backoff_factor < 1.0
    ):
        raise ValueError("backoff_factor must be finite and >= 1.0")
    if max_backoff_sec is not None and (
        isinstance(max_backoff_sec, bool)
        or not math.isfinite(max_backoff_sec)
        or max_backoff_sec < 0
    ):
        raise ValueError("max_backoff_sec must be finite and >= 0")
    if isinstance(jitter_sec, bool) or not math.isfinite(jitter_sec) or jitter_sec < 0:
        raise ValueError("jitter_sec must be finite and >= 0")
    if (
        isinstance(max_retry_after_sec, bool)
        or not math.isfinite(max_retry_after_sec)
        or max_retry_after_sec < 0
    ):
        raise ValueError("max_retry_after_sec must be finite and >= 0")

    breaker = get_circuit_breaker(upstream)
    breaker.before_call()

    attempts = max(1, max_attempts)
    can_retry_after_send = (
        retry_non_idempotent or method.upper() in _IDEMPOTENT_METHODS
    )
    last_exc: Exception | None = None
    settled = False

    try:
        active_client = client if client is not None else get_shared_http_client()
        for attempt in range(attempts):
            try:
                response = await active_client.request(method, url, **kwargs)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                is_pre_send = isinstance(exc, _PRE_SEND_ERRORS)
                if (can_retry_after_send or is_pre_send) and attempt + 1 < attempts:
                    delay = _compute_retry_delay(
                        attempt,
                        backoff_sec=backoff_sec,
                        backoff_factor=backoff_factor,
                        max_backoff_sec=max_backoff_sec,
                        jitter_sec=jitter_sec,
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                breaker.record_failure()
                settled = True
                raise

            if response.status_code in retryable_status_codes:
                if can_retry_after_send and attempt + 1 < attempts:
                    retry_after_delay: float | None = None
                    if response.status_code == 429 and respect_retry_after:
                        parsed_retry_after = _parse_retry_after_sec(
                            response.headers.get("retry-after")
                        )
                        if parsed_retry_after is not None:
                            retry_after_delay = min(
                                parsed_retry_after, max_retry_after_sec
                            )
                    await response.aclose()
                    delay = (
                        retry_after_delay
                        if retry_after_delay is not None
                        else _compute_retry_delay(
                            attempt,
                            backoff_sec=backoff_sec,
                            backoff_factor=backoff_factor,
                            max_backoff_sec=max_backoff_sec,
                            jitter_sec=jitter_sec,
                        )
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                breaker.record_failure()
                settled = True
                return response

            if response.status_code < 500 and response.status_code != 429:
                breaker.record_success()
            else:
                breaker.record_failure()
            settled = True
            return response

        breaker.record_failure()
        settled = True
        if last_exc is not None:
            raise last_exc
        raise UpstreamUnavailableError(upstream)
    finally:
        if not settled:
            breaker.abort_probe()


__all__ = [
    "DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC",
    "DEFAULT_HTTP_MAX_RETRY_AFTER_SEC",
    "DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC",
    "DEFAULT_HTTP_POOL_MAX_CONNECTIONS",
    "DEFAULT_HTTP_POOL_MAX_KEEPALIVE",
    "DEFAULT_HTTP_RETRY_BACKOFF_FACTOR",
    "DEFAULT_HTTP_RETRY_BACKOFF_SEC",
    "DEFAULT_HTTP_RETRY_JITTER_SEC",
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

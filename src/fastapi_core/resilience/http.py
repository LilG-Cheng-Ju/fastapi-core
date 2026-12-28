"""Shared async HTTP client lifecycle, bounded retries, and circuit breakers."""

import asyncio
import time
from collections.abc import Callable
from typing import Any, Literal

import httpx

DEFAULT_HTTP_TIMEOUT_SEC = 5.0
DEFAULT_HTTP_POOL_MAX_CONNECTIONS = 40
DEFAULT_HTTP_POOL_MAX_KEEPALIVE = 15
DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC = 30.0
DEFAULT_HTTP_RETRY_MAX_ATTEMPTS = 2
DEFAULT_HTTP_RETRY_BACKOFF_SEC = 0.15
DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD = 4
DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC = 30.0
DEFAULT_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 502, 503, 504})

_shared_client: httpx.AsyncClient | None = None
_shared_loop: asyncio.AbstractEventLoop | None = None
_circuit_breakers: dict[str, "CircuitBreaker"] = {}


class UpstreamUnavailableError(RuntimeError):
    """Raised when an upstream circuit breaker is open or a probe is in flight."""

    def __init__(self, upstream: str) -> None:
        self.upstream = upstream
        super().__init__(f"Upstream '{upstream}' is temporarily unavailable")


class CircuitBreaker:
    """Consecutive-failure circuit breaker using a monotonic clock."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_sec: float = DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_sec < 0:
            raise ValueError("recovery_sec must be >= 0")
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_sec = recovery_sec
        self._clock = clock
        self.state: Literal["closed", "open", "half_open"] = "closed"
        self.failure_count = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False

    def _now(self) -> float:
        return self._clock() if self._clock is not None else time.monotonic()

    def before_call(self) -> None:
        """Fail fast while open, allowing only a single in-flight half-open probe."""
        if self.state == "half_open":
            if self._half_open_probe_in_flight:
                raise UpstreamUnavailableError(self.name)
            self._half_open_probe_in_flight = True
            return
        if self.state != "open":
            return
        if (
            self._opened_at is not None
            and self._now() - self._opened_at >= self.recovery_sec
        ):
            self.state = "half_open"
            self._half_open_probe_in_flight = True
            return
        raise UpstreamUnavailableError(self.name)

    def record_success(self) -> None:
        """Reset failure tracking and close the circuit after a healthy response."""
        self.failure_count = 0
        self._opened_at = None
        self._half_open_probe_in_flight = False
        self.state = "closed"

    def record_failure(self) -> None:
        """Increment consecutive failures and open the circuit when threshold trips."""
        self._half_open_probe_in_flight = False
        if self.state == "half_open":
            self.state = "open"
            self._opened_at = self._now()
            self.failure_count = self.failure_threshold
            return
        self.failure_count += 1
        if self.failure_count >= self.failure_threshold:
            self.state = "open"
            self._opened_at = self._now()

    def abort_probe(self) -> None:
        """Release the half-open probe slot if a probe is cancelled before settling."""
        self._half_open_probe_in_flight = False


def get_circuit_breaker(
    name: str,
    *,
    failure_threshold: int = DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    recovery_sec: float = DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
) -> CircuitBreaker:
    """Return the process-local circuit breaker for a named upstream."""
    breaker = _circuit_breakers.get(name)
    if breaker is None:
        breaker = CircuitBreaker(
            name,
            failure_threshold=failure_threshold,
            recovery_sec=recovery_sec,
        )
        _circuit_breakers[name] = breaker
    return breaker


def reset_circuit_breakers() -> None:
    """Clear all registered circuit breakers during shutdown or test cleanup."""
    _circuit_breakers.clear()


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


async def request_with_resilience(
    upstream: str,
    method: str,
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    max_attempts: int = DEFAULT_HTTP_RETRY_MAX_ATTEMPTS,
    backoff_sec: float = DEFAULT_HTTP_RETRY_BACKOFF_SEC,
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
                    if backoff_sec > 0:
                        await asyncio.sleep(backoff_sec)
                    continue
                breaker.record_failure()
                settled = True
                raise

            if response.status_code in retryable_status_codes:
                if can_retry_after_send and attempt + 1 < attempts:
                    await response.aclose()
                    if backoff_sec > 0:
                        await asyncio.sleep(backoff_sec)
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

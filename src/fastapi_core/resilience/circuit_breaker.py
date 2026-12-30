"""Thread-safe consecutive-failure circuit breaker and process-local registry."""

import math
import threading
import time
from collections.abc import Callable
from typing import Literal

DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD = 4
DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC = 30.0

_circuit_breakers: dict[str, "CircuitBreaker"] = {}
_registry_lock = threading.Lock()


class UpstreamUnavailableError(RuntimeError):
    """Raised when an upstream circuit breaker is open or a probe is in flight."""

    def __init__(self, upstream: str) -> None:
        self.upstream = upstream
        super().__init__(f"Upstream '{upstream}' is temporarily unavailable")


class CircuitBreaker:
    """Thread-safe consecutive-failure circuit breaker using a monotonic clock."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_sec: float = DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(failure_threshold, bool) or failure_threshold < 1:
            raise ValueError("failure_threshold must be an integer >= 1")
        if (
            isinstance(recovery_sec, bool)
            or not math.isfinite(recovery_sec)
            or recovery_sec < 0
        ):
            raise ValueError("recovery_sec must be finite and >= 0")
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_sec = recovery_sec
        self._clock = clock
        self._lock = threading.Lock()
        self.state: Literal["closed", "open", "half_open"] = "closed"
        self.failure_count = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False

    def _now(self) -> float:
        return self._clock() if self._clock is not None else time.monotonic()

    def before_call(self) -> None:
        """Fail fast while open, allowing only a single in-flight half-open probe."""
        with self._lock:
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
        with self._lock:
            self.failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False
            self.state = "closed"

    def record_failure(self) -> None:
        """Increment consecutive failures and open the circuit when threshold trips."""
        with self._lock:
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
        with self._lock:
            self._half_open_probe_in_flight = False

    def reset(self) -> None:
        """Reset circuit breaker state back to closed."""
        with self._lock:
            self.state = "closed"
            self.failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False


def get_circuit_breaker(
    name: str,
    *,
    failure_threshold: int | None = None,
    recovery_sec: float | None = None,
) -> CircuitBreaker:
    """Return the process-local circuit breaker for a named upstream."""
    if isinstance(failure_threshold, bool):
        raise ValueError("failure_threshold must be an integer >= 1")
    if isinstance(recovery_sec, bool):
        raise ValueError("recovery_sec must be finite and >= 0")
    with _registry_lock:
        breaker = _circuit_breakers.get(name)
        if breaker is None:
            resolved_threshold = (
                DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD
                if failure_threshold is None
                else failure_threshold
            )
            resolved_recovery = (
                DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC
                if recovery_sec is None
                else recovery_sec
            )
            breaker = CircuitBreaker(
                name,
                failure_threshold=resolved_threshold,
                recovery_sec=resolved_recovery,
            )
            _circuit_breakers[name] = breaker
            return breaker

        if (
            failure_threshold is not None
            and failure_threshold != breaker.failure_threshold
        ):
            raise ValueError(
                f"CircuitBreaker '{name}' is already registered with "
                f"failure_threshold={breaker.failure_threshold}, "
                f"got {failure_threshold}"
            )
        if recovery_sec is not None and recovery_sec != breaker.recovery_sec:
            raise ValueError(
                f"CircuitBreaker '{name}' is already registered with "
                f"recovery_sec={breaker.recovery_sec}, "
                f"got {recovery_sec}"
            )
        return breaker


def reset_circuit_breakers() -> None:
    """Clear all registered circuit breakers during shutdown or test cleanup."""
    with _registry_lock:
        _circuit_breakers.clear()


__all__ = [
    "DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC",
    "CircuitBreaker",
    "UpstreamUnavailableError",
    "get_circuit_breaker",
    "reset_circuit_breakers",
]

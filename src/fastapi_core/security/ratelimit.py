"""In-memory sliding-window rate limiter and FastAPI dependency factories."""

import math
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

DEFAULT_MAX_TRACKED_KEYS = 4096


@dataclass(frozen=True, slots=True)
class RateLimitConfig:
    """Runtime configuration for FastAPI rate-limit dependencies."""

    enabled: bool = True
    limit: int = 60
    window_sec: float = 60.0
    trusted_proxy_hops: int = 0


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window limiter with bounded memory growth."""

    def __init__(
        self,
        max_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be >= 1")
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def _now(self) -> float:
        return self._clock() if self._clock is not None else time.monotonic()

    def check(self, key: str, limit: int, window_sec: float = 60.0) -> int | None:
        """Record a hit or return Retry-After seconds if the limit is exceeded."""
        if window_sec <= 0:
            raise ValueError("window_sec must be > 0")
        if limit <= 0:
            return None
        with self._lock:
            now = self._now()
            cutoff = now - window_sec
            dq = self._hits.get(key)
            if dq is None:
                if len(self._hits) >= self.max_keys:
                    self._evict_stale_or_oldest(cutoff)
                dq = deque()
                self._hits[key] = dq
            else:
                while dq and dq[0] <= cutoff:
                    dq.popleft()

            if len(dq) >= limit:
                return max(1, math.ceil(dq[0] + window_sec - now))

            dq.append(now)
            return None

    def _evict_stale_or_oldest(self, cutoff: float) -> None:
        stale_keys = [
            key
            for key, timestamps in self._hits.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for key in stale_keys:
            self._hits.pop(key, None)
        if len(self._hits) >= self.max_keys and self._hits:
            oldest_key = min(
                self._hits.items(),
                key=lambda kv: kv[1][-1] if kv[1] else float("-inf"),
            )[0]
            self._hits.pop(oldest_key, None)

    def reset(self) -> None:
        """Clear all tracked rate-limit counters."""
        with self._lock:
            self._hits.clear()


_default_limiter = SlidingWindowRateLimiter()


def get_default_rate_limiter() -> SlidingWindowRateLimiter:
    """Return the process-local default sliding-window rate limiter."""
    return _default_limiter


def reset_rate_limiters() -> None:
    """Clear global rate-limit counters (used during test setup/teardown)."""
    _default_limiter.reset()


def enforce_key_rate_limit(
    key: str,
    limit: int,
    *,
    window_sec: float = 60.0,
    limiter: SlidingWindowRateLimiter | None = None,
    detail: str = "Rate limit exceeded. Please retry shortly.",
) -> None:
    """Enforce a sliding-window limit on an arbitrary key, raising 429 when hit."""
    active_limiter = limiter if limiter is not None else _default_limiter
    retry_after = active_limiter.check(key, limit, window_sec=window_sec)
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=detail,
            headers={"Retry-After": str(retry_after)},
        )


def extract_client_ip(request: Request, trusted_proxy_hops: int = 0) -> str:
    """Resolve client IP safely without trusting attacker-spoofed leftmost XFF hops.

    When running behind N trusted reverse proxies that append client hops to the right
    of X-Forwarded-For, pick the Nth entry from the right.
    """
    direct_host = request.client.host if request.client else "unknown"
    if trusted_proxy_hops <= 0:
        return direct_host
    xff_values = request.headers.getlist("x-forwarded-for")
    if not xff_values:
        return direct_host
    hops = [
        part.strip()
        for value in xff_values
        for part in value.split(",")
        if part.strip()
    ]
    if not hops:
        return direct_host
    idx = max(0, len(hops) - trusted_proxy_hops)
    return hops[idx]


def rate_limit_by_ip(
    bucket: str,
    *,
    limit: int = 60,
    window_sec: float = 60.0,
    trusted_proxy_hops: int = 0,
    enabled: bool = True,
    config_dependency: Callable[..., RateLimitConfig] | None = None,
    limiter: SlidingWindowRateLimiter | None = None,
) -> Callable[..., None]:
    """Build a FastAPI dependency that rate-limits callers by resolved client IP."""
    if config_dependency is not None:

        def _checker_with_config(
            request: Request,
            config: Annotated[RateLimitConfig, Depends(config_dependency)],
        ) -> None:
            if not config.enabled:
                return
            client_ip = extract_client_ip(request, config.trusted_proxy_hops)
            enforce_key_rate_limit(
                f"ip:{client_ip}:{bucket}",
                config.limit,
                window_sec=config.window_sec,
                limiter=limiter,
            )

        return _checker_with_config

    def _checker(request: Request) -> None:
        if not enabled:
            return
        client_ip = extract_client_ip(request, trusted_proxy_hops)
        enforce_key_rate_limit(
            f"ip:{client_ip}:{bucket}",
            limit,
            window_sec=window_sec,
            limiter=limiter,
        )

    return _checker


def rate_limit_by_key(
    key_dependency: Callable[..., str | None | Awaitable[str | None]],
    *,
    limit: int = 60,
    window_sec: float = 60.0,
    enabled: bool = True,
    config_dependency: Callable[..., RateLimitConfig] | None = None,
    limiter: SlidingWindowRateLimiter | None = None,
) -> Callable[..., None]:
    """Build a FastAPI dependency that rate-limits by a resolved key, or skips None."""
    if config_dependency is not None:

        def _checker_with_config(
            key: Annotated[str | None, Depends(key_dependency)],
            config: Annotated[RateLimitConfig, Depends(config_dependency)],
        ) -> None:
            if not config.enabled or key is None:
                return
            enforce_key_rate_limit(
                key,
                config.limit,
                window_sec=config.window_sec,
                limiter=limiter,
            )

        return _checker_with_config

    def _checker(
        key: Annotated[str | None, Depends(key_dependency)],
    ) -> None:
        if not enabled or key is None:
            return
        enforce_key_rate_limit(
            key,
            limit,
            window_sec=window_sec,
            limiter=limiter,
        )

    return _checker


__all__ = [
    "DEFAULT_MAX_TRACKED_KEYS",
    "RateLimitConfig",
    "SlidingWindowRateLimiter",
    "enforce_key_rate_limit",
    "extract_client_ip",
    "get_default_rate_limiter",
    "rate_limit_by_ip",
    "rate_limit_by_key",
    "reset_rate_limiters",
]

"""Unit and FastAPI integration tests for sliding-window rate limiting."""

from collections.abc import Generator
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from httpx import ASGITransport, AsyncClient
from starlette.datastructures import Address

from fastapi_core.security.ratelimit import (
    RateLimitConfig,
    SlidingWindowRateLimiter,
    enforce_key_rate_limit,
    extract_client_ip,
    get_default_rate_limiter,
    rate_limit_by_ip,
    rate_limit_by_key,
    reset_rate_limiters,
)


@pytest.fixture(autouse=True)
def _clean_rate_limiters() -> Generator[None, None, None]:
    reset_rate_limiters()
    yield
    reset_rate_limiters()


def test_limiter_rejects_invalid_max_keys_and_window_sec() -> None:
    with pytest.raises(ValueError, match="max_keys"):
        SlidingWindowRateLimiter(max_keys=0)
    with pytest.raises(ValueError, match="max_keys"):
        SlidingWindowRateLimiter(max_keys=-5)
    limiter = SlidingWindowRateLimiter()
    with pytest.raises(ValueError, match="window_sec"):
        limiter.check("k1", limit=1, window_sec=0.0)
    with pytest.raises(ValueError, match="window_sec"):
        limiter.check("k1", limit=0, window_sec=-1.0)


def test_limiter_is_thread_safe_under_concurrent_eviction() -> None:
    from concurrent.futures import ThreadPoolExecutor

    limiter = SlidingWindowRateLimiter(max_keys=64)

    def _worker(worker_id: int) -> None:
        for i in range(400):
            limiter.check(f"w{worker_id}:k{i % 128}", limit=5, window_sec=60.0)
            if i == 200 and worker_id == 0:
                limiter.reset()

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, wid) for wid in range(8)]
        for fut in futures:
            fut.result()


def test_sliding_window_enforces_limit_retry_after_and_expiry() -> None:
    now = 10.0
    limiter = SlidingWindowRateLimiter(max_keys=10, clock=lambda: now)

    assert limiter.check("k1", limit=0, window_sec=60.0) is None
    assert limiter.check("k1", limit=-1, window_sec=60.0) is None
    assert limiter.check("k1", limit=2, window_sec=10.0) is None

    now = 12.2
    assert limiter.check("k1", limit=2, window_sec=10.0) is None

    now = 13.1
    retry_after = limiter.check("k1", limit=2, window_sec=10.0)
    assert retry_after == 7

    # Advance past first hit expiry (10.0 + 10.0 = 20.0).
    now = 20.0
    assert limiter.check("k1", limit=2, window_sec=10.0) is None
    assert limiter.check("k1", limit=2, window_sec=10.0) == 3

    limiter.reset()
    assert limiter.check("k1", limit=1, window_sec=10.0) is None


def test_limiter_evicts_stale_keys_then_oldest_active_key() -> None:
    now = 1.0
    limiter = SlidingWindowRateLimiter(max_keys=2, clock=lambda: now)

    assert limiter.check("old", limit=1, window_sec=10.0) is None
    now = 5.0
    assert limiter.check("new", limit=1, window_sec=10.0) is None

    # Active eviction drops "old" (oldest last timestamp) to make room for "third".
    now = 6.0
    assert limiter.check("third", limit=1, window_sec=10.0) is None
    # "old" was evicted so it gets a fresh slot, evicting "new".
    assert limiter.check("old", limit=1, window_sec=10.0) is None
    assert limiter.check("third", limit=1, window_sec=10.0) is not None

    # Advance past window so stale eviction clears expired keys before inserting.
    now = 50.0
    assert limiter.check("fresh", limit=1, window_sec=10.0) is None


def test_enforce_key_rate_limit_raises_429_with_retry_after() -> None:
    custom = SlidingWindowRateLimiter(clock=lambda: 100.0)
    enforce_key_rate_limit("abc", 1, window_sec=30.0, limiter=custom)
    with pytest.raises(HTTPException) as exc_info:
        enforce_key_rate_limit(
            "abc",
            1,
            window_sec=30.0,
            limiter=custom,
            detail="Custom throttle message",
        )
    assert exc_info.value.status_code == 429
    assert exc_info.value.detail == "Custom throttle message"
    assert exc_info.value.headers == {"Retry-After": "30"}

    # Default module limiter is independent from custom limiter.
    enforce_key_rate_limit("abc", 1, window_sec=30.0)
    assert get_default_rate_limiter() is not custom


def _make_request(
    client_host: str | None = "203.0.113.1",
    xff: str | list[str] | None = None,
) -> Request:
    if isinstance(xff, list):
        headers = [(b"x-forwarded-for", val.encode("latin-1")) for val in xff]
    elif xff is not None:
        headers = [(b"x-forwarded-for", xff.encode("latin-1"))]
    else:
        headers = []
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": Address(client_host, 12345) if client_host is not None else None,
    }
    return Request(scope)


def test_extract_client_ip_handles_proxy_hops_and_spoofed_xff() -> None:
    req = _make_request("10.0.0.1", "1.1.1.1, 2.2.2.2, 3.3.3.3")
    assert extract_client_ip(req, trusted_proxy_hops=0) == "10.0.0.1"
    assert extract_client_ip(req, trusted_proxy_hops=1) == "3.3.3.3"
    assert extract_client_ip(req, trusted_proxy_hops=2) == "2.2.2.2"
    assert extract_client_ip(req, trusted_proxy_hops=5) == "1.1.1.1"

    # Separate X-Forwarded-For header lines are joined in arrival order.
    multi_req = _make_request("10.0.0.1", ["spoofed.ip, 1.1.1.1", "198.51.100.42"])
    assert extract_client_ip(multi_req, trusted_proxy_hops=1) == "198.51.100.42"
    assert extract_client_ip(multi_req, trusted_proxy_hops=2) == "1.1.1.1"

    assert extract_client_ip(_make_request("10.0.0.1", ""), trusted_proxy_hops=1) == (
        "10.0.0.1"
    )
    assert extract_client_ip(
        _make_request("10.0.0.1", " , "), trusted_proxy_hops=1
    ) == "10.0.0.1"
    assert extract_client_ip(_make_request(None, None), trusted_proxy_hops=0) == (
        "unknown"
    )


@pytest.mark.asyncio
async def test_rate_limit_by_ip_with_config_dependency_override() -> None:
    def _default_cfg() -> RateLimitConfig:
        return RateLimitConfig(enabled=True, limit=1, trusted_proxy_hops=1)

    app = FastAPI()

    @app.get(
        "/pub",
        dependencies=[
            Depends(rate_limit_by_ip("pub", config_dependency=_default_cfg))
        ],
    )
    async def _pub() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/disabled", dependencies=[Depends(rate_limit_by_ip("d", enabled=False))])
    async def _disabled() -> dict[str, bool]:
        return {"ok": True}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        ok1 = await client.get(
            "/pub", headers={"X-Forwarded-For": "spoof1, 198.51.100.9"}
        )
        assert ok1.status_code == 200

        # Spoofed leftmost XFF hop still maps to the same rightmost client IP.
        blocked = await client.get(
            "/pub", headers={"X-Forwarded-For": "spoof2, 198.51.100.9"}
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1

        # Distinct rightmost client IP is not blocked.
        other_ip = await client.get(
            "/pub", headers={"X-Forwarded-For": "spoof2, 198.51.100.10"}
        )
        assert other_ip.status_code == 200

        # Disabled limiter lets repeated hits through.
        for _ in range(5):
            assert (await client.get("/disabled")).status_code == 200

        # Override config_dependency dynamically via FastAPI dependency_overrides.
        app.dependency_overrides[_default_cfg] = lambda: RateLimitConfig(
            enabled=False
        )
        for _ in range(3):
            resp = await client.get(
                "/pub", headers={"X-Forwarded-For": "spoof3, 198.51.100.9"}
            )
            assert resp.status_code == 200


@pytest.mark.asyncio
async def test_rate_limit_by_key_skips_none_and_supports_override() -> None:
    async def _resolve_key(request: Request) -> str | None:
        user = request.headers.get("X-User")
        if not user or user == "admin":
            return None
        return f"user:{user}"

    def _cfg() -> RateLimitConfig:
        return RateLimitConfig(enabled=True, limit=2, window_sec=60.0)

    app = FastAPI()

    @app.get(
        "/item",
        dependencies=[
            Depends(rate_limit_by_key(_resolve_key, config_dependency=_cfg))
        ],
    )
    async def _item(
        key: Annotated[str | None, Depends(_resolve_key)],
    ) -> dict[str, str | None]:
        return {"key": key}

    @app.get(
        "/static-key",
        dependencies=[Depends(rate_limit_by_key(_resolve_key, limit=1))],
    )
    async def _static_key() -> dict[str, bool]:
        return {"ok": True}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Returning None skips rate limiting entirely (exempt user / anonymous).
        for _ in range(4):
            assert (
                await client.get("/item", headers={"X-User": "admin"})
            ).status_code == 200
            assert (await client.get("/item")).status_code == 200

        assert (
            await client.get("/item", headers={"X-User": "alice"})
        ).status_code == 200
        assert (
            await client.get("/item", headers={"X-User": "alice"})
        ).status_code == 200
        blocked = await client.get("/item", headers={"X-User": "alice"})
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1

        # Bob has an independent bucket.
        assert (
            await client.get("/item", headers={"X-User": "bob"})
        ).status_code == 200

        # Static variant (no config_dependency) enforces limit=1.
        assert (
            await client.get("/static-key", headers={"X-User": "carol"})
        ).status_code == 200
        assert (
            await client.get("/static-key", headers={"X-User": "carol"})
        ).status_code == 429

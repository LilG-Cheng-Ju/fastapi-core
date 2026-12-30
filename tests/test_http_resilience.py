"""Unit tests for outbound HTTP client pool, retries, and circuit breakers."""

import asyncio
import contextlib
import threading
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import pytest

import fastapi_core.resilience as resilience_pkg
import fastapi_core.resilience.circuit_breaker as circuit_breaker_mod
import fastapi_core.resilience.http as http_mod
from fastapi_core.resilience.http import (
    DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
    DEFAULT_HTTP_MAX_RETRY_AFTER_SEC,
    DEFAULT_HTTP_RETRY_BACKOFF_FACTOR,
    DEFAULT_HTTP_RETRY_JITTER_SEC,
    CircuitBreaker,
    UpstreamUnavailableError,
    close_shared_http_client,
    get_circuit_breaker,
    get_shared_http_client,
    request_with_resilience,
    reset_circuit_breakers,
)


@pytest.fixture(autouse=True)
def _clean_circuit_breakers() -> Generator[None, None, None]:
    reset_circuit_breakers()
    yield
    reset_circuit_breakers()


def test_circuit_breaker_validates_arguments() -> None:
    with pytest.raises(ValueError, match="failure_threshold"):
        CircuitBreaker("bad", failure_threshold=0)
    with pytest.raises(ValueError, match="recovery_sec"):
        CircuitBreaker("bad", recovery_sec=-1.0)


@pytest.mark.asyncio
async def test_transient_503_retries_and_succeeds_on_200() -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, json={"error": "overloaded"})
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        response = await request_with_resilience(
            "test-retry",
            "GET",
            "https://example.test/data",
            client=client,
            max_attempts=2,
            backoff_sec=0.0,
        )

    assert attempts == 2
    assert response.status_code == 200
    assert response.json() == {"ok": True}
    breaker = get_circuit_breaker("test-retry")
    assert breaker.state == "closed"
    assert breaker.failure_count == 0


@pytest.mark.asyncio
async def test_transport_error_retries_then_raises_and_records_failure() -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise httpx.ConnectTimeout("timed out")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.ConnectTimeout):
            await request_with_resilience(
                "test-timeout",
                "GET",
                "https://example.test/slow",
                client=client,
                max_attempts=2,
                backoff_sec=0.0,
            )

    assert attempts == 2
    assert get_circuit_breaker("test-timeout").failure_count == 1


@pytest.mark.asyncio
async def test_circuit_breaker_opens_fails_fast_reopens_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    monkeypatch.setattr("fastapi_core.resilience.http.time.monotonic", lambda: now)

    transport_calls = 0
    mode = "down"

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        if mode == "ok":
            return httpx.Response(200, json={"recovered": True})
        return httpx.Response(503, json={"error": "down"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        for _ in range(DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD):
            resp = await request_with_resilience(
                "test-breaker",
                "GET",
                "https://example.test/health",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )
            assert resp.status_code == 503

        calls_when_opened = transport_calls
        assert calls_when_opened == DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD
        assert get_circuit_breaker("test-breaker").state == "open"

        with pytest.raises(UpstreamUnavailableError) as exc_info:
            await request_with_resilience(
                "test-breaker",
                "GET",
                "https://example.test/health",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )
        assert exc_info.value.upstream == "test-breaker"
        assert transport_calls == calls_when_opened

        # Half-open probe failure re-opens immediately.
        now += DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC + 1.0
        failed_probe = await request_with_resilience(
            "test-breaker",
            "GET",
            "https://example.test/health",
            client=client,
            max_attempts=1,
            backoff_sec=0.0,
        )
        assert failed_probe.status_code == 503
        assert get_circuit_breaker("test-breaker").state == "open"

        # Wait another cooldown, then succeed to close the circuit.
        now += DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC + 1.0
        mode = "ok"
        recovered = await request_with_resilience(
            "test-breaker",
            "GET",
            "https://example.test/health",
            client=client,
            max_attempts=1,
            backoff_sec=0.0,
        )

    assert recovered.status_code == 200
    assert recovered.json() == {"recovered": True}
    assert transport_calls == calls_when_opened + 2
    breaker = get_circuit_breaker("test-breaker")
    assert breaker.state == "closed"
    assert breaker.failure_count == 0


@pytest.mark.asyncio
async def test_half_open_single_probe_and_cancel_aborts_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 200.0
    monkeypatch.setattr("fastapi_core.resilience.http.time.monotonic", lambda: now)

    breaker = get_circuit_breaker("test-half-open-single")
    for _ in range(DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        breaker.record_failure()
    assert breaker.state == "open"

    now += DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC + 1.0
    probe_started = asyncio.Event()
    release_probe = asyncio.Event()
    allow_cancel = True

    async def _slow_transport(_request: httpx.Request) -> httpx.Response:
        probe_started.set()
        if allow_cancel:
            await asyncio.Event().wait()
        await release_probe.wait()
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_slow_transport)
    ) as client:
        cancelled_probe = asyncio.create_task(
            request_with_resilience(
                "test-half-open-single",
                "GET",
                "https://example.test/probe",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )
        )
        await probe_started.wait()
        assert get_circuit_breaker("test-half-open-single").state == "half_open"

        with pytest.raises(UpstreamUnavailableError):
            await request_with_resilience(
                "test-half-open-single",
                "GET",
                "https://example.test/probe",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )

        cancelled_probe.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled_probe

        # Because abort_probe() ran in finally, a fresh half-open probe can run.
        probe_started.clear()
        allow_cancel = False
        probe_task = asyncio.create_task(
            request_with_resilience(
                "test-half-open-single",
                "GET",
                "https://example.test/probe",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )
        )
        await probe_started.wait()
        release_probe.set()
        probe_resp = await probe_task

    assert probe_resp.status_code == 200
    assert get_circuit_breaker("test-half-open-single").state == "closed"


@pytest.mark.asyncio
async def test_non_retryable_status_codes_and_custom_retry_set() -> None:
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500, text="server error")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        resp = await request_with_resilience(
            "test-500",
            "GET",
            "https://example.test/err",
            client=client,
            max_attempts=3,
            backoff_sec=0.0,
        )
        assert resp.status_code == 500
        assert calls == 1
        assert get_circuit_breaker("test-500").failure_count == 1

        calls = 0
        resp_custom = await request_with_resilience(
            "test-500-retry",
            "GET",
            "https://example.test/err",
            client=client,
            max_attempts=2,
            backoff_sec=0.0,
            retryable_status_codes=frozenset({500}),
        )
        assert resp_custom.status_code == 500
        assert calls == 2


@pytest.mark.asyncio
async def test_non_idempotent_post_retry_safety() -> None:
    calls = 0

    def _status_503(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="busy") if calls == 1 else httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_status_503)) as client:
        # (a) POST does NOT retry on 503 by default.
        resp = await request_with_resilience(
            "post-503",
            "POST",
            "https://example.test/submit",
            client=client,
            max_attempts=2,
            backoff_sec=0.0,
        )
        assert resp.status_code == 503
        assert calls == 1
        assert get_circuit_breaker("post-503").failure_count == 1

        # (c) POST DOES retry on 503 when retry_non_idempotent=True.
        calls = 0
        opted_in = await request_with_resilience(
            "post-opt-in",
            "POST",
            "https://example.test/search",
            client=client,
            max_attempts=2,
            backoff_sec=0.0,
            retry_non_idempotent=True,
        )
        assert opted_in.status_code == 200
        assert calls == 2

    # (a) POST does NOT retry on ReadTimeout by default.
    calls = 0

    def _read_timeout(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("timed out after send")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_read_timeout)
    ) as client:
        with pytest.raises(httpx.ReadTimeout):
            await request_with_resilience(
                "post-read-timeout",
                "POST",
                "https://example.test/submit",
                client=client,
                max_attempts=2,
                backoff_sec=0.0,
            )
        assert calls == 1
        assert get_circuit_breaker("post-read-timeout").failure_count == 1

    # (b) POST DOES retry on pre-send ConnectError.
    calls = 0

    def _connect_then_ok(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("connection refused")
        return httpx.Response(201, json={"created": True})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_connect_then_ok)
    ) as client:
        created = await request_with_resilience(
            "post-connect",
            "POST",
            "https://example.test/submit",
            client=client,
            max_attempts=2,
            backoff_sec=0.0,
        )
        assert created.status_code == 201
        assert calls == 2


@pytest.mark.asyncio
async def test_client_init_failure_aborts_half_open_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 300.0
    monkeypatch.setattr("fastapi_core.resilience.http.time.monotonic", lambda: now)

    breaker = get_circuit_breaker("init-fail")
    for _ in range(DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        breaker.record_failure()
    now += DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC + 1.0

    def _boom_client() -> httpx.AsyncClient:
        raise RuntimeError("client init failed")

    monkeypatch.setattr(
        "fastapi_core.resilience.http.get_shared_http_client", _boom_client
    )
    with pytest.raises(RuntimeError, match="client init failed"):
        await request_with_resilience(
            "init-fail",
            "GET",
            "https://example.test/probe",
            max_attempts=1,
            backoff_sec=0.0,
        )

    # Probe slot must be released so a subsequent probe can run.
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200))
    ) as client:
        resp = await request_with_resilience(
            "init-fail",
            "GET",
            "https://example.test/probe",
            client=client,
            max_attempts=1,
            backoff_sec=0.0,
        )
    assert resp.status_code == 200
    assert get_circuit_breaker("init-fail").state == "closed"


@pytest.mark.asyncio
async def test_shared_client_defaults_trust_env_false_and_closes_cleanly() -> None:
    client = get_shared_http_client()
    assert client.trust_env is False
    assert get_shared_http_client() is client

    get_circuit_breaker("shared-test").record_failure()
    await close_shared_http_client()
    assert client.is_closed
    assert get_circuit_breaker("shared-test").failure_count == 0
    await close_shared_http_client()


def test_resilience_module_exports_parity() -> None:
    circuit_breaker_exports = (
        "DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD",
        "DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC",
        "CircuitBreaker",
        "UpstreamUnavailableError",
        "get_circuit_breaker",
        "reset_circuit_breakers",
    )
    for name in circuit_breaker_exports:
        cb_obj = getattr(circuit_breaker_mod, name)
        assert getattr(http_mod, name) is cb_obj
        assert getattr(resilience_pkg, name) is cb_obj

    http_only_new_exports = (
        "DEFAULT_HTTP_RETRY_BACKOFF_FACTOR",
        "DEFAULT_HTTP_RETRY_JITTER_SEC",
        "DEFAULT_HTTP_MAX_RETRY_AFTER_SEC",
    )
    for name in http_only_new_exports:
        assert getattr(resilience_pkg, name) is getattr(http_mod, name)

    assert DEFAULT_HTTP_RETRY_BACKOFF_FACTOR == 1.0
    assert DEFAULT_HTTP_RETRY_JITTER_SEC == 0.0
    assert DEFAULT_HTTP_MAX_RETRY_AFTER_SEC == 5.0


def _breaker_state(breaker: CircuitBreaker) -> str:
    return breaker.state


def test_circuit_breaker_reset_from_open_and_half_open() -> None:
    now = 100.0
    breaker = CircuitBreaker(
        "reset-test",
        failure_threshold=2,
        recovery_sec=10.0,
        clock=lambda: now,
    )

    breaker.record_failure()
    breaker.record_failure()
    assert _breaker_state(breaker) == "open"
    assert breaker.failure_count == 2
    assert breaker._opened_at is not None

    breaker.reset()
    assert _breaker_state(breaker) == "closed"
    assert breaker.failure_count == 0
    assert breaker._opened_at is None
    assert breaker._half_open_probe_in_flight is False
    breaker.before_call()

    # Transition to half_open with an in-flight probe, then reset.
    breaker.record_failure()
    breaker.record_failure()
    assert _breaker_state(breaker) == "open"
    now += 11.0
    breaker.before_call()
    assert _breaker_state(breaker) == "half_open"
    assert breaker._half_open_probe_in_flight is True

    breaker.reset()
    assert _breaker_state(breaker) == "closed"
    assert breaker.failure_count == 0
    assert breaker._opened_at is None
    assert breaker._half_open_probe_in_flight is False
    breaker.before_call()


def test_circuit_breaker_rejects_non_finite_recovery_sec() -> None:
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="recovery_sec"):
            CircuitBreaker("bad-recovery", recovery_sec=bad)


def test_circuit_breaker_multithreaded_single_half_open_probe() -> None:
    now = 500.0
    breaker = CircuitBreaker(
        "mt-half-open",
        failure_threshold=2,
        recovery_sec=5.0,
        clock=lambda: now,
    )
    breaker.record_failure()
    breaker.record_failure()
    assert _breaker_state(breaker) == "open"
    now += 6.0

    workers = 16
    barrier = threading.Barrier(workers)

    def _try_probe() -> bool:
        barrier.wait()
        try:
            breaker.before_call()
        except UpstreamUnavailableError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: _try_probe(), range(workers)))

    assert results.count(True) == 1
    assert results.count(False) == workers - 1
    assert _breaker_state(breaker) == "half_open"
    assert breaker._half_open_probe_in_flight is True


def test_circuit_breaker_multithreaded_transitions_and_registry() -> None:
    workers = 12
    barrier = threading.Barrier(workers)

    def _fetch_breaker(_idx: int) -> CircuitBreaker:
        barrier.wait()
        return get_circuit_breaker(
            "mt-registry", failure_threshold=3, recovery_sec=1.0
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        breakers = list(pool.map(_fetch_breaker, range(workers)))

    first = breakers[0]
    assert all(b is first for b in breakers)

    def _stress(worker_id: int) -> None:
        for i in range(100):
            with contextlib.suppress(UpstreamUnavailableError):
                first.before_call()
            op = (worker_id + i) % 4
            if op == 0:
                first.record_failure()
            elif op == 1:
                first.record_success()
            elif op == 2:
                first.abort_probe()
            else:
                first.reset()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_stress, range(workers)))

    assert first.state in {"closed", "open", "half_open"}
    assert first.failure_count >= 0
    first.reset()
    assert first.state == "closed"
    assert first.failure_count == 0
    assert first._opened_at is None
    assert first._half_open_probe_in_flight is False


@pytest.mark.asyncio
async def test_get_circuit_breaker_reuse_and_conflict_detection() -> None:
    custom = get_circuit_breaker(
        "custom-upstream", failure_threshold=2, recovery_sec=7.5
    )
    assert custom.failure_threshold == 2
    assert custom.recovery_sec == 7.5

    # Default None args reuse the custom breaker without error.
    assert get_circuit_breaker("custom-upstream") is custom
    # Matching explicit args also succeed.
    assert (
        get_circuit_breaker(
            "custom-upstream", failure_threshold=2, recovery_sec=7.5
        )
        is custom
    )
    assert get_circuit_breaker("custom-upstream", failure_threshold=2) is custom
    assert get_circuit_breaker("custom-upstream", recovery_sec=7.5) is custom

    # Conflicting explicit args raise ValueError.
    with pytest.raises(ValueError, match="failure_threshold"):
        get_circuit_breaker("custom-upstream", failure_threshold=3)
    with pytest.raises(ValueError, match="recovery_sec"):
        get_circuit_breaker("custom-upstream", recovery_sec=10.0)
    with pytest.raises(ValueError, match="recovery_sec"):
        get_circuit_breaker("custom-upstream", recovery_sec=float("nan"))

    # request_with_resilience reuses the custom breaker (trips at 2, not 4).
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(503))
    ) as client:
        for _ in range(2):
            resp = await request_with_resilience(
                "custom-upstream",
                "GET",
                "https://example.test/fail",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )
            assert resp.status_code == 503

        assert custom.state == "open"
        with pytest.raises(UpstreamUnavailableError):
            await request_with_resilience(
                "custom-upstream",
                "GET",
                "https://example.test/fail",
                client=client,
                max_attempts=1,
                backoff_sec=0.0,
            )


@pytest.mark.asyncio
async def test_exponential_backoff_max_cap_and_jitter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("fastapi_core.resilience.http.asyncio.sleep", _fake_sleep)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(503))
    ) as client:
        # Pure exponential backoff: 0.1, 0.2, 0.4
        await request_with_resilience(
            "backoff-exp",
            "GET",
            "https://example.test/slow",
            client=client,
            max_attempts=4,
            backoff_sec=0.1,
            backoff_factor=2.0,
        )
        assert sleeps == pytest.approx([0.1, 0.2, 0.4])

        # With max_backoff_sec cap: 0.1, 0.2, 0.25
        sleeps.clear()
        await request_with_resilience(
            "backoff-cap",
            "GET",
            "https://example.test/slow",
            client=client,
            max_attempts=4,
            backoff_sec=0.1,
            backoff_factor=2.0,
            max_backoff_sec=0.25,
        )
        assert sleeps == pytest.approx([0.1, 0.2, 0.25])

        # With jitter bounds (unpatched random.uniform)
        sleeps.clear()
        await request_with_resilience(
            "backoff-jitter-bounds",
            "GET",
            "https://example.test/slow",
            client=client,
            max_attempts=4,
            backoff_sec=0.1,
            backoff_factor=2.0,
            jitter_sec=0.05,
        )
        assert len(sleeps) == 3
        for attempt, actual in enumerate(sleeps):
            base = 0.1 * (2.0**attempt)
            assert base <= actual <= base + 0.05

        # Deterministic jitter + max_backoff_sec cap applied after jitter
        sleeps.clear()
        monkeypatch.setattr(
            "fastapi_core.resilience.http.random.uniform",
            lambda _a, b: b,
        )
        await request_with_resilience(
            "backoff-jitter-cap",
            "GET",
            "https://example.test/slow",
            client=client,
            max_attempts=4,
            backoff_sec=0.1,
            backoff_factor=2.0,
            jitter_sec=0.05,
            max_backoff_sec=0.22,
        )
        assert sleeps == pytest.approx([0.15, 0.22, 0.22])

    # Transport errors also use exponential backoff.
    sleeps.clear()

    def _timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timeout")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_timeout_handler)
    ) as client:
        with pytest.raises(httpx.ConnectTimeout):
            await request_with_resilience(
                "backoff-transport",
                "GET",
                "https://example.test/timeout",
                client=client,
                max_attempts=3,
                backoff_sec=0.2,
                backoff_factor=2.0,
                jitter_sec=0.0,
            )
    assert sleeps == pytest.approx([0.2, 0.4])


@pytest.mark.asyncio
async def test_429_retry_after_header_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    closed_before_sleep: list[bool] = []
    last_response: httpx.Response | None = None

    async def _fake_sleep(delay: float) -> None:
        assert last_response is not None
        closed_before_sleep.append(last_response.is_closed)
        sleeps.append(delay)

    monkeypatch.setattr("fastapi_core.resilience.http.asyncio.sleep", _fake_sleep)

    async def _run_429_case(
        upstream: str,
        retry_after: str | None,
        *,
        respect_retry_after: bool = True,
        max_retry_after_sec: float = DEFAULT_HTTP_MAX_RETRY_AFTER_SEC,
        backoff_sec: float = 0.25,
        status_code: int = 429,
    ) -> None:
        nonlocal last_response
        sleeps.clear()
        closed_before_sleep.clear()
        attempt = 0

        def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal attempt, last_response
            attempt += 1
            if attempt == 1:
                headers = (
                    {"Retry-After": retry_after} if retry_after is not None else {}
                )
                last_response = httpx.Response(status_code, headers=headers)
                return last_response
            return httpx.Response(200, json={"ok": True})

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler)
        ) as client:
            resp = await request_with_resilience(
                upstream,
                "GET",
                "https://example.test/rate-limited",
                client=client,
                max_attempts=2,
                backoff_sec=backoff_sec,
                respect_retry_after=respect_retry_after,
                max_retry_after_sec=max_retry_after_sec,
            )
            assert resp.status_code == 200
            assert attempt == 2

    # Valid Retry-After seconds within cap, response closed before sleeping.
    await _run_429_case("ra-valid", "1.5")
    assert sleeps == pytest.approx([1.5])
    assert closed_before_sleep == [True]

    # Capped by max_retry_after_sec.
    await _run_429_case("ra-capped", "120", max_retry_after_sec=5.0)
    assert sleeps == pytest.approx([5.0])

    # Retry-After: 0 skips sleeping without falling back to backoff_sec.
    await _run_429_case("ra-zero", "0", backoff_sec=0.5)
    assert sleeps == []

    # Invalid / negative / NaN / inf / HTTP-date fall back to computed backoff.
    for idx, bad_val in enumerate(
        (
            "-1",
            "nan",
            "inf",
            "-inf",
            "garbage",
            "Wed, 21 Oct 2026 07:28:00 GMT",
            None,
        )
    ):
        await _run_429_case(f"ra-fallback-{idx}", bad_val, backoff_sec=0.3)
        assert sleeps == pytest.approx([0.3])

    # respect_retry_after=False ignores Retry-After and uses computed backoff.
    await _run_429_case(
        "ra-disabled", "3.0", respect_retry_after=False, backoff_sec=0.2
    )
    assert sleeps == pytest.approx([0.2])

    # Non-429 retryable status (503) ignores Retry-After and uses backoff.
    await _run_429_case(
        "ra-503", "3.0", status_code=503, backoff_sec=0.2
    )
    assert sleeps == pytest.approx([0.2])


@pytest.mark.asyncio
async def test_request_with_resilience_invalid_args_do_not_perturb_breaker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(
        "fastapi_core.resilience.circuit_breaker.time.monotonic", lambda: now
    )

    breaker = get_circuit_breaker(
        "arg-validation", failure_threshold=2, recovery_sec=10.0
    )
    breaker.record_failure()
    breaker.record_failure()
    assert breaker.state == "open"
    # Advance past recovery window so before_call() would flip to half_open if called.
    now += 15.0

    invalid_kwargs_cases: list[tuple[str, dict[str, Any]]] = [
        ("backoff_sec", {"backoff_sec": -0.1}),
        ("backoff_sec", {"backoff_sec": float("nan")}),
        ("backoff_sec", {"backoff_sec": float("inf")}),
        ("backoff_factor", {"backoff_factor": 0.9}),
        ("backoff_factor", {"backoff_factor": float("nan")}),
        ("backoff_factor", {"backoff_factor": float("inf")}),
        ("max_backoff_sec", {"max_backoff_sec": -1.0}),
        ("max_backoff_sec", {"max_backoff_sec": float("nan")}),
        ("max_backoff_sec", {"max_backoff_sec": float("inf")}),
        ("jitter_sec", {"jitter_sec": -0.01}),
        ("jitter_sec", {"jitter_sec": float("nan")}),
        ("jitter_sec", {"jitter_sec": float("inf")}),
        ("max_retry_after_sec", {"max_retry_after_sec": -0.5}),
        ("max_retry_after_sec", {"max_retry_after_sec": float("nan")}),
        ("max_retry_after_sec", {"max_retry_after_sec": float("inf")}),
        ("max_attempts", {"max_attempts": True}),
        ("max_attempts", {"max_attempts": False}),
        ("backoff_sec", {"backoff_sec": True}),
        ("backoff_sec", {"backoff_sec": False}),
        ("backoff_factor", {"backoff_factor": True}),
        ("max_backoff_sec", {"max_backoff_sec": True}),
        ("jitter_sec", {"jitter_sec": True}),
        ("max_retry_after_sec", {"max_retry_after_sec": True}),
    ]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200))
    ) as client:
        for param_name, bad_kwargs in invalid_kwargs_cases:
            with pytest.raises(ValueError, match=param_name):
                await request_with_resilience(
                    "arg-validation",
                    "GET",
                    "https://example.test/validate",
                    client=client,
                    **bad_kwargs,
                )
            # Breaker must remain untouched (open, no probe in flight).
            assert breaker.state == "open"
            assert breaker.failure_count == 2
            assert breaker._half_open_probe_in_flight is False


def test_circuit_breaker_and_registry_reject_bool_numeric_args() -> None:
    with pytest.raises(ValueError, match="failure_threshold"):
        CircuitBreaker("bool-ft", failure_threshold=True)
    with pytest.raises(ValueError, match="failure_threshold"):
        CircuitBreaker("bool-ft-false", failure_threshold=False)
    with pytest.raises(ValueError, match="recovery_sec"):
        CircuitBreaker("bool-rs", recovery_sec=True)
    with pytest.raises(ValueError, match="recovery_sec"):
        CircuitBreaker("bool-rs-false", recovery_sec=False)

    # Unregistered registry lookups reject bools.
    with pytest.raises(ValueError, match="failure_threshold"):
        get_circuit_breaker("bool-reg-new", failure_threshold=True)
    with pytest.raises(ValueError, match="recovery_sec"):
        get_circuit_breaker("bool-reg-new", recovery_sec=False)

    # Even when already registered with numerically equal 1 / 0.0, bool is rejected.
    get_circuit_breaker("bool-reg-existing", failure_threshold=1, recovery_sec=0.0)
    with pytest.raises(ValueError, match="failure_threshold"):
        get_circuit_breaker("bool-reg-existing", failure_threshold=True)
    with pytest.raises(ValueError, match="recovery_sec"):
        get_circuit_breaker("bool-reg-existing", recovery_sec=False)


def test_compute_retry_delay_handles_exponent_overflow_and_zero_backoff() -> None:
    # Large float exponent with max_backoff_sec saturates cleanly without overflow.
    assert (
        http_mod._compute_retry_delay(
            400,
            backoff_sec=0.1,
            backoff_factor=10.0,
            max_backoff_sec=5.0,
            jitter_sec=0.25,
        )
        == 5.0
    )

    # Large int exponent converting to float also saturates cleanly when capped.
    assert (
        http_mod._compute_retry_delay(
            4000,
            backoff_sec=0.1,
            backoff_factor=2,
            max_backoff_sec=3.0,
            jitter_sec=0.0,
        )
        == 3.0
    )

    # Uncapped overflow saturates to inf instead of raising OverflowError.
    uncapped = http_mod._compute_retry_delay(
        400,
        backoff_sec=0.1,
        backoff_factor=10.0,
        max_backoff_sec=None,
        jitter_sec=0.1,
    )
    assert uncapped == float("inf")

    # Zero backoff short-circuits before exponentiation (no OverflowError or NaN).
    assert (
        http_mod._compute_retry_delay(
            400,
            backoff_sec=0.0,
            backoff_factor=10.0,
            max_backoff_sec=None,
            jitter_sec=0.0,
        )
        == 0.0
    )
    zero_with_jitter = http_mod._compute_retry_delay(
        400,
        backoff_sec=0.0,
        backoff_factor=10.0,
        max_backoff_sec=None,
        jitter_sec=0.05,
    )
    assert 0.0 <= zero_with_jitter <= 0.05


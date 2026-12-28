"""Unit tests for outbound HTTP client pool, retries, and circuit breakers."""

import asyncio
from collections.abc import Generator

import httpx
import pytest

from fastapi_core.resilience.http import (
    DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC,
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

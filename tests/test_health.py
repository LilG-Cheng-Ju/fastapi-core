"""Tests for reusable liveness and bounded-timeout DB readiness endpoints."""

import asyncio
import logging
from collections.abc import AsyncGenerator, Coroutine
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_core.observability.health import (
    DEFAULT_READYZ_TIMEOUT_SECONDS,
    create_health_router,
)


@pytest.mark.asyncio
async def test_healthz_with_and_without_dev_env() -> None:
    prod_app = FastAPI()
    prod_app.include_router(create_health_router(service_name="sample-api"))

    async with AsyncClient(
        transport=ASGITransport(app=prod_app),
        base_url="http://test",
    ) as client:
        resp = await client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "service": "sample-api"}

        ready = await client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json() == {"status": "ok", "service": "sample-api"}

    current_env: str | None = "DEV"

    def _get_env() -> str | None:
        return current_env

    env_app = FastAPI()
    env_app.include_router(
        create_health_router(
            service_name="sample-api",
            get_dev_env=_get_env,
            liveness_path="/livez",
            readiness_path="/status",
            tags=["ops"],
        )
    )

    async with AsyncClient(
        transport=ASGITransport(app=env_app),
        base_url="http://test",
    ) as client:
        dev_resp = await client.get("/livez")
        assert dev_resp.status_code == 200
        assert dev_resp.json() == {
            "status": "ok",
            "service": "sample-api",
            "env": "DEV",
        }

        current_env = ""
        empty_resp = await client.get("/livez")
        assert empty_resp.json() == {"status": "ok", "service": "sample-api"}

        current_env = None
        none_resp = await client.get("/livez")
        assert none_resp.json() == {"status": "ok", "service": "sample-api"}

        assert (await client.get("/status")).status_code == 200


@pytest.mark.asyncio
async def test_readyz_returns_ok_with_live_sqlite_db() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def _get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    app = FastAPI()
    app.include_router(create_health_router(service_name="db-api", get_db=_get_db))

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get("/readyz")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "service": "db-api",
            "database": "ok",
        }
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_readyz_returns_503_without_leaking_internals_on_db_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _BrokenSession:
        async def execute(self, *_args: object, **_kwargs: object) -> None:
            raise RuntimeError("postgresql://secret_user:secret_pw@db.internal/prod")

    async def _get_db() -> AsyncGenerator[AsyncSession, None]:
        yield _BrokenSession()  # type: ignore[misc]

    app = FastAPI()
    app.include_router(create_health_router(service_name="db-api", get_db=_get_db))

    with caplog.at_level(logging.WARNING):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get("/readyz")

    assert resp.status_code == 503
    assert resp.json() == {
        "status": "unavailable",
        "service": "db-api",
        "database": "unavailable",
    }
    assert "secret" not in resp.text
    assert "postgresql://" not in resp.text
    assert "RuntimeError" in caplog.text
    assert "secret" not in caplog.text


@pytest.mark.asyncio
async def test_readyz_times_out_with_configured_timeout() -> None:
    assert DEFAULT_READYZ_TIMEOUT_SECONDS == 2.0
    observed_timeouts: list[float | None] = []
    real_wait_for = asyncio.wait_for

    class _HangingSession:
        async def execute(self, *_args: object, **_kwargs: object) -> None:
            await asyncio.Event().wait()

    async def _get_db() -> AsyncGenerator[AsyncSession, None]:
        yield _HangingSession()  # type: ignore[misc]

    async def _fast_wait_for(
        fut: Coroutine[Any, Any, Any], timeout: float | None
    ) -> Any:
        observed_timeouts.append(timeout)
        return await real_wait_for(fut, timeout=0.02)

    app = FastAPI()
    app.include_router(
        create_health_router(
            service_name="db-api",
            get_db=_get_db,
            readyz_timeout_seconds=1.5,
        )
    )

    with patch(
        "fastapi_core.observability.health.asyncio.wait_for",
        side_effect=_fast_wait_for,
    ):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get("/readyz")

    assert observed_timeouts == [1.5]
    assert resp.status_code == 503
    assert resp.json() == {
        "status": "unavailable",
        "service": "db-api",
        "database": "unavailable",
    }
    assert "TimeoutError" not in resp.text

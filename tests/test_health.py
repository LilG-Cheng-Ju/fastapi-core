"""Tests for reusable liveness and bounded-timeout DB readiness endpoints."""

import asyncio
import logging
import threading
import time
from collections.abc import AsyncGenerator, Coroutine, Generator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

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


@pytest.mark.asyncio
async def test_readyz_returns_ok_with_live_sync_sqlite_db(
    tmp_path: Path,
) -> None:
    file_db_url = f"sqlite:///{tmp_path / 'readyz.db'}"
    file_engine = create_engine(file_db_url)
    file_factory = sessionmaker(autocommit=False, autoflush=False, bind=file_engine)

    def _get_file_db() -> Generator[Session, None, None]:
        db = file_factory()
        try:
            yield db
        finally:
            db.close()

    static_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    static_factory = sessionmaker(autocommit=False, autoflush=False, bind=static_engine)

    def _get_static_db() -> Generator[Session, None, None]:
        db = static_factory()
        try:
            yield db
        finally:
            db.close()

    app = FastAPI()
    app.include_router(
        create_health_router(service_name="sync-db-api", get_db=_get_file_db)
    )

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get("/readyz")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "service": "sync-db-api",
            "database": "ok",
        }

        # Standard FastAPI dependency_overrides continues to work for sync get_db.
        app.dependency_overrides[_get_file_db] = _get_static_db
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            override_resp = await client.get("/readyz")
        assert override_resp.status_code == 200
        assert override_resp.json() == {
            "status": "ok",
            "service": "sync-db-api",
            "database": "ok",
        }
    finally:
        app.dependency_overrides.clear()
        file_engine.dispose()
        static_engine.dispose()


@pytest.mark.asyncio
async def test_readyz_sync_preserves_active_tx_and_connection_bind() -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as init_conn:
        init_conn.execute(text("CREATE TABLE probe_items (id INTEGER PRIMARY KEY)"))

    factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    active_session = factory()
    active_session.execute(text("INSERT INTO probe_items (id) VALUES (42)"))
    assert active_session.in_transaction()

    def _get_active_db() -> Generator[Session, None, None]:
        yield active_session

    app = FastAPI()
    app.include_router(
        create_health_router(service_name="tx-api", get_db=_get_active_db)
    )

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get("/readyz")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "service": "tx-api",
            "database": "ok",
        }
        # Uncommitted insert in the caller's active transaction must remain intact.
        row: int = active_session.execute(
            text("SELECT id FROM probe_items")
        ).scalar_one()
        assert row == 42

        # Session bound directly to a Connection (not an Engine) also succeeds.
        with engine.connect() as bound_conn:
            conn_session = Session(bind=bound_conn)

            def _get_conn_db() -> Generator[Session, None, None]:
                try:
                    yield conn_session
                finally:
                    conn_session.close()

            app.dependency_overrides[_get_active_db] = _get_conn_db
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                conn_resp = await client.get("/readyz")
            assert conn_resp.status_code == 200
            assert conn_resp.json() == {
                "status": "ok",
                "service": "tx-api",
                "database": "ok",
            }
    finally:
        app.dependency_overrides.clear()
        active_session.close()
        engine.dispose()


@pytest.mark.asyncio
async def test_readyz_sync_returns_503_without_leaking_internals_on_db_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = create_engine("sqlite:///:memory:")
    factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    @event.listens_for(engine, "before_cursor_execute")
    def _fail_probe(
        _conn: Any,
        _cursor: Any,
        _statement: Any,
        _parameters: Any,
        _context: Any,
        _executemany: Any,
    ) -> None:
        raise OperationalError(
            "SELECT 1",
            {},
            RuntimeError("postgresql://secret_user:secret_pw@db.internal/prod"),
        )

    def _get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app = FastAPI()
    app.include_router(create_health_router(service_name="sync-api", get_db=_get_db))

    try:
        with caplog.at_level(logging.WARNING):
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.get("/readyz")

        assert resp.status_code == 503
        assert resp.json() == {
            "status": "unavailable",
            "service": "sync-api",
            "database": "unavailable",
        }
        assert "secret" not in resp.text
        assert "postgresql://" not in resp.text
        assert "OperationalError" in caplog.text
        assert "secret" not in caplog.text
        assert "postgresql://" not in caplog.text
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_readyz_sync_timeout_non_blocking_single_flight_and_recovery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = create_engine("sqlite:///:memory:")
    factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    probe_started = threading.Event()
    release_probe = threading.Event()
    probe_finished = threading.Event()
    should_block = True
    probe_invocations = 0
    close_errors: list[Exception] = []
    close_completed = threading.Event()

    @event.listens_for(engine, "before_cursor_execute")
    def _maybe_block_probe(
        _conn: Any,
        _cursor: Any,
        _statement: Any,
        _parameters: Any,
        _context: Any,
        _executemany: Any,
    ) -> None:
        nonlocal probe_invocations
        probe_invocations += 1
        if should_block:
            probe_started.set()
            try:
                release_probe.wait(timeout=5.0)
            finally:
                probe_finished.set()

    def _get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            try:
                db.close()
            except Exception as exc:  # pragma: no cover - defensive assertion
                close_errors.append(exc)
            finally:
                close_completed.set()

    app = FastAPI()
    app.include_router(
        create_health_router(
            service_name="sync-timeout-api",
            get_db=_get_db,
            readyz_timeout_seconds=0.15,
        )
    )

    try:
        with caplog.at_level(logging.WARNING):
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                ready_task = asyncio.create_task(client.get("/readyz"))

                # Wait until the worker thread is actively blocked in SQL execution.
                deadline = time.monotonic() + 2.0
                while not probe_started.is_set() and time.monotonic() < deadline:
                    await asyncio.sleep(0.005)
                assert probe_started.is_set()

                # Event loop must stay responsive while the sync DB probe is blocked.
                t0 = time.monotonic()
                health_resp = await client.get("/healthz")
                health_elapsed = time.monotonic() - t0
                assert health_resp.status_code == 200
                assert health_elapsed < 0.5

                ready_resp = await ready_task

                assert ready_resp.status_code == 503
                assert ready_resp.json() == {
                    "status": "unavailable",
                    "service": "sync-timeout-api",
                    "database": "unavailable",
                }
                assert "TimeoutError" not in ready_resp.text
                assert "TimeoutError" in caplog.text
                # DI teardown closed the Session cleanly while the worker blocked.
                assert close_completed.is_set()
                assert close_errors == []

                # A second probe during the hung probe fails fast without spawning
                # another DB worker thread.
                t1 = time.monotonic()
                second_resp = await client.get("/readyz")
                second_elapsed = time.monotonic() - t1
                assert second_resp.status_code == 503
                assert second_elapsed < 0.1
                assert probe_invocations == 1

                # Once the hung probe finishes, subsequent probes recover cleanly.
                should_block = False
                release_probe.set()
                deadline = time.monotonic() + 2.0
                while not probe_finished.is_set() and time.monotonic() < deadline:
                    await asyncio.sleep(0.005)
                assert probe_finished.is_set()
                # Yield once to let the worker thread run its finally: done.set().
                await asyncio.sleep(0.02)

                recovered_resp = await client.get("/readyz")
                assert recovered_resp.status_code == 200
                assert recovered_resp.json() == {
                    "status": "ok",
                    "service": "sync-timeout-api",
                    "database": "ok",
                }
                assert probe_invocations == 2
    finally:
        release_probe.set()
        engine.dispose()


@pytest.mark.asyncio
async def test_readyz_sync_passes_configured_timeout_to_wait_for() -> None:
    observed_timeouts: list[float | None] = []
    real_wait_for = asyncio.wait_for
    release_probe = threading.Event()
    engine = create_engine("sqlite:///:memory:")

    class _HangingSyncSession(Session):
        def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            release_probe.wait(timeout=5.0)
            return None

    def _get_db() -> Generator[Session, None, None]:
        db = _HangingSyncSession(bind=engine)
        try:
            yield db
        finally:
            db.close()

    async def _fast_wait_for(
        fut: Coroutine[Any, Any, Any], timeout: float | None
    ) -> Any:
        observed_timeouts.append(timeout)
        return await real_wait_for(fut, timeout=0.02)

    app = FastAPI()
    app.include_router(
        create_health_router(
            service_name="sync-api",
            get_db=_get_db,
            readyz_timeout_seconds=1.25,
        )
    )

    try:
        with patch(
            "fastapi_core.observability.health.asyncio.wait_for",
            side_effect=_fast_wait_for,
        ):
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.get("/readyz")

        assert observed_timeouts == [1.25]
        assert resp.status_code == 503
        assert resp.json() == {
            "status": "unavailable",
            "service": "sync-api",
            "database": "unavailable",
        }
    finally:
        release_probe.set()
        engine.dispose()

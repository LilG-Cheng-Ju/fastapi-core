"""Reusable liveness and bounded-timeout database readiness router factory."""

import asyncio
import logging
import threading
from collections.abc import AsyncGenerator, Callable, Generator
from enum import Enum
from typing import Annotated

import anyio.to_thread
from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

DEFAULT_READYZ_TIMEOUT_SECONDS = 2.0

_ORIGINAL_SESSION_EXECUTE = Session.execute


def _can_probe_engine_directly(db: Session) -> Engine | None:
    """Return the bound Engine when safe to probe on an isolated connection.

    Probing via ``engine.connect()`` inside the worker thread keeps the injected
    ``Session`` untouched, avoiding cross-thread ``Session.close()`` races if
    ``asyncio.wait_for`` times out while the worker thread is still blocked, and
    keeping connection checkout/execution/close on a single thread.

    ``Session`` subclasses that override ``execute`` (or instances with a
    patched ``execute`` attribute) fall back to running ``db.execute(...)`` in
    the worker thread; the timeout/teardown close race only applies to that
    fallback path.
    """
    if (
        type(db).execute is _ORIGINAL_SESSION_EXECUTE
        and "execute" not in db.__dict__
        and not db.in_transaction()
    ):
        bind = db.get_bind()
        if isinstance(bind, Engine):
            return bind
    return None


def create_health_router(
    *,
    service_name: str,
    get_db: (
        Callable[[], AsyncGenerator[AsyncSession, None]]
        | Callable[[], Generator[Session, None, None]]
        | None
    ) = None,
    get_dev_env: Callable[..., str | None] | None = None,
    readyz_timeout_seconds: float = DEFAULT_READYZ_TIMEOUT_SECONDS,
    liveness_path: str = "/healthz",
    readiness_path: str = "/readyz",
    tags: list[str] | None = None,
) -> APIRouter:
    """Create an APIRouter exposing liveness and optional DB readiness endpoints."""
    router = APIRouter()
    route_tags: list[str | Enum] = [*tags] if tags is not None else ["system"]
    active_sync_probe_done: threading.Event | None = None

    if get_dev_env is not None:

        @router.get(liveness_path, tags=route_tags, name="healthz")
        async def _healthz_with_env(
            env: Annotated[str | None, Depends(get_dev_env)],
        ) -> dict[str, str]:
            payload: dict[str, str] = {
                "status": "ok",
                "service": service_name,
            }
            if env:
                payload["env"] = env
            return payload

    else:

        @router.get(liveness_path, tags=route_tags, name="healthz")
        async def _healthz() -> dict[str, str]:
            return {
                "status": "ok",
                "service": service_name,
            }

    if get_db is not None:

        @router.get(readiness_path, tags=route_tags, name="readyz")
        async def _readyz_with_db(
            db: Annotated[AsyncSession | Session, Depends(get_db)],
        ) -> JSONResponse:
            """Verify live database connectivity with a bounded timeout."""
            nonlocal active_sync_probe_done
            try:
                if isinstance(db, Session):
                    if (
                        active_sync_probe_done is not None
                        and not active_sync_probe_done.is_set()
                    ):
                        raise TimeoutError("Readiness probe already in flight")

                    engine = _can_probe_engine_directly(db)
                    done = threading.Event()
                    active_sync_probe_done = done
                    state_lock = threading.Lock()
                    state_started = False
                    state_aborted = False

                    def _run_sync_probe() -> None:
                        nonlocal state_started
                        with state_lock:
                            if state_aborted:
                                return
                            state_started = True
                        try:
                            if engine is not None:
                                with engine.connect() as conn:
                                    conn.execute(text("SELECT 1"))
                            else:
                                db.execute(text("SELECT 1"))
                        finally:
                            done.set()

                    try:
                        await asyncio.wait_for(
                            anyio.to_thread.run_sync(
                                _run_sync_probe,
                                abandon_on_cancel=True,
                            ),
                            timeout=readyz_timeout_seconds,
                        )
                    except BaseException:
                        with state_lock:
                            if not state_started:
                                state_aborted = True
                                done.set()
                        raise
                else:
                    await asyncio.wait_for(
                        db.execute(text("SELECT 1")),
                        timeout=readyz_timeout_seconds,
                    )
            except Exception as exc:
                logger.warning("Readiness probe failed: %s", type(exc).__name__)
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={
                        "status": "unavailable",
                        "service": service_name,
                        "database": "unavailable",
                    },
                )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ok",
                    "service": service_name,
                    "database": "ok",
                },
            )

    else:

        @router.get(readiness_path, tags=route_tags, name="readyz")
        async def _readyz() -> JSONResponse:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ok",
                    "service": service_name,
                },
            )

    return router


__all__ = [
    "DEFAULT_READYZ_TIMEOUT_SECONDS",
    "create_health_router",
]

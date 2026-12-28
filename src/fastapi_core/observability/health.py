"""Reusable liveness and bounded-timeout database readiness router factory."""

import asyncio
import logging
from collections.abc import AsyncGenerator, Callable
from enum import Enum
from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

DEFAULT_READYZ_TIMEOUT_SECONDS = 2.0


def create_health_router(
    *,
    service_name: str,
    get_db: Callable[[], AsyncGenerator[AsyncSession, None]] | None = None,
    get_dev_env: Callable[..., str | None] | None = None,
    readyz_timeout_seconds: float = DEFAULT_READYZ_TIMEOUT_SECONDS,
    liveness_path: str = "/healthz",
    readiness_path: str = "/readyz",
    tags: list[str] | None = None,
) -> APIRouter:
    """Create an APIRouter exposing liveness and optional DB readiness endpoints."""
    router = APIRouter()
    route_tags: list[str | Enum] = [*tags] if tags is not None else ["system"]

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
            db: Annotated[AsyncSession, Depends(get_db)],
        ) -> JSONResponse:
            """Verify live database connectivity with a bounded timeout."""
            try:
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

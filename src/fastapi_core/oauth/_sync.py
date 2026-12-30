"""Threadpool offloading and per-session serialization for sync SQLAlchemy."""

import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, TypeVar, cast

from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

_T = TypeVar("_T")
_SYNC_SESSION_LOCK_KEY = "_fastapi_core_oauth_sync_lock"
_SYNC_SESSION_LOCK_INIT = threading.Lock()


def _get_sync_session_lock(db: Session) -> AbstractContextManager[Any]:
    """Return a per-Session lock serializing sync SQLAlchemy access across threads."""
    lock = db.info.get(_SYNC_SESSION_LOCK_KEY)
    if lock is not None:
        return cast(AbstractContextManager[Any], lock)
    with _SYNC_SESSION_LOCK_INIT:
        lock = db.info.get(_SYNC_SESSION_LOCK_KEY)
        if lock is None:
            lock = threading.Lock()
            db.info[_SYNC_SESSION_LOCK_KEY] = lock
        return cast(AbstractContextManager[Any], lock)


async def _run_sync_db(
    db: Session,
    fn: Callable[..., _T],
    *args: Any,
    **kwargs: Any,
) -> _T:
    """Execute a blocking sync SQLAlchemy call in the threadpool under session lock."""
    lock = _get_sync_session_lock(db)

    def _locked() -> _T:
        with lock:
            return fn(*args, **kwargs)

    return await run_in_threadpool(_locked)

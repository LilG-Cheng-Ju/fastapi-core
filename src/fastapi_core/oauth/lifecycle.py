"""User OAuth grant revocation and account-deletion cleanup helpers."""

from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from fastapi_core.oauth._sync import _run_sync_db
from fastapi_core.oauth.config import DbSession
from fastapi_core.oauth.models import OAuthModels


def revoke_all_user_grants_sync(
    db: Session,
    user_id: str,
    *,
    models: OAuthModels,
    now: datetime | None = None,
) -> int:
    """Synchronously revoke all active OAuth grants and tokens (caller commits)."""
    ts = now or datetime.now(UTC)
    grant_ids_subq = select(models.grant.id).where(models.grant.user_id == user_id)
    revoked_grant_ids = list(
        db.scalars(
            update(models.grant)
            .where(
                models.grant.user_id == user_id,
                models.grant.revoked_at.is_(None),
            )
            .values(revoked_at=ts)
            .returning(models.grant.id)
        ).all()
    )
    db.execute(
        update(models.token)
        .where(
            models.token.grant_id.in_(grant_ids_subq),
            models.token.revoked_at.is_(None),
        )
        .values(revoked_at=ts)
    )
    return len(revoked_grant_ids)


async def revoke_all_user_grants(
    db: DbSession,
    user_id: str,
    *,
    models: OAuthModels,
    now: datetime | None = None,
) -> int:
    """Revoke all active OAuth grants and tokens for a user (caller commits)."""
    if isinstance(db, Session):
        return await _run_sync_db(
            db,
            revoke_all_user_grants_sync,
            db,
            user_id,
            models=models,
            now=now,
        )

    ts = now or datetime.now(UTC)
    grant_ids_subq = select(models.grant.id).where(models.grant.user_id == user_id)
    revoked_grant_ids = (
        await db.scalars(
            update(models.grant)
            .where(
                models.grant.user_id == user_id,
                models.grant.revoked_at.is_(None),
            )
            .values(revoked_at=ts)
            .returning(models.grant.id)
        )
    ).all()
    await db.execute(
        update(models.token)
        .where(
            models.token.grant_id.in_(grant_ids_subq),
            models.token.revoked_at.is_(None),
        )
        .values(revoked_at=ts)
    )
    return len(revoked_grant_ids)


def cleanup_user_oauth_records_sync(
    db: Session,
    user_id: str,
    *,
    models: OAuthModels,
) -> None:
    """Synchronously remove all OAuth records owned by a user (caller commits)."""
    grant_ids_subq = select(models.grant.id).where(models.grant.user_id == user_id)
    db.execute(delete(models.token).where(models.token.grant_id.in_(grant_ids_subq)))
    db.execute(
        delete(models.authorization_code).where(
            models.authorization_code.user_id == user_id
        )
    )
    db.execute(delete(models.grant).where(models.grant.user_id == user_id))
    db.execute(
        update(models.client)
        .where(models.client.created_by_user_id == user_id)
        .values(created_by_user_id=None)
    )


async def cleanup_user_oauth_records(
    db: DbSession,
    user_id: str,
    *,
    models: OAuthModels,
) -> None:
    """Explicitly remove all OAuth records owned by a user before user deletion."""
    if isinstance(db, Session):
        await _run_sync_db(
            db,
            cleanup_user_oauth_records_sync,
            db,
            user_id,
            models=models,
        )
        return

    grant_ids_subq = select(models.grant.id).where(models.grant.user_id == user_id)
    await db.execute(
        delete(models.token).where(models.token.grant_id.in_(grant_ids_subq))
    )
    await db.execute(
        delete(models.authorization_code).where(
            models.authorization_code.user_id == user_id
        )
    )
    await db.execute(delete(models.grant).where(models.grant.user_id == user_id))
    await db.execute(
        update(models.client)
        .where(models.client.created_by_user_id == user_id)
        .values(created_by_user_id=None)
    )

"""Comprehensive sync SQLAlchemy tests for the decoupled fastapi_core.oauth package."""

import asyncio
import base64
import threading
import time
from collections.abc import Generator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qs, quote_plus, urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Boolean, Engine, String, create_engine, event, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

from fastapi_core.oauth import (
    OAuthModels,
    OAuthPrincipal,
    OAuthService,
    OAuthSettings,
    OAuthWiring,
    PrincipalLookupFn,
    cleanup_user_oauth_records,
    cleanup_user_oauth_records_sync,
    compute_pkce_s256,
    create_oauth_models,
    create_oauth_routers,
    revoke_all_user_grants,
    revoke_all_user_grants_sync,
)

_SYNC_SCOPES: tuple[str, ...] = ("items:read", "items:write", "reports:read")
_LONG_OWNER_UID = "a" * 128
_LONG_MEMBER_UID = "m" * 128
_LONG_OUTSIDER_UID = "o" * 128


class _SyncBase(DeclarativeBase):
    pass


class _SyncUser(_SyncBase):
    __tablename__ = "users"

    uid: Mapped[str] = mapped_column(String(128), primary_key=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_member: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


_SYNC_MODELS: OAuthModels = create_oauth_models(
    _SyncBase,
    user_fk="users.uid",
    user_id_length=128,
)


@dataclass
class _SyncHarness:
    app: FastAPI
    client: AsyncClient
    engine: Engine
    session_factory: sessionmaker[Session]
    models: OAuthModels
    sql_thread_ids: list[int]


def _resolve_origin(request: Request, oauth_settings: OAuthSettings) -> str:
    if oauth_settings.public_base_url:
        return oauth_settings.public_base_url.rstrip("/")
    return str(request.base_url).rstrip("/")


def _configure_sqlite_pragmas(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _set_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _build_sync_harness(
    *,
    db_path: Path | None = None,
    oauth_settings: OAuthSettings | None = None,
    lookup_principal: PrincipalLookupFn | None = None,
    track_sql_threads: bool = False,
) -> _SyncHarness:
    settings = oauth_settings or OAuthSettings(
        supported_scopes=_SYNC_SCOPES,
        frontend_base_url="https://app.example",
        resource_name="Example Sync MCP",
    )

    if db_path is None:
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    else:
        engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
        )
    _configure_sqlite_pragmas(engine)
    _SyncBase.metadata.create_all(bind=engine)

    # Mirror default sync SQLAlchemy hosts: autoflush=False, expire_on_commit=True.
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with session_factory() as seed_db:
        seed_db.add_all(
            [
                _SyncUser(
                    uid=_LONG_OWNER_UID,
                    is_active=True,
                    is_member=True,
                    is_admin=True,
                ),
                _SyncUser(
                    uid=_LONG_MEMBER_UID,
                    is_active=True,
                    is_member=True,
                    is_admin=False,
                ),
                _SyncUser(
                    uid=_LONG_OUTSIDER_UID,
                    is_active=True,
                    is_member=False,
                    is_admin=False,
                ),
            ]
        )
        seed_db.commit()

    sql_thread_ids: list[int] = []
    if track_sql_threads:

        @event.listens_for(engine, "before_cursor_execute")
        def _record_thread(*_args: Any) -> None:
            sql_thread_ids.append(threading.get_ident())

    def _get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def _get_settings() -> OAuthSettings:
        return settings

    def _default_lookup_principal(db: Session, user_id: str) -> OAuthPrincipal | None:
        user = db.get(_SyncUser, user_id)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.uid,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    effective_lookup: PrincipalLookupFn = lookup_principal or _default_lookup_principal

    def _require_consent_user(
        authorization: Annotated[str | None, Header()] = None,
        db: Session = Depends(_get_db),  # noqa: B008
    ) -> OAuthPrincipal:
        if not authorization or not authorization.startswith("Bearer test-"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing test human token",
            )
        user_id = authorization.removeprefix("Bearer test-")
        principal = _default_lookup_principal(db, user_id)
        if principal is None or not principal.is_active or not principal.is_member:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User is not permitted to authorize OAuth apps",
            )
        return principal

    def _require_admin_user(
        principal: OAuthPrincipal = Depends(_require_consent_user),  # noqa: B008
    ) -> OAuthPrincipal:
        if not principal.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required",
            )
        return principal

    def _noop_limit() -> None:
        return None

    wiring = OAuthWiring(
        models=_SYNC_MODELS,
        get_db=_get_db,
        get_oauth_settings=_get_settings,
        require_consent_user=_require_consent_user,
        require_admin_user=_require_admin_user,
        lookup_principal=effective_lookup,
        resolve_public_origin=_resolve_origin,
        rate_limit_discovery=_noop_limit,
        rate_limit_register=_noop_limit,
        rate_limit_authorize=_noop_limit,
        rate_limit_token=_noop_limit,
        resource_path=settings.resource_path,
    )
    routers = create_oauth_routers(wiring)

    app = FastAPI()
    app.include_router(routers.public_router)
    app.include_router(routers.api_router, prefix="/api/v1")
    app.include_router(routers.admin_router, prefix="/api/v1")

    @app.post("/mcp")
    async def _mcp_stub(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        db: Session = Depends(_get_db),  # noqa: B008
    ) -> JSONResponse:
        origin = _resolve_origin(request, settings)
        metadata_url = f"{origin}/.well-known/oauth-protected-resource/mcp"
        if not authorization or not authorization.startswith("Bearer "):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Missing bearer token"},
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{metadata_url}"'
                },
            )
        raw_token = authorization.removeprefix("Bearer ")
        service = OAuthService(db, settings, _SYNC_MODELS)
        try:
            user_id, scopes = await service.verify_access_token(raw_token)
        except HTTPException as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers={
                    "WWW-Authenticate": (
                        f'Bearer error="invalid_token", '
                        f'resource_metadata="{metadata_url}"'
                    )
                },
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"user_id": user_id, "scopes": sorted(scopes)},
        )

    client = AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    )
    return _SyncHarness(
        app=app,
        client=client,
        engine=engine,
        session_factory=session_factory,
        models=_SYNC_MODELS,
        sql_thread_ids=sql_thread_ids,
    )


async def _register_public_client(
    client: AsyncClient,
    *,
    name: str = "Sync MCP Client",
    redirect_uris: list[str] | None = None,
) -> dict[str, Any]:
    resp = await client.post(
        "/oauth/register",
        json={
            "client_name": name,
            "redirect_uris": redirect_uris or ["https://client.example/oauth/callback"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert resp.status_code == 201, resp.text
    return dict(resp.json())


async def _issue_pkce_code(
    client: AsyncClient,
    human_headers: dict[str, str],
    *,
    client_id: str,
    redirect_uri: str,
    verifier: str,
    scope: str | None = None,
    approved_scopes: list[str] | None = None,
    state: str = "sync-state",
) -> tuple[str, dict[str, Any]]:
    params: dict[str, str] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "state": state,
        "code_challenge": compute_pkce_s256(verifier),
        "code_challenge_method": "S256",
        "resource": "http://test/mcp",
    }
    if scope is not None:
        params["scope"] = scope

    auth_resp = await client.get("/oauth/authorize", params=params)
    assert auth_resp.status_code == 302, auth_resp.text
    request_id = parse_qs(urlsplit(auth_resp.headers["location"]).query)[
        "request_id"
    ][0]

    preview_resp = await client.get(
        "/api/v1/oauth/authorize/preview",
        params={"request_id": request_id},
        headers=human_headers,
    )
    assert preview_resp.status_code == 200, preview_resp.text
    preview = preview_resp.json()

    dec_resp = await client.post(
        "/api/v1/oauth/authorize/decision",
        headers=human_headers,
        json={
            "request_id": request_id,
            "decision": "approve",
            "approved_scopes": approved_scopes or preview["requested_scopes"],
        },
    )
    assert dec_resp.status_code == 200, dec_resp.text
    cb_qs = parse_qs(urlsplit(dec_resp.json()["redirect_to"]).query)
    assert cb_qs["state"] == [state]
    assert cb_qs["iss"] == ["http://test"]
    return cb_qs["code"][0], preview


async def test_sync_full_oauth21_handshake_long_uid_and_no_loop_sql() -> None:
    loop_thread_id = threading.get_ident()
    harness = _build_sync_harness(track_sql_threads=True)
    owner_headers = {"Authorization": f"Bearer test-{_LONG_OWNER_UID}"}
    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}
    try:
        async with harness.client as client:
            # 1. Discovery metadata
            prm = await client.get("/.well-known/oauth-protected-resource/mcp")
            assert prm.status_code == 200
            assert prm.json()["resource"] == "http://test/mcp"

            as_meta = await client.get("/.well-known/oauth-authorization-server")
            assert as_meta.status_code == 200
            assert as_meta.json()["issuer"] == "http://test"

            # 2. DCR + PKCE S256 consent + token exchange with 128-char UID
            reg_a = await _register_public_client(client, name="Sync Client A")
            reg_b = await _register_public_client(client, name="Sync Client B")
            verifier = "s" * 64
            code, preview = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg_a["client_id"],
                redirect_uri=reg_a["redirect_uris"][0],
                verifier=verifier,
                scope="items:read items:write",
            )
            assert preview["requested_scopes"] == ["items:read", "items:write"]

            tok_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg_a["client_id"],
                    "code": code,
                    "redirect_uri": reg_a["redirect_uris"][0],
                    "code_verifier": verifier,
                    "resource": "http://test/mcp",
                },
            )
            assert tok_resp.status_code == 200, tok_resp.text
            t1 = tok_resp.json()
            at1 = t1["access_token"]
            rt1 = t1["refresh_token"]

            # 3. Bearer verification (including throttled commit on expire_on_commit)
            mcp_ok = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {at1}"}
            )
            assert mcp_ok.status_code == 200
            assert mcp_ok.json() == {
                "user_id": _LONG_MEMBER_UID,
                "scopes": ["items:read", "items:write"],
            }

            # Backdate grant.last_used_at to trigger the throttled commit on verify.
            def _backdate_last_used() -> None:
                with harness.session_factory() as db:
                    grants: list[Any] = list(
                        db.scalars(select(harness.models.grant)).all()
                    )
                    for g in grants:
                        g.last_used_at = datetime.now(UTC) - timedelta(hours=1)
                    db.commit()

            await asyncio.to_thread(_backdate_last_used)

            mcp_ok2 = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {at1}"}
            )
            assert mcp_ok2.status_code == 200
            assert mcp_ok2.json()["user_id"] == _LONG_MEMBER_UID

            # 4. Refresh rotation, RFC 6749 downscoping, and reuse detection
            ref1 = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg_a["client_id"],
                    "refresh_token": rt1,
                    "scope": "items:read",
                },
            )
            assert ref1.status_code == 200
            t2 = ref1.json()
            assert t2["scope"] == "items:read"
            at2 = t2["access_token"]
            rt2 = t2["refresh_token"]

            narrow_mcp = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {at2}"}
            )
            assert narrow_mcp.status_code == 200
            assert narrow_mcp.json()["scopes"] == ["items:read"]

            # Reusing rotated rt1 revokes entire grant and newer tokens
            reuse = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg_a["client_id"],
                    "refresh_token": rt1,
                },
            )
            assert reuse.status_code == 400
            assert reuse.json()["error"] == "invalid_grant"
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at2}"})
            ).status_code == 401
            assert (
                await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": reg_a["client_id"],
                        "refresh_token": rt2,
                    },
                )
            ).status_code == 400

            # 5. Authorization code replay revokes the newly issued grant
            replay_code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg_a["client_id"],
                redirect_uri=reg_a["redirect_uris"][0],
                verifier="p" * 64,
            )
            first_ex = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg_a["client_id"],
                    "code": replay_code,
                    "redirect_uri": reg_a["redirect_uris"][0],
                    "code_verifier": "p" * 64,
                },
            )
            assert first_ex.status_code == 200
            replay_at = first_ex.json()["access_token"]
            second_ex = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg_a["client_id"],
                    "code": replay_code,
                    "redirect_uri": reg_a["redirect_uris"][0],
                    "code_verifier": "p" * 64,
                },
            )
            assert second_ex.status_code == 400
            assert second_ex.json()["error"] == "invalid_grant"
            assert (
                await client.post(
                    "/mcp", headers={"Authorization": f"Bearer {replay_at}"}
                )
            ).status_code == 401

            # 6. Client-scoped RFC 7009 revoke
            rev_code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg_a["client_id"],
                redirect_uri=reg_a["redirect_uris"][0],
                verifier="q" * 64,
            )
            rev_at = (
                await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": reg_a["client_id"],
                        "code": rev_code,
                        "redirect_uri": reg_a["redirect_uris"][0],
                        "code_verifier": "q" * 64,
                    },
                )
            ).json()["access_token"]

            # Client B cannot revoke Client A's token
            assert (
                await client.post(
                    "/oauth/revoke",
                    data={"client_id": reg_b["client_id"], "token": rev_at},
                )
            ).status_code == 200
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {rev_at}"})
            ).status_code == 200

            # Client A revokes its own token
            assert (
                await client.post(
                    "/oauth/revoke",
                    data={"client_id": reg_a["client_id"], "token": rev_at},
                )
            ).status_code == 200
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {rev_at}"})
            ).status_code == 401

            # 7. Admin static client lifecycle with 128-char created_by_user_id
            admin_created = await client.post(
                "/api/v1/admin/oauth/clients",
                headers=owner_headers,
                json={
                    "client_name": "Static Sync Partner",
                    "redirect_uris": ["https://partner.example/cb"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
            )
            assert admin_created.status_code == 201, admin_created.text
            admin_data = admin_created.json()
            assert admin_data["created_by_user_id"] == _LONG_OWNER_UID
            assert admin_data["client_secret"].startswith("oauth_ocs_")

            admin_list = await client.get(
                "/api/v1/admin/oauth/clients", headers=owner_headers
            )
            assert admin_list.status_code == 200
            assert any(
                c["client_id"] == admin_data["client_id"] for c in admin_list.json()
            )

            # Consent deny decision works cleanly with expire_on_commit=True
            deny_auth = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg_a["client_id"],
                    "redirect_uri": reg_a["redirect_uris"][0],
                    "response_type": "code",
                    "state": "sync-deny",
                    "code_challenge": compute_pkce_s256("d" * 64),
                    "code_challenge_method": "S256",
                },
            )
            deny_req = parse_qs(urlsplit(deny_auth.headers["location"]).query)[
                "request_id"
            ][0]
            deny_dec = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={"request_id": deny_req, "decision": "deny"},
            )
            assert deny_dec.status_code == 200
            deny_qs = parse_qs(urlsplit(deny_dec.json()["redirect_to"]).query)
            assert deny_qs["error"] == ["access_denied"]
            assert deny_qs["state"] == ["sync-deny"]

            # Issue a token via static confidential client (Basic auth)
            basic_auth = base64.b64encode(
                f"{quote_plus(admin_data['client_id'])}:{quote_plus(admin_data['client_secret'])}".encode()
            ).decode()
            static_auth = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": admin_data["client_id"],
                    "redirect_uri": "https://partner.example/cb",
                    "response_type": "code",
                },
            )
            static_req = parse_qs(urlsplit(static_auth.headers["location"]).query)[
                "request_id"
            ][0]
            static_dec = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={
                    "request_id": static_req,
                    "decision": "approve",
                    "approved_scopes": ["items:read"],
                },
            )
            static_code = parse_qs(urlsplit(static_dec.json()["redirect_to"]).query)[
                "code"
            ][0]
            static_tok = (
                await client.post(
                    "/oauth/token",
                    headers={"Authorization": f"Basic {basic_auth}"},
                    data={
                        "grant_type": "authorization_code",
                        "code": static_code,
                        "redirect_uri": "https://partner.example/cb",
                    },
                )
            ).json()["access_token"]
            assert (
                await client.post(
                    "/mcp", headers={"Authorization": f"Bearer {static_tok}"}
                )
            ).status_code == 200

            # List & delete user grants, plus revoke_all_user_grants and cleanup
            grants_resp = await client.get(
                "/api/v1/oauth/grants", headers=member_headers
            )
            assert grants_resp.status_code == 200
            all_grants = grants_resp.json()
            assert len(all_grants) >= 2
            # Revoke one already-revoked grant via user endpoint (204)
            assert (
                await client.delete(
                    f"/api/v1/oauth/grants/{all_grants[-1]['id']}",
                    headers=member_headers,
                )
            ).status_code == 204

            # Verify revoke_all_user_grants works on sync Session (caller commits)
            with harness.session_factory() as sync_db:
                revoked_count = await revoke_all_user_grants(
                    sync_db, _LONG_MEMBER_UID, models=harness.models
                )
                await asyncio.to_thread(sync_db.commit)
            assert revoked_count == 1
            assert (
                await client.post(
                    "/mcp", headers={"Authorization": f"Bearer {static_tok}"}
                )
            ).status_code == 401

            # Deactivate admin client
            assert (
                await client.delete(
                    f"/api/v1/admin/oauth/clients/{admin_data['client_id']}",
                    headers=owner_headers,
                )
            ).status_code == 204

            # Verify cleanup_user_oauth_records works on sync Session before deletion
            with harness.session_factory() as sync_db:
                await cleanup_user_oauth_records(
                    sync_db, _LONG_MEMBER_UID, models=harness.models
                )
                await cleanup_user_oauth_records(
                    sync_db, _LONG_OWNER_UID, models=harness.models
                )

                def _delete_member_and_commit() -> None:
                    member = sync_db.get(_SyncUser, _LONG_MEMBER_UID)
                    assert member is not None
                    sync_db.delete(member)
                    sync_db.commit()

                await asyncio.to_thread(_delete_member_and_commit)

            def _verify_cleanup() -> None:
                with harness.session_factory() as db:
                    assert (
                        db.scalars(
                            select(harness.models.grant).where(
                                harness.models.grant.user_id == _LONG_MEMBER_UID
                            )
                        ).all()
                        == []
                    )
                    assert (
                        db.scalars(
                            select(harness.models.authorization_code).where(
                                harness.models.authorization_code.user_id
                                == _LONG_MEMBER_UID
                            )
                        ).all()
                        == []
                    )
                    assert db.scalars(select(harness.models.token)).all() == []
                    static_row = db.scalar(
                        select(harness.models.client).where(
                            harness.models.client.client_id == admin_data["client_id"]
                        )
                    )
                    assert static_row is not None
                    assert static_row.created_by_user_id is None

            await asyncio.to_thread(_verify_cleanup)

        # CRITICAL INVARIANT: Zero SQL statements ran on the asyncio event loop thread!
        assert harness.sql_thread_ids, "Expected SQL queries to be recorded"
        assert loop_thread_id not in harness.sql_thread_ids
    finally:
        harness.engine.dispose()


async def test_sync_concurrent_code_redemption_and_refresh_rotation_are_atomic(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "sync_oauth_race.db"
    barrier_active = False
    barrier_lock = threading.Lock()
    arrived = 0
    release = threading.Event()

    def _sync_barrier_lookup(db: Session, user_id: str) -> OAuthPrincipal | None:
        nonlocal arrived
        assert isinstance(db, Session)
        if barrier_active:
            with barrier_lock:
                arrived += 1
                if arrived >= 2:
                    release.set()
            assert release.wait(timeout=5.0), "Concurrent lookup barrier timed out"
        user = db.get(_SyncUser, user_id)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.uid,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    harness = _build_sync_harness(
        db_path=db_file,
        lookup_principal=_sync_barrier_lookup,
    )
    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "w" * 64
            code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier=verifier,
            )

            # Both sync requests read code_row before racing on UPDATE ... RETURNING.
            barrier_active = True
            arrived = 0
            release.clear()
            token_form = {
                "grant_type": "authorization_code",
                "client_id": reg["client_id"],
                "code": code,
                "redirect_uri": reg["redirect_uris"][0],
                "code_verifier": verifier,
                "resource": "http://test/mcp",
            }
            r1, r2 = await asyncio.gather(
                client.post("/oauth/token", data=token_form),
                client.post("/oauth/token", data=token_form),
            )
            barrier_active = False

            assert sorted([r1.status_code, r2.status_code]) == [200, 400], (
                r1.status_code,
                r1.text,
                r2.status_code,
                r2.text,
            )
            winner = r1 if r1.status_code == 200 else r2
            loser = r2 if r1.status_code == 200 else r1
            assert loser.json()["error"] == "invalid_grant"
            winner_token = winner.json()["access_token"]
            assert (
                await client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {winner_token}"},
                )
            ).status_code == 401

            # Race two concurrent refresh-token rotations on file-backed sync SQLite.
            code2, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier="z" * 64,
            )
            init_tok = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg["client_id"],
                    "code": code2,
                    "redirect_uri": reg["redirect_uris"][0],
                    "code_verifier": "z" * 64,
                    "resource": "http://test/mcp",
                },
            )
            assert init_tok.status_code == 200
            rt1 = init_tok.json()["refresh_token"]

            barrier_active = True
            arrived = 0
            release.clear()
            refresh_form = {
                "grant_type": "refresh_token",
                "client_id": reg["client_id"],
                "refresh_token": rt1,
            }
            rr1, rr2 = await asyncio.gather(
                client.post("/oauth/token", data=refresh_form),
                client.post("/oauth/token", data=refresh_form),
            )
            barrier_active = False

            assert sorted([rr1.status_code, rr2.status_code]) == [200, 400]
            ref_winner = rr1 if rr1.status_code == 200 else rr2
            ref_loser = rr2 if rr1.status_code == 200 else rr1
            assert ref_loser.json()["error"] == "invalid_grant"
            assert (
                await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {ref_winner.json()['access_token']}"
                    },
                )
            ).status_code == 401
            assert (
                await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": reg["client_id"],
                        "refresh_token": ref_winner.json()["refresh_token"],
                    },
                )
            ).status_code == 400
    finally:
        harness.engine.dispose()


async def test_sync_session_supports_async_lookup_principal_callback() -> None:
    seen_sessions: list[Session] = []

    async def _async_lookup_with_sync_session(
        db: Session, user_id: str
    ) -> OAuthPrincipal | None:
        assert isinstance(db, Session)
        seen_sessions.append(db)

        def _fetch() -> _SyncUser | None:
            return db.get(_SyncUser, user_id)

        user = await asyncio.to_thread(_fetch)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.uid,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    harness = _build_sync_harness(lookup_principal=_async_lookup_with_sync_session)
    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "k" * 64
            code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier=verifier,
            )
            tok_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg["client_id"],
                    "code": code,
                    "redirect_uri": reg["redirect_uris"][0],
                    "code_verifier": verifier,
                    "resource": "http://test/mcp",
                },
            )
            assert tok_resp.status_code == 200, tok_resp.text
            assert len(seen_sessions) == 1
            assert isinstance(seen_sessions[0], Session)
    finally:
        harness.engine.dispose()


async def test_sync_db_and_lookup_do_not_block_event_loop(tmp_path: Path) -> None:
    db_file = tmp_path / "sync_nonblocking.db"
    loop_thread_id = threading.get_ident()
    lookup_thread_ids: list[int] = []
    slow_sql_enabled = False

    def _slow_sync_lookup(db: Session, user_id: str) -> OAuthPrincipal | None:
        lookup_thread_ids.append(threading.get_ident())
        time.sleep(0.18)
        user = db.get(_SyncUser, user_id)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.uid,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    harness = _build_sync_harness(
        db_path=db_file,
        lookup_principal=_slow_sync_lookup,
    )

    @event.listens_for(harness.engine, "before_cursor_execute")
    def _maybe_slow_sql(*_args: Any) -> None:
        if slow_sql_enabled:
            time.sleep(0.18)

    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "n" * 64
            code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier=verifier,
            )

            # 1. Slow sync lookup_principal does not block the event loop.
            ticks = 0
            stop_ticker = asyncio.Event()

            async def _ticker() -> None:
                nonlocal ticks
                while not stop_ticker.is_set():
                    ticks += 1
                    await asyncio.sleep(0.01)

            ticker_task = asyncio.create_task(_ticker())
            try:
                t0 = time.monotonic()
                token_task = asyncio.create_task(
                    client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "client_id": reg["client_id"],
                            "code": code,
                            "redirect_uri": reg["redirect_uris"][0],
                            "code_verifier": verifier,
                            "resource": "http://test/mcp",
                        },
                    )
                )
                await asyncio.sleep(0.02)
                fast_start = time.monotonic()
                fast_resp = await client.get("/.well-known/oauth-authorization-server")
                fast_elapsed = time.monotonic() - fast_start
                tok_resp = await token_task
                total_elapsed = time.monotonic() - t0
            finally:
                stop_ticker.set()
                await ticker_task

            assert tok_resp.status_code == 200
            assert fast_resp.status_code == 200
            assert total_elapsed >= 0.17
            assert fast_elapsed < 0.12
            assert ticks >= 5
            assert lookup_thread_ids and loop_thread_id not in lookup_thread_ids

            # 2. Slow sync SQL query (verify_access_token) does not block event loop.
            access_token = tok_resp.json()["access_token"]
            slow_sql_enabled = True
            sql_ticks = 0
            stop_sql_ticker = asyncio.Event()

            async def _sql_ticker() -> None:
                nonlocal sql_ticks
                while not stop_sql_ticker.is_set():
                    sql_ticks += 1
                    await asyncio.sleep(0.01)

            sql_ticker_task = asyncio.create_task(_sql_ticker())
            try:
                mcp_task = asyncio.create_task(
                    client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {access_token}"},
                    )
                )
                await asyncio.sleep(0.02)
                fast_start2 = time.monotonic()
                fast_resp2 = await client.get("/.well-known/oauth-authorization-server")
                fast_elapsed2 = time.monotonic() - fast_start2
                mcp_resp = await mcp_task
            finally:
                slow_sql_enabled = False
                stop_sql_ticker.set()
                await sql_ticker_task

            assert mcp_resp.status_code == 200
            assert fast_resp2.status_code == 200
            assert fast_elapsed2 < 0.12
            assert sql_ticks >= 5
    finally:
        harness.engine.dispose()


async def test_sync_same_session_concurrent_service_calls_are_serialized() -> None:
    harness = _build_sync_harness()
    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "x" * 64
            code, _ = await _issue_pkce_code(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier=verifier,
            )
            tok = (
                await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": reg["client_id"],
                        "code": code,
                        "redirect_uri": reg["redirect_uris"][0],
                        "code_verifier": verifier,
                        "resource": "http://test/mcp",
                    },
                )
            ).json()["access_token"]

        settings = OAuthSettings(
            supported_scopes=_SYNC_SCOPES,
            frontend_base_url="https://app.example",
            resource_name="Example Sync MCP",
        )
        with harness.session_factory() as shared_db:
            service = OAuthService(shared_db, settings, harness.models)
            results = await asyncio.gather(
                service.verify_access_token(tok),
                service.verify_access_token(tok),
                service.verify_access_token(tok),
                service.verify_access_token(tok),
            )
            for uid, scopes in results:
                assert uid == _LONG_MEMBER_UID
                assert scopes == frozenset(_SYNC_SCOPES)
    finally:
        harness.engine.dispose()


def test_sync_governance_helpers_are_transactional_and_rollback_safe() -> None:
    """Verify pure-sync governance helpers run without an event loop or auto-commit."""
    harness = _build_sync_harness()
    now = datetime.now(UTC)
    try:
        with harness.session_factory() as db:
            client = harness.models.client(
                client_id="oauth_cid_sync_gov",
                client_secret_hash=None,
                client_name="Sync Gov Client",
                redirect_uris=["https://client.example/cb"],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="none",
                scopes=list(_SYNC_SCOPES),
                is_dynamic=False,
                is_active=True,
                created_by_user_id=_LONG_MEMBER_UID,
                created_at=now,
                updated_at=now,
            )
            db.add(client)
            db.flush()

            g1 = harness.models.grant(
                user_id=_LONG_MEMBER_UID,
                client_id="oauth_cid_sync_gov",
                scopes=["items:read"],
                resource="http://test/mcp",
                created_at=now,
            )
            g2 = harness.models.grant(
                user_id=_LONG_MEMBER_UID,
                client_id="oauth_cid_sync_gov",
                scopes=["items:write"],
                resource="http://test/mcp",
                created_at=now,
            )
            db.add_all([g1, g2])
            db.flush()

            db.add_all(
                [
                    harness.models.token(
                        grant_id=g1.id,
                        token_type="access",
                        token_hash="1" * 64,
                        token_prefix="oauth_oat_1111",
                        scopes=["items:read"],
                        expires_at=now + timedelta(hours=1),
                        created_at=now,
                    ),
                    harness.models.token(
                        grant_id=g2.id,
                        token_type="refresh",
                        token_hash="2" * 64,
                        token_prefix="oauth_ort_2222",
                        scopes=None,
                        expires_at=now + timedelta(days=30),
                        created_at=now,
                    ),
                    harness.models.authorization_code(
                        code_hash="3" * 64,
                        client_id="oauth_cid_sync_gov",
                        user_id=_LONG_MEMBER_UID,
                        grant_id=g1.id,
                        redirect_uri="https://client.example/cb",
                        scopes=["items:read"],
                        expires_at=now + timedelta(minutes=1),
                        created_at=now,
                    ),
                ]
            )
            db.commit()

        # 1. revoke_all_user_grants_sync must NOT auto-commit: rollback undoes it.
        with harness.session_factory() as db:
            count = revoke_all_user_grants_sync(
                db, _LONG_MEMBER_UID, models=harness.models
            )
            assert count == 2
            db.rollback()

        with harness.session_factory() as db:
            active_grants: list[Any] = list(
                db.scalars(
                    select(harness.models.grant).where(
                        harness.models.grant.user_id == _LONG_MEMBER_UID,
                        harness.models.grant.revoked_at.is_(None),
                    )
                ).all()
            )
            active_tokens: list[Any] = list(
                db.scalars(
                    select(harness.models.token).where(
                        harness.models.token.revoked_at.is_(None)
                    )
                ).all()
            )
            assert len(active_grants) == 2
            assert len(active_tokens) == 2

            # Now commit the revocation; a repeat call revokes 0.
            assert (
                revoke_all_user_grants_sync(
                    db, _LONG_MEMBER_UID, models=harness.models
                )
                == 2
            )
            db.commit()
            assert (
                revoke_all_user_grants_sync(
                    db, _LONG_MEMBER_UID, models=harness.models
                )
                == 0
            )
            db.commit()

        # 2. cleanup_user_oauth_records_sync must NOT auto-commit: rollback undoes it.
        with harness.session_factory() as db:
            cleanup_user_oauth_records_sync(
                db, _LONG_MEMBER_UID, models=harness.models
            )
            db.rollback()

        with harness.session_factory() as db:
            assert len(db.scalars(select(harness.models.grant)).all()) == 2
            assert len(db.scalars(select(harness.models.token)).all()) == 2
            assert (
                len(db.scalars(select(harness.models.authorization_code)).all()) == 1
            )
            client_row = db.scalar(
                select(harness.models.client).where(
                    harness.models.client.client_id == "oauth_cid_sync_gov"
                )
            )
            assert client_row is not None
            assert client_row.created_by_user_id == _LONG_MEMBER_UID

            # Now commit cleanup and delete the user in the same transaction.
            cleanup_user_oauth_records_sync(
                db, _LONG_MEMBER_UID, models=harness.models
            )
            user_row = db.get(_SyncUser, _LONG_MEMBER_UID)
            assert user_row is not None
            db.delete(user_row)
            db.commit()

        with harness.session_factory() as db:
            assert db.scalars(select(harness.models.grant)).all() == []
            assert db.scalars(select(harness.models.token)).all() == []
            assert db.scalars(select(harness.models.authorization_code)).all() == []
            client_after = db.scalar(
                select(harness.models.client).where(
                    harness.models.client.client_id == "oauth_cid_sync_gov"
                )
            )
            assert client_after is not None
            assert client_after.created_by_user_id is None
    finally:
        harness.engine.dispose()


async def test_sync_refresh_atomic_failure_branches_only_revoke_on_rotation(
    tmp_path: Path,
) -> None:
    """Verify each sync refresh_access_token rotated_id is None branch accurately."""
    db_file = tmp_path / "sync_refresh_branches.db"
    mutate_mode: str | None = None
    target_refresh_hash: str | None = None
    harness_ref: list[_SyncHarness] = []

    def _mutating_lookup(db: Session, user_id: str) -> OAuthPrincipal | None:
        if mutate_mode is not None and target_refresh_hash is not None:
            h = harness_ref[0]
            with h.session_factory() as other_db:
                row = other_db.scalar(
                    select(h.models.token).where(
                        h.models.token.token_hash == target_refresh_hash
                    )
                )
                assert row is not None
                if mutate_mode == "rotate":
                    row.rotated_at = datetime.now(UTC)
                elif mutate_mode == "revoke":
                    row.revoked_at = datetime.now(UTC)
                elif mutate_mode == "expire":
                    row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                elif mutate_mode == "delete":
                    other_db.delete(row)
                other_db.commit()
        user = db.get(_SyncUser, user_id)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.uid,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    harness = _build_sync_harness(
        db_path=db_file,
        lookup_principal=_mutating_lookup,
    )
    harness_ref.append(harness)
    member_headers = {"Authorization": f"Bearer test-{_LONG_MEMBER_UID}"}

    from fastapi_core.oauth import hash_secret

    try:
        async with harness.client as client:
            reg = await _register_public_client(client)

            async def _issue_pair(seed: str) -> tuple[str, str]:
                verifier = seed * 64
                code, _ = await _issue_pkce_code(
                    client,
                    member_headers,
                    client_id=reg["client_id"],
                    redirect_uri=reg["redirect_uris"][0],
                    verifier=verifier,
                )
                resp = await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": reg["client_id"],
                        "code": code,
                        "redirect_uri": reg["redirect_uris"][0],
                        "code_verifier": verifier,
                        "resource": "http://test/mcp",
                    },
                )
                assert resp.status_code == 200, resp.text
                data = resp.json()
                return str(data["access_token"]), str(data["refresh_token"])

            # 1. Confirmed concurrent rotation -> revokes entire grant & active access.
            at_rot, rt_rot = await _issue_pair("a")
            mutate_mode = "rotate"
            target_refresh_hash = hash_secret(rt_rot)
            resp_rot = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg["client_id"],
                    "refresh_token": rt_rot,
                },
            )
            mutate_mode = None
            assert resp_rot.status_code == 400
            assert resp_rot.json()["error"] == "invalid_grant"
            assert "reuse" in resp_rot.json()["error_description"].lower()
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at_rot}"})
            ).status_code == 401

            # 2. Concurrent revocation of refresh token -> does NOT trigger reuse revoke
            at_rev, rt_rev = await _issue_pair("b")
            mutate_mode = "revoke"
            target_refresh_hash = hash_secret(rt_rev)
            resp_rev = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg["client_id"],
                    "refresh_token": rt_rev,
                },
            )
            mutate_mode = None
            assert resp_rev.status_code == 400
            assert resp_rev.json()["error"] == "invalid_grant"
            assert resp_rev.json()["error_description"] == (
                "Refresh token has been revoked"
            )
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at_rev}"})
            ).status_code == 200

            # 3. Concurrent expiration -> does NOT revoke grant or active access token.
            at_exp, rt_exp = await _issue_pair("c")
            mutate_mode = "expire"
            target_refresh_hash = hash_secret(rt_exp)
            resp_exp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg["client_id"],
                    "refresh_token": rt_exp,
                },
            )
            mutate_mode = None
            assert resp_exp.status_code == 400
            assert resp_exp.json()["error"] == "invalid_grant"
            assert resp_exp.json()["error_description"] == "Refresh token has expired"
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at_exp}"})
            ).status_code == 200

            # 4. Concurrent deletion -> does NOT revoke grant or active access token.
            at_del, rt_del = await _issue_pair("d")
            mutate_mode = "delete"
            target_refresh_hash = hash_secret(rt_del)
            resp_del = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg["client_id"],
                    "refresh_token": rt_del,
                },
            )
            mutate_mode = None
            assert resp_del.status_code == 400
            assert resp_del.json()["error"] == "invalid_grant"
            assert resp_del.json()["error_description"] == "Invalid refresh token"
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at_del}"})
            ).status_code == 200
    finally:
        harness.engine.dispose()



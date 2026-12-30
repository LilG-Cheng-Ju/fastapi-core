"""Comprehensive standalone tests for the decoupled fastapi_core.oauth package."""

import ast
import asyncio
import base64
import re
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qs, quote_plus, urlsplit

import pytest
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Boolean, String, Text, event, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

import fastapi_core.oauth as oauth_pkg
from fastapi_core.oauth import (
    OAuthModels,
    OAuthPrincipal,
    OAuthService,
    OAuthSettings,
    OAuthWiring,
    PublicOAuthCorsMiddleware,
    build_bearer_challenge,
    build_public_oauth_cors_paths,
    cleanup_user_oauth_records,
    compute_pkce_s256,
    create_oauth_models,
    create_oauth_routers,
    generate_prefixed_token,
    hash_secret,
    revoke_all_user_grants,
    verify_pkce_s256,
)
from fastapi_core.oauth.schemas import OAuthAdminClientCreateRequest

_TEST_SCOPES: tuple[str, ...] = ("items:read", "items:write", "reports:read")
_EXPECTED_EXPORTS = {
    "OAuthModels",
    "create_oauth_models",
    "OAuthSettings",
    "OAuthPrincipal",
    "OAuthWiring",
    "DbDependency",
    "DbSession",
    "SettingsDependency",
    "PrincipalDependency",
    "PrincipalLookupFn",
    "OriginResolverFn",
    "RateLimitDependency",
    "OAuthService",
    "OAuthProtocolError",
    "compute_pkce_s256",
    "verify_pkce_s256",
    "hash_secret",
    "generate_prefixed_token",
    "revoke_all_user_grants",
    "revoke_all_user_grants_sync",
    "cleanup_user_oauth_records",
    "cleanup_user_oauth_records_sync",
    "OAuthRouters",
    "create_oauth_routers",
    "PublicOAuthCorsMiddleware",
    "build_public_oauth_cors_paths",
    "build_bearer_challenge",
}


class _TestBase(DeclarativeBase):
    pass


class _TestUser(_TestBase):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_member: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


_TEST_MODELS: OAuthModels = create_oauth_models(_TestBase, user_fk="users.id")


@dataclass
class _Harness:
    app: FastAPI
    public_router: APIRouter
    client: AsyncClient
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    models: OAuthModels
    rate_limit_calls: dict[str, int]


def _resolve_origin(request: Request, oauth_settings: OAuthSettings) -> str:
    if oauth_settings.public_base_url:
        return oauth_settings.public_base_url.rstrip("/")
    return str(request.base_url).rstrip("/")


def _enable_sqlite_foreign_keys(engine: AsyncEngine) -> None:
    @event.listens_for(engine.sync_engine, "connect")
    def _set_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


async def _build_harness(
    *,
    oauth_settings: OAuthSettings | None = None,
    cors_origins: list[str] | None = None,
    allow_headers: Sequence[str] | None = None,
    expose_headers: Sequence[str] | None = None,
    register_limit: int | None = None,
    default_users: dict[str, tuple[bool, bool, bool]] | None = None,
    database_url: str = "sqlite+aiosqlite:///:memory:",
    lookup_hook: Callable[[], Awaitable[None]] | None = None,
) -> _Harness:
    settings = oauth_settings or OAuthSettings(
        supported_scopes=_TEST_SCOPES,
        frontend_base_url="https://app.example",
        resource_name="Example MCP",
    )

    engine = create_async_engine(database_url)
    _enable_sqlite_foreign_keys(engine)
    async with engine.begin() as conn:
        await conn.run_sync(_TestBase.metadata.create_all)

    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    seed_users = default_users or {
        "user-owner": (True, True, True),
        "user-member": (True, True, False),
        "user-outsider": (True, False, False),
    }
    async with session_factory() as db:
        for uid, (is_active, is_member, is_admin) in seed_users.items():
            db.add(
                _TestUser(
                    id=uid,
                    is_active=is_active,
                    is_member=is_member,
                    is_admin=is_admin,
                )
            )
        await db.commit()

    async def _get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    def _get_settings() -> OAuthSettings:
        return settings

    async def _lookup_principal(
        db: AsyncSession, user_id: str
    ) -> OAuthPrincipal | None:
        if lookup_hook is not None:
            await lookup_hook()
        user = await db.get(_TestUser, user_id)
        if user is None:
            return None
        return OAuthPrincipal(
            user_id=user.id,
            is_active=user.is_active,
            is_member=user.is_member,
            is_admin=user.is_admin,
        )

    async def _require_consent_user(
        authorization: Annotated[str | None, Header()] = None,
        db: AsyncSession = Depends(_get_db),  # noqa: B008
    ) -> OAuthPrincipal:
        if not authorization or not authorization.startswith("Bearer test-"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing test human token",
            )
        user_id = authorization.removeprefix("Bearer test-")
        principal = await _lookup_principal(db, user_id)
        if principal is None or not principal.is_active or not principal.is_member:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User is not permitted to authorize OAuth apps",
            )
        return principal

    async def _require_admin_user(
        principal: OAuthPrincipal = Depends(_require_consent_user),  # noqa: B008
    ) -> OAuthPrincipal:
        if not principal.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required",
            )
        return principal

    rate_limit_calls: dict[str, int] = {
        "discovery": 0,
        "register": 0,
        "authorize": 0,
        "token": 0,
    }

    def _make_limiter(bucket: str, limit: int | None = None) -> Any:
        def _limit() -> None:
            rate_limit_calls[bucket] += 1
            if limit is not None and rate_limit_calls[bucket] > limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded",
                    headers={"Retry-After": "60"},
                )

        return _limit

    wiring = OAuthWiring(
        models=_TEST_MODELS,
        get_db=_get_db,
        get_oauth_settings=_get_settings,
        require_consent_user=_require_consent_user,
        require_admin_user=_require_admin_user,
        lookup_principal=_lookup_principal,
        resolve_public_origin=_resolve_origin,
        rate_limit_discovery=_make_limiter("discovery"),
        rate_limit_register=_make_limiter("register", register_limit),
        rate_limit_authorize=_make_limiter("authorize"),
        rate_limit_token=_make_limiter("token"),
        resource_path=settings.resource_path,
    )
    routers = create_oauth_routers(wiring)

    app = FastAPI()
    app.include_router(routers.public_router)
    app.include_router(routers.api_router, prefix="/api/v1")
    app.include_router(routers.admin_router, prefix="/api/v1")

    stripped_resource = settings.resource_path.strip("/")
    mcp_route_path = f"/{stripped_resource}" if stripped_resource else "/"
    metadata_suffix = "" if mcp_route_path == "/" else mcp_route_path

    @app.post(mcp_route_path)
    async def _mcp_stub(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        db: AsyncSession = Depends(_get_db),  # noqa: B008
    ) -> JSONResponse:
        origin = _resolve_origin(request, settings)
        metadata_url = (
            f"{origin}/.well-known/oauth-protected-resource{metadata_suffix}"
        )
        if not authorization or not authorization.startswith("Bearer "):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Missing bearer token"},
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{metadata_url}"'
                },
            )
        raw_token = authorization.removeprefix("Bearer ")
        service = OAuthService(db, settings, _TEST_MODELS)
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
        principal = await _lookup_principal(db, user_id)
        if principal is None or not principal.is_active or not principal.is_member:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "User is inactive or unauthorized"},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"user_id": user_id, "scopes": sorted(scopes)},
        )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins or ["https://app.example"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(
        PublicOAuthCorsMiddleware,
        allowed_paths=routers.public_cors_paths,
        allow_headers=allow_headers,
        expose_headers=expose_headers,
    )

    client = AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    )
    return _Harness(
        app=app,
        public_router=routers.public_router,
        client=client,
        engine=engine,
        session_factory=session_factory,
        models=_TEST_MODELS,
        rate_limit_calls=rate_limit_calls,
    )


async def _register_public_client(
    client: AsyncClient,
    *,
    name: str = "Sample MCP Client",
    redirect_uris: list[str] | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "client_name": name,
        "redirect_uris": redirect_uris or ["https://client.example/oauth/callback"],
        "token_endpoint_auth_method": "none",
        "software_id": "sample-client",
    }
    if scope is not None:
        body["scope"] = scope
    resp = await client.post("/oauth/register", json=body)
    assert resp.status_code == 201, resp.text
    return dict(resp.json())


async def _complete_pkce_grant(
    client: AsyncClient,
    human_headers: dict[str, str],
    *,
    client_id: str,
    redirect_uri: str,
    verifier: str = "a" * 64,
    scope: str | None = None,
    approved_scopes: list[str] | None = None,
    state: str = "xyz-state",
    resource: str | None = "http://test/mcp",
    client_secret: str | None = None,
    consent_path: str = "/oauth/consent",
) -> dict[str, Any]:
    challenge = compute_pkce_s256(verifier)
    params: dict[str, str] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if scope is not None:
        params["scope"] = scope
    if resource is not None:
        params["resource"] = resource

    auth_resp = await client.get("/oauth/authorize", params=params)
    assert auth_resp.status_code == 302, auth_resp.text
    loc = urlsplit(auth_resp.headers["location"])
    assert loc.path == consent_path
    request_id = parse_qs(loc.query)["request_id"][0]

    preview_resp = await client.get(
        "/api/v1/oauth/authorize/preview",
        params={"request_id": request_id},
        headers=human_headers,
    )
    assert preview_resp.status_code == 200, preview_resp.text
    preview = preview_resp.json()

    chosen_scopes = approved_scopes or preview["requested_scopes"]
    decision_resp = await client.post(
        "/api/v1/oauth/authorize/decision",
        headers=human_headers,
        json={
            "request_id": request_id,
            "decision": "approve",
            "approved_scopes": chosen_scopes,
        },
    )
    assert decision_resp.status_code == 200, decision_resp.text
    callback = urlsplit(decision_resp.json()["redirect_to"])
    cb_qs = parse_qs(callback.query)
    assert cb_qs["state"] == [state]
    code = cb_qs["code"][0]

    form_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    if resource is not None:
        form_data["resource"] = resource
    if client_secret is not None:
        form_data["client_secret"] = client_secret

    token_resp = await client.post("/oauth/token", data=form_data)
    assert token_resp.status_code == 200, token_resp.text
    return {
        "preview": preview,
        "code": code,
        "callback_qs": cb_qs,
        "tokens": token_resp.json(),
        "request_id": request_id,
    }


def test_oauth_package_is_self_contained_neutral_and_exports_contract() -> None:
    import fastapi_core.oauth._crypto as oauth_crypto
    import fastapi_core.oauth._sync as oauth_sync
    import fastapi_core.oauth._validators as oauth_validators
    import fastapi_core.oauth.lifecycle as oauth_lifecycle
    import fastapi_core.oauth.service as oauth_service

    assert _EXPECTED_EXPORTS.issubset(set(oauth_pkg.__all__))
    for name in _EXPECTED_EXPORTS:
        assert hasattr(oauth_pkg, name), f"Missing export: {name}"

    # Verify 100% backwards-compatible re-exports from fastapi_core.oauth.service.
    service_reexports: tuple[tuple[str, Any], ...] = (
        ("hash_secret", oauth_crypto.hash_secret),
        ("generate_prefixed_token", oauth_crypto.generate_prefixed_token),
        ("compute_pkce_s256", oauth_crypto.compute_pkce_s256),
        ("verify_pkce_s256", oauth_crypto.verify_pkce_s256),
        ("_PKCE_CHALLENGE_RE", oauth_crypto._PKCE_CHALLENGE_RE),
        ("_PKCE_VERIFIER_RE", oauth_crypto._PKCE_VERIFIER_RE),
        ("OAuthProtocolError", oauth_validators.OAuthProtocolError),
        ("_normalize_utc", oauth_validators._normalize_utc),
        ("sanitize_client_name", oauth_validators.sanitize_client_name),
        ("validate_redirect_uri", oauth_validators.validate_redirect_uri),
        ("validate_redirect_uris", oauth_validators.validate_redirect_uris),
        ("redirect_uri_matches", oauth_validators.redirect_uri_matches),
        ("append_query_params", oauth_validators.append_query_params),
        ("parse_scope_string", oauth_validators.parse_scope_string),
        ("parse_basic_auth_header", oauth_validators.parse_basic_auth_header),
        ("_SYNC_SESSION_LOCK_KEY", oauth_sync._SYNC_SESSION_LOCK_KEY),
        ("_SYNC_SESSION_LOCK_INIT", oauth_sync._SYNC_SESSION_LOCK_INIT),
        ("_get_sync_session_lock", oauth_sync._get_sync_session_lock),
        ("_run_sync_db", oauth_sync._run_sync_db),
        ("revoke_all_user_grants_sync", oauth_lifecycle.revoke_all_user_grants_sync),
        ("revoke_all_user_grants", oauth_lifecycle.revoke_all_user_grants),
        (
            "cleanup_user_oauth_records_sync",
            oauth_lifecycle.cleanup_user_oauth_records_sync,
        ),
        ("cleanup_user_oauth_records", oauth_lifecycle.cleanup_user_oauth_records),
    )
    for attr_name, target_obj in service_reexports:
        assert getattr(oauth_service, attr_name) is target_obj, (
            f"fastapi_core.oauth.service.{attr_name} mismatch"
        )
    assert oauth_service.OAuthService is oauth_pkg.OAuthService

    oauth_dir = Path(__file__).resolve().parents[1] / "src" / "fastapi_core" / "oauth"
    py_files = sorted(oauth_dir.glob("*.py"))
    assert len(py_files) == 12

    # Construct blocked tokens dynamically so the test file itself stays clean.
    forbidden_patterns = (
        r"tri" + r"pilot",
        r"tri" + r"p-pilot",
        r"\b" + r"t" + r"p_",
        r"ang" + r"ular",
        r"bill" + r"lcj",
        r"fire" + r"base",
        r"os" + r"rm",
        r"itin" + r"erary",
        r"check" + r"list",
        r"exp" + r"ense",
        r"air" + r"port",
    )

    import sys

    for path in py_files:
        source = path.read_text(encoding="utf-8")
        for pattern in forbidden_patterns:
            assert re.search(pattern, source, re.IGNORECASE) is None, (
                f"{path.name} contains forbidden pattern: {pattern}"
            )

        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    if name == "fastapi_core" or name.startswith("fastapi_core."):
                        assert name == "fastapi_core.oauth" or name.startswith(
                            "fastapi_core.oauth."
                        ), f"{path.name} imports outside oauth: {name}"
                    assert name != "app" and not name.startswith("app."), (
                        f"{path.name} imports forbidden host module: {name}"
                    )
                    if path.name == "challenge.py":
                        assert name.split(".")[0] in sys.stdlib_module_names, (
                            f"challenge.py must have zero external deps: {name}"
                        )
            elif isinstance(node, ast.ImportFrom):
                assert node.level <= 1, (
                    f"{path.name} has relative import escaping oauth"
                )
                if node.module is not None:
                    mod = node.module
                    if mod == "fastapi_core" or mod.startswith("fastapi_core."):
                        assert mod == "fastapi_core.oauth" or mod.startswith(
                            "fastapi_core.oauth."
                        ), f"{path.name} imports outside oauth: from {mod}"
                    assert mod != "app" and not mod.startswith("app."), (
                        f"{path.name} imports forbidden host module: from {mod}"
                    )
                    if path.name == "challenge.py":
                        assert (
                            node.level == 0
                            and mod.split(".")[0] in sys.stdlib_module_names
                        ), f"challenge.py must have zero external deps: from {mod}"

    defaults = OAuthSettings(supported_scopes=("read",))
    assert defaults.frontend_base_url is None
    assert defaults.consent_path == "/oauth/consent"
    assert defaults.public_base_url is None
    assert defaults.resource_path == "/mcp"
    assert defaults.resource_name == "MCP Resource"
    assert defaults.client_id_prefix == "oauth_cid_"
    assert defaults.client_secret_prefix == "oauth_ocs_"
    assert defaults.code_prefix == "oauth_ocd_"
    assert defaults.access_token_prefix == "oauth_oat_"
    assert defaults.refresh_token_prefix == "oauth_ort_"


def test_isolated_model_factory_schema_and_cors_path_normalization() -> None:
    class _IsolatedBase(DeclarativeBase):
        pass

    isolated = create_oauth_models(_IsolatedBase, user_fk="accounts.uid")
    assert set(_IsolatedBase.metadata.tables.keys()) == {
        "oauth_clients",
        "oauth_auth_requests",
        "oauth_grants",
        "oauth_authorization_codes",
        "oauth_tokens",
    }
    for model_cls in (
        isolated.client,
        isolated.auth_request,
        isolated.grant,
        isolated.authorization_code,
        isolated.token,
    ):
        assert model_cls.__mapper_args__["confirm_deleted_rows"] is False

    state_col = isolated.auth_request.__table__.c["state"]
    assert isinstance(state_col.type, Text)
    assert state_col.nullable is True

    grant_fks = {
        (fk.target_fullname, fk.ondelete)
        for fk in isolated.grant.__table__.foreign_keys
    }
    assert ("accounts.uid", "CASCADE") in grant_fks
    assert ("oauth_clients.client_id", "CASCADE") in grant_fks

    client_fks = {
        (fk.target_fullname, fk.ondelete)
        for fk in isolated.client.__table__.foreign_keys
    }
    assert ("accounts.uid", "SET NULL") in client_fks

    assert (
        isolated.client.__table__.c["token_endpoint_auth_method"].server_default.arg
        == "none"
    )
    assert isolated.client.__table__.c["is_dynamic"].server_default is not None
    assert isolated.client.__table__.c["is_active"].server_default is not None

    # Default user_id_length=36 guarantees zero schema drift for UUID user PKs.
    for col in (
        isolated.client.__table__.c["created_by_user_id"],
        isolated.grant.__table__.c["user_id"],
        isolated.authorization_code.__table__.c["user_id"],
    ):
        assert isinstance(col.type, String)
        assert col.type.length == 36

    # Custom user_id_length=128 applies to all three user FK columns.
    class _WideUidBase(DeclarativeBase):
        pass

    wide_models = create_oauth_models(
        _WideUidBase, user_fk="users.uid", user_id_length=128
    )
    for col in (
        wide_models.client.__table__.c["created_by_user_id"],
        wide_models.grant.__table__.c["user_id"],
        wide_models.authorization_code.__table__.c["user_id"],
    ):
        assert isinstance(col.type, String)
        assert col.type.length == 128

    # Invalid user_id_length values fail fast before declaring any tables on Base.
    for bad_length in (0, -1, -128, True, False, "128"):
        class _InvalidBase(DeclarativeBase):
            pass

        with pytest.raises(ValueError, match="user_id_length"):
            create_oauth_models(_InvalidBase, user_id_length=bad_length)  # type: ignore[arg-type]
        assert len(_InvalidBase.metadata.tables) == 0

    default_paths = build_public_oauth_cors_paths("/mcp")
    assert default_paths["/.well-known/oauth-protected-resource"] == "GET, OPTIONS"
    assert (
        default_paths["/.well-known/oauth-protected-resource/mcp"] == "GET, OPTIONS"
    )
    assert default_paths["/mcp"] == "POST, OPTIONS"

    trailing_paths = build_public_oauth_cors_paths("/mcp/")
    assert trailing_paths == default_paths

    custom_paths = build_public_oauth_cors_paths("/custom-mcp/")
    assert (
        custom_paths["/.well-known/oauth-protected-resource/custom-mcp"]
        == "GET, OPTIONS"
    )
    assert custom_paths["/custom-mcp"] == "POST, OPTIONS"

    root_paths = build_public_oauth_cors_paths("/")
    assert root_paths == {
        "/.well-known/oauth-protected-resource": "GET, OPTIONS",
        "/.well-known/oauth-authorization-server": "GET, OPTIONS",
        "/oauth/register": "POST, OPTIONS",
        "/oauth/token": "POST, OPTIONS",
        "/oauth/revoke": "POST, OPTIONS",
        "/": "POST, OPTIONS",
    }

    plain, prefix, digest = generate_prefixed_token("oauth_oat_")
    assert plain.startswith("oauth_oat_")
    assert prefix == plain[:14]
    assert digest == hash_secret(plain)
    verifier = "a" * 43
    challenge = compute_pkce_s256(verifier)
    assert verify_pkce_s256(verifier, challenge) is True
    assert verify_pkce_s256("short", challenge) is False
    assert verify_pkce_s256("b" * 43, challenge) is False


async def test_discovery_metadata_custom_consent_path_and_root_resource() -> None:
    settings = OAuthSettings(
        supported_scopes=_TEST_SCOPES,
        public_base_url="https://api.example/",
        frontend_base_url="https://app.example/",
        consent_path="/custom/consent/",
        resource_path="/mcp/",
        resource_name="Example MCP",
    )
    harness = await _build_harness(oauth_settings=settings)
    try:
        async with harness.client as client:
            for prm_path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
            ):
                resp = await client.get(prm_path)
                assert resp.status_code == 200
                assert resp.json() == {
                    "resource": "https://api.example/mcp",
                    "authorization_servers": ["https://api.example"],
                    "scopes_supported": list(_TEST_SCOPES),
                    "bearer_methods_supported": ["header"],
                    "resource_name": "Example MCP",
                }

            as_resp = await client.get("/.well-known/oauth-authorization-server")
            assert as_resp.status_code == 200
            as_data = as_resp.json()
            assert as_data["issuer"] == "https://api.example"
            assert (
                as_data["authorization_endpoint"]
                == "https://api.example/oauth/authorize"
            )
            assert as_data["token_endpoint"] == "https://api.example/oauth/token"
            assert (
                as_data["registration_endpoint"] == "https://api.example/oauth/register"
            )
            assert as_data["revocation_endpoint"] == "https://api.example/oauth/revoke"
            assert as_data["code_challenge_methods_supported"] == ["S256"]
            assert as_data["authorization_response_iss_parameter_supported"] is True
            assert harness.rate_limit_calls["discovery"] == 3

            reg = await _register_public_client(client)
            auth_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("c" * 48),
                    "code_challenge_method": "S256",
                    "resource": "https://api.example/mcp",
                },
            )
            assert auth_resp.status_code == 302
            assert auth_resp.headers["location"].startswith(
                "https://app.example/custom/consent?request_id="
            )
    finally:
        await harness.engine.dispose()

    root_settings = OAuthSettings(
        supported_scopes=_TEST_SCOPES,
        public_base_url="https://api.example",
        frontend_base_url="https://app.example",
        consent_path="/",
        resource_path="/",
        resource_name="Root MCP",
    )
    root_harness = await _build_harness(oauth_settings=root_settings)
    try:
        prm_routes = [
            r
            for r in root_harness.public_router.routes
            if getattr(r, "path", None) == "/.well-known/oauth-protected-resource"
        ]
        assert len(prm_routes) == 1
        async with root_harness.client as client:
            resp = await client.get("/.well-known/oauth-protected-resource")
            assert resp.status_code == 200
            assert resp.json()["resource"] == "https://api.example"

            reg = await _register_public_client(client)
            auth_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("r" * 48),
                    "code_challenge_method": "S256",
                    "resource": "https://api.example/",
                },
            )
            assert auth_resp.status_code == 302
            assert auth_resp.headers["location"].startswith(
                "https://app.example/?request_id="
            )
    finally:
        await root_harness.engine.dispose()


async def test_public_oauth_cors_defaults_custom_headers_and_no_store() -> None:
    harness = await _build_harness(cors_origins=["https://app.example"])
    try:
        async with harness.client as client:
            inspector_origin = "http://localhost:6274"
            for path, method in (
                ("/.well-known/oauth-protected-resource/mcp", "GET"),
                ("/.well-known/oauth-authorization-server", "GET"),
                ("/oauth/register", "POST"),
                ("/oauth/token", "POST"),
                ("/oauth/revoke", "POST"),
                ("/mcp", "POST"),
            ):
                pre = await client.options(
                    path,
                    headers={
                        "Origin": inspector_origin,
                        "Access-Control-Request-Method": method,
                        "Access-Control-Request-Headers": (
                            "Authorization, Content-Type, MCP-Protocol-Version"
                        ),
                    },
                )
                assert pre.status_code == 204
                assert pre.headers["Access-Control-Allow-Origin"] == "*"
                assert "Access-Control-Allow-Credentials" not in pre.headers

            bad_pre = await client.options(
                "/mcp",
                headers={
                    "Origin": inspector_origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "X-Disallowed-Header",
                },
            )
            assert bad_pre.status_code == 400

            mcp_401 = await client.post("/mcp", headers={"Origin": inspector_origin})
            assert mcp_401.status_code == 401
            assert mcp_401.headers["Access-Control-Allow-Origin"] == "*"
            assert "Access-Control-Allow-Credentials" not in mcp_401.headers
            assert (
                "WWW-Authenticate" in mcp_401.headers["Access-Control-Expose-Headers"]
            )

            api_pre = await client.options(
                "/api/v1/oauth/grants",
                headers={
                    "Origin": inspector_origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Authorization",
                },
            )
            assert api_pre.status_code == 400
            assert api_pre.headers.get("Access-Control-Allow-Origin") != "*"

            bad_auth = await client.get("/oauth/authorize")
            assert bad_auth.status_code == 400
            assert bad_auth.headers["Cache-Control"] == "no-store"
            assert bad_auth.headers["Pragma"] == "no-cache"
    finally:
        await harness.engine.dispose()

    custom_harness = await _build_harness(
        allow_headers=["Authorization", "X-Custom-Client"],
        expose_headers=["X-Custom-Trace"],
    )
    try:
        async with custom_harness.client as client:
            ok_pre = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://tool.example",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization, X-Custom-Client",
                },
            )
            assert ok_pre.status_code == 204
            assert (
                ok_pre.headers["Access-Control-Allow-Headers"]
                == "Authorization, X-Custom-Client"
            )

            rejected_default = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://tool.example",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "MCP-Protocol-Version",
                },
            )
            assert rejected_default.status_code == 400

            actual = await client.post(
                "/mcp", headers={"Origin": "https://tool.example"}
            )
            assert actual.headers["Access-Control-Expose-Headers"] == "X-Custom-Trace"
    finally:
        await custom_harness.engine.dispose()

    # Verify stripping Access-Control-Allow-Credentials and omitting empty expose.
    async def _cred_app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"access-control-allow-credentials", b"true"),
                    (b"access-control-expose-headers", b"X-Leak"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"{}"})

    wrapped = PublicOAuthCorsMiddleware(
        _cred_app,
        allowed_paths={"/mcp": "POST, OPTIONS"},
        expose_headers=[],
    )
    async with AsyncClient(
        transport=ASGITransport(app=wrapped), base_url="http://test"
    ) as client:
        resp = await client.post("/mcp", headers={"Origin": "https://other.example"})
        assert resp.status_code == 200
        assert resp.headers["Access-Control-Allow-Origin"] == "*"
        assert "access-control-allow-credentials" not in resp.headers
        assert "access-control-expose-headers" not in resp.headers


async def test_dcr_validation_unknown_scope_dropping_and_rate_limit() -> None:
    harness = await _build_harness(register_limit=10)
    try:
        async with harness.client as client:
            for bad_uri in (
                "http://example.com/callback",
                "javascript:alert(1)",
                "data:text/html,hi",
                "https://example.com/cb#fragment",
                "https://example.com/*",
                "https://user:pass@example.com/cb",
                "https://example.com/cb\r\nX-Injected: 1",
            ):
                resp = await client.post(
                    "/oauth/register",
                    json={"client_name": "Invalid", "redirect_uris": [bad_uri]},
                )
                assert resp.status_code == 400, bad_uri
                assert resp.json()["error"] == "invalid_redirect_uri"

            bad_grant = await client.post(
                "/oauth/register",
                json={
                    "redirect_uris": ["https://client.example/cb"],
                    "grant_types": ["implicit"],
                },
            )
            assert bad_grant.status_code == 400
            assert bad_grant.json()["error"] == "invalid_client_metadata"

            partial_scope = await client.post(
                "/oauth/register",
                json={
                    "redirect_uris": ["https://client.example/cb"],
                    "scope": "openid profile items:read unknown:scope",
                },
            )
            assert partial_scope.status_code == 201
            assert partial_scope.json()["scope"] == "items:read"

            all_unknown = await client.post(
                "/oauth/register",
                json={
                    "redirect_uris": ["https://client.example/cb"],
                    "scope": "openid profile email",
                },
            )
            assert all_unknown.status_code == 201
            assert all_unknown.json()["scope"] == " ".join(_TEST_SCOPES)
            assert harness.rate_limit_calls["register"] == 10

            throttled = await client.post(
                "/oauth/register",
                json={"redirect_uris": ["https://throttled.example/cb"]},
            )
            assert throttled.status_code == 429
            assert int(throttled.headers["Retry-After"]) >= 1
    finally:
        await harness.engine.dispose()

    harness2 = await _build_harness()
    try:
        async with harness2.client as client:
            ok_pub = await client.post(
                "/oauth/register",
                json={
                    "client_name": "Loopback Client",
                    "redirect_uris": [
                        "http://localhost:6274/oauth/callback",
                        "http://127.0.0.1:8080/cb",
                        "http://[::1]:9000/cb",
                        "https://client.example/cb",
                    ],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert ok_pub.status_code == 201
            pub_data = ok_pub.json()
            assert pub_data["client_id"].startswith("oauth_cid_")
            assert "client_secret" not in pub_data

            ok_conf = await client.post(
                "/oauth/register",
                json={
                    "client_name": "Confidential Client",
                    "redirect_uris": ["https://partner.example/oauth/callback"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            assert ok_conf.status_code == 201
            conf_data = ok_conf.json()
            assert conf_data["client_secret"].startswith("oauth_ocs_")
            assert conf_data["client_secret_expires_at"] == 0
    finally:
        await harness2.engine.dispose()


async def test_full_pkce_flow_downscoping_and_replay_protection() -> None:
    harness = await _build_harness()
    human_headers = {"Authorization": "Bearer test-user-member"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "v" * 64
            flow = await _complete_pkce_grant(
                client,
                human_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier=verifier,
                scope="openid profile email items:read items:write offline_access",
                approved_scopes=["items:read"],
            )
            assert flow["callback_qs"]["iss"] == ["http://test"]
            assert flow["preview"]["redirect_host"] == "client.example"
            assert flow["preview"]["is_dynamic"] is True
            assert flow["preview"]["requested_scopes"] == [
                "items:read",
                "items:write",
            ]

            access_token = flow["tokens"]["access_token"]
            refresh_token = flow["tokens"]["refresh_token"]
            assert access_token.startswith("oauth_oat_")
            assert refresh_token.startswith("oauth_ort_")
            assert flow["tokens"]["token_type"] == "Bearer"
            assert flow["tokens"]["expires_in"] == 3600
            assert flow["tokens"]["scope"] == "items:read"

            ok_resp = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {access_token}"}
            )
            assert ok_resp.status_code == 200
            assert ok_resp.json() == {
                "user_id": "user-member",
                "scopes": ["items:read"],
            }

            refresh_as_bearer = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {refresh_token}"}
            )
            assert refresh_as_bearer.status_code == 401
            assert (
                'error="invalid_token"'
                in refresh_as_bearer.headers["WWW-Authenticate"]
            )

            # Replaying consumed consent ticket returns 410 Gone.
            replay_consent = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=human_headers,
                json={
                    "request_id": flow["request_id"],
                    "decision": "approve",
                    "approved_scopes": ["items:read"],
                },
            )
            assert replay_consent.status_code == 410

            # Replaying authorization code fails AND revokes the issued grant/tokens.
            replay_code = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg["client_id"],
                    "code": flow["code"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "code_verifier": verifier,
                },
            )
            assert replay_code.status_code == 400
            assert replay_code.json()["error"] == "invalid_grant"

            revoked = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {access_token}"}
            )
            assert revoked.status_code == 401
    finally:
        await harness.engine.dispose()


async def test_refresh_rotation_rfc6749_downscope_cross_client_and_reuse() -> None:
    harness = await _build_harness()
    human_headers = {"Authorization": "Bearer test-user-member"}
    try:
        async with harness.client as client:
            reg_a = await _register_public_client(client, name="Client A")
            reg_b = await _register_public_client(client, name="Client B")

            flow = await _complete_pkce_grant(
                client,
                human_headers,
                client_id=reg_a["client_id"],
                redirect_uri=reg_a["redirect_uris"][0],
                scope="items:read items:write",
            )
            rt1 = flow["tokens"]["refresh_token"]
            at1 = flow["tokens"]["access_token"]

            # Client B cannot redeem Client A's refresh token or burn Grant A.
            steal = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg_b["client_id"],
                    "refresh_token": rt1,
                },
            )
            assert steal.status_code == 400
            assert steal.json()["error"] == "invalid_grant"

            # Public empty-secret HTTP Basic auth + scope narrowing.
            pub_basic = base64.b64encode(f"{reg_a['client_id']}:".encode()).decode()
            refreshed = await client.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {pub_basic}"},
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": rt1,
                    "scope": "items:read",
                },
            )
            assert refreshed.status_code == 200
            t2 = refreshed.json()
            assert t2["scope"] == "items:read"
            at2 = t2["access_token"]
            rt2 = t2["refresh_token"]
            assert at2 != at1
            assert rt2 != rt1

            narrowed = await client.post(
                "/mcp", headers={"Authorization": f"Bearer {at2}"}
            )
            assert narrowed.status_code == 200
            assert narrowed.json()["scopes"] == ["items:read"]

            # Scope outside original grant fails with invalid_scope.
            beyond = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg_a["client_id"],
                    "refresh_token": rt2,
                    "scope": "items:read reports:read",
                },
            )
            assert beyond.status_code == 400
            assert beyond.json()["error"] == "invalid_scope"

            # RFC 6749 §6: grant.scopes is preserved so full scope can be restored.
            restored = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": reg_a["client_id"],
                    "refresh_token": rt2,
                    "scope": "items:read items:write",
                },
            )
            assert restored.status_code == 200
            t3 = restored.json()
            assert t3["scope"] == "items:read items:write"
            at3 = t3["access_token"]
            rt3 = t3["refresh_token"]

            # Reusing rotated rt1 revokes the entire grant and newer tokens.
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
                await client.post("/mcp", headers={"Authorization": f"Bearer {at3}"})
            ).status_code == 401
            assert (
                await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": reg_a["client_id"],
                        "refresh_token": rt3,
                    },
                )
            ).status_code == 400
    finally:
        await harness.engine.dispose()


async def test_fail_closed_frontend_redirects_loopback_and_resource_binding() -> None:
    # Default frontend_base_url=None fails closed with 503 on /oauth/authorize.
    unconfigured = await _build_harness(
        oauth_settings=OAuthSettings(supported_scopes=_TEST_SCOPES)
    )
    try:
        async with unconfigured.client as client:
            reg = await _register_public_client(client)
            resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("x" * 50),
                    "code_challenge_method": "S256",
                },
            )
            assert resp.status_code == 503
            assert resp.json()["error"] == "server_error"
    finally:
        await unconfigured.engine.dispose()

    harness = await _build_harness()
    try:
        async with harness.client as client:
            reg = await _register_public_client(
                client, redirect_uris=["http://127.0.0.1/cb"]
            )

            # Unknown client or unregistered redirect URI returns 400 (no redirect).
            for params in (
                {
                    "client_id": "unknown",
                    "redirect_uri": "https://evil.example/cb",
                    "response_type": "code",
                },
                {
                    "client_id": reg["client_id"],
                    "redirect_uri": "https://evil.example/cb",
                    "response_type": "code",
                },
            ):
                bad = await client.get("/oauth/authorize", params=params)
                assert bad.status_code == 400
                assert "location" not in bad.headers

            # PKCE plain rejected via 302 error redirect with iss + state.
            plain_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": "http://127.0.0.1:54321/cb",
                    "response_type": "code",
                    "state": "s1",
                    "code_challenge": "a" * 50,
                    "code_challenge_method": "plain",
                },
            )
            assert plain_resp.status_code == 302
            err_qs = parse_qs(urlsplit(plain_resp.headers["location"]).query)
            assert err_qs["error"] == ["invalid_request"]
            assert err_qs["state"] == ["s1"]
            assert err_qs["iss"] == ["http://test"]

            # Mismatched resource -> 302 invalid_target.
            bad_res = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": "http://127.0.0.1:54321/cb",
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("y" * 50),
                    "code_challenge_method": "S256",
                    "resource": "https://other.example/mcp",
                },
            )
            assert bad_res.status_code == 302
            assert parse_qs(urlsplit(bad_res.headers["location"]).query)["error"] == [
                "invalid_target"
            ]

            # RFC 8252 §7.3 loopback dynamic port + trailing slash resource match.
            ok_loop = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": "http://127.0.0.1:54321/cb",
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("z" * 50),
                    "code_challenge_method": "S256",
                    "resource": "http://test/mcp/",
                },
            )
            assert ok_loop.status_code == 302
            assert ok_loop.headers["location"].startswith(
                "https://app.example/oauth/consent?request_id="
            )
    finally:
        await harness.engine.dispose()


async def test_static_confidential_client_basic_auth_downgrade_and_revoke() -> None:
    harness = await _build_harness()
    owner_headers = {"Authorization": "Bearer test-user-owner"}
    member_headers = {"Authorization": "Bearer test-user-member"}
    try:
        async with harness.client as client:
            created_resp = await client.post(
                "/api/v1/admin/oauth/clients",
                headers=owner_headers,
                json={
                    "client_name": "Partner Server",
                    "redirect_uris": ["https://partner.example/oauth-redirect"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
            )
            assert created_resp.status_code == 201, created_resp.text
            created = created_resp.json()
            cid = created["client_id"]
            csecret = created["client_secret"]
            assert csecret.startswith("oauth_ocs_")
            assert created["is_dynamic"] is False

            # Listing admin clients never leaks client_secret.
            listed = await client.get(
                "/api/v1/admin/oauth/clients", headers=owner_headers
            )
            assert listed.status_code == 200
            assert any(c["client_id"] == cid for c in listed.json())
            assert all("client_secret" not in c for c in listed.json())

            # Non-PKCE authorize is allowed for static confidential clients.
            auth_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": created["redirect_uris"][0],
                    "response_type": "code",
                    "state": "static-st",
                },
            )
            assert auth_resp.status_code == 302
            req_id = parse_qs(urlsplit(auth_resp.headers["location"]).query)[
                "request_id"
            ][0]

            dec = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={
                    "request_id": req_id,
                    "decision": "approve",
                    "approved_scopes": ["items:read", "reports:read"],
                },
            )
            assert dec.status_code == 200
            code = parse_qs(urlsplit(dec.json()["redirect_to"]).query)["code"][0]

            unauth = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": cid,
                    "code": code,
                    "redirect_uri": created["redirect_uris"][0],
                },
            )
            assert unauth.status_code == 401
            assert unauth.json()["error"] == "invalid_client"

            bad_basic = base64.b64encode(f"{cid}:wrong".encode()).decode()
            bad_basic_resp = await client.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {bad_basic}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": created["redirect_uris"][0],
                },
            )
            assert bad_basic_resp.status_code == 401
            assert bad_basic_resp.headers["WWW-Authenticate"].startswith("Basic ")

            # RFC 9700 §2.1.1: reject unexpected code_verifier on non-PKCE code.
            good_basic = base64.b64encode(
                f"{quote_plus(cid)}:{quote_plus(csecret)}".encode()
            ).decode()
            downgrade = await client.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {good_basic}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": created["redirect_uris"][0],
                    "code_verifier": "a" * 64,
                },
            )
            assert downgrade.status_code == 400
            assert downgrade.json()["error"] == "invalid_grant"

            ok_token = await client.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {good_basic}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": created["redirect_uris"][0],
                },
            )
            assert ok_token.status_code == 200
            assert ok_token.headers["Cache-Control"] == "no-store"
            assert ok_token.headers["Pragma"] == "no-cache"
            at = ok_token.json()["access_token"]

            # Cross-client RFC 7009 revoke returns 200 without revoking target token.
            other_pub = await _register_public_client(client, name="Other Client")
            cross_rev = await client.post(
                "/oauth/revoke",
                data={"client_id": other_pub["client_id"], "token": at},
            )
            assert cross_rev.status_code == 200
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at}"})
            ).status_code == 200

            # Unknown token returns 200; owned token returns 200 and revokes access.
            assert (
                await client.post(
                    "/oauth/revoke",
                    headers={"Authorization": f"Basic {good_basic}"},
                    data={"token": "oauth_oat_nonexistent"},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/oauth/revoke",
                    headers={"Authorization": f"Basic {good_basic}"},
                    data={"token": at},
                )
            ).status_code == 200
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {at}"})
            ).status_code == 401

            # Deactivating a client revokes any active grants/tokens issued to it.
            auth2 = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": cid,
                    "redirect_uri": created["redirect_uris"][0],
                    "response_type": "code",
                },
            )
            req2 = parse_qs(urlsplit(auth2.headers["location"]).query)["request_id"][0]
            dec2 = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={
                    "request_id": req2,
                    "decision": "approve",
                    "approved_scopes": ["items:read"],
                },
            )
            code2 = parse_qs(urlsplit(dec2.json()["redirect_to"]).query)["code"][0]
            tok2 = (
                await client.post(
                    "/oauth/token",
                    headers={"Authorization": f"Basic {good_basic}"},
                    data={
                        "grant_type": "authorization_code",
                        "code": code2,
                        "redirect_uri": created["redirect_uris"][0],
                    },
                )
            ).json()["access_token"]

            deact = await client.delete(
                f"/api/v1/admin/oauth/clients/{cid}", headers=owner_headers
            )
            assert deact.status_code == 204
            assert (
                await client.post("/mcp", headers={"Authorization": f"Bearer {tok2}"})
            ).status_code == 401
    finally:
        await harness.engine.dispose()


async def test_consent_deny_grants_idor_cleanup_expiry_state_and_pruning() -> None:
    harness = await _build_harness()
    owner_headers = {"Authorization": "Bearer test-user-owner"}
    member_headers = {"Authorization": "Bearer test-user-member"}
    outsider_headers = {"Authorization": "Bearer test-user-outsider"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)

            # Admin-created client tracks created_by_user_id for SET NULL cleanup check.
            static_client = (
                await client.post(
                    "/api/v1/admin/oauth/clients",
                    headers=member_headers,
                    json={
                        "client_name": "Should Fail",
                        "redirect_uris": ["https://client.example/cb"],
                    },
                )
            )
            assert static_client.status_code == 403

            owner_static = (
                await client.post(
                    "/api/v1/admin/oauth/clients",
                    headers=owner_headers,
                    json={
                        "client_name": "Owner Static",
                        "redirect_uris": ["https://owner-static.example/cb"],
                    },
                )
            ).json()

            # Outsider cannot preview consent (403); member denies -> access_denied.
            auth_deny = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "state": "deny-st",
                    "code_challenge": compute_pkce_s256("d" * 50),
                    "code_challenge_method": "S256",
                },
            )
            deny_req_id = parse_qs(urlsplit(auth_deny.headers["location"]).query)[
                "request_id"
            ][0]
            assert (
                await client.get(
                    "/api/v1/oauth/authorize/preview",
                    params={"request_id": deny_req_id},
                    headers=outsider_headers,
                )
            ).status_code == 403

            deny_resp = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={"request_id": deny_req_id, "decision": "deny"},
            )
            assert deny_resp.status_code == 200
            deny_qs = parse_qs(urlsplit(deny_resp.json()["redirect_to"]).query)
            assert deny_qs["error"] == ["access_denied"]
            assert deny_qs["state"] == ["deny-st"]
            assert deny_qs["iss"] == ["http://test"]

            # Member approves 2 grants; owner gets 404 attempting IDOR grant revoke.
            g1 = await _complete_pkce_grant(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier="g" * 50,
            )
            g2 = await _complete_pkce_grant(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier="h" * 50,
            )
            grants = (
                await client.get("/api/v1/oauth/grants", headers=member_headers)
            ).json()
            assert len(grants) == 2
            assert (
                await client.delete(
                    f"/api/v1/oauth/grants/{grants[0]['id']}", headers=owner_headers
                )
            ).status_code == 404
            assert (
                await client.delete(
                    f"/api/v1/oauth/grants/{grants[0]['id']}", headers=member_headers
                )
            ).status_code == 204

            # revoke_all_user_grants revokes remaining active grant and tokens.
            async with harness.session_factory() as db:
                revoked_count = await revoke_all_user_grants(
                    db, "user-member", models=harness.models
                )
                await db.commit()
            assert revoked_count == 1
            for tok in (g1["tokens"]["access_token"], g2["tokens"]["access_token"]):
                assert (
                    await client.post(
                        "/mcp", headers={"Authorization": f"Bearer {tok}"}
                    )
                ).status_code == 401

            # Expired ticket (410), missing ticket (404), expired code (400),
            # expired access token (401), and non-form Content-Type (400).
            auth_exp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("e" * 50),
                    "code_challenge_method": "S256",
                },
            )
            exp_req_id = parse_qs(urlsplit(auth_exp.headers["location"]).query)[
                "request_id"
            ][0]
            async with harness.session_factory() as db:
                req_row = await db.get(harness.models.auth_request, exp_req_id)
                assert req_row is not None
                req_row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                await db.commit()
            assert (
                await client.get(
                    "/api/v1/oauth/authorize/preview",
                    params={"request_id": exp_req_id},
                    headers=member_headers,
                )
            ).status_code == 410
            assert (
                await client.get(
                    "/api/v1/oauth/authorize/preview",
                    params={"request_id": "missing-id"},
                    headers=member_headers,
                )
            ).status_code == 404

            exp_flow = await _complete_pkce_grant(
                client,
                member_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier="m" * 50,
            )
            auth_c = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "code_challenge": compute_pkce_s256("n" * 50),
                    "code_challenge_method": "S256",
                },
            )
            req_c = parse_qs(urlsplit(auth_c.headers["location"]).query)[
                "request_id"
            ][0]
            dec_c = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=member_headers,
                json={
                    "request_id": req_c,
                    "decision": "approve",
                    "approved_scopes": ["items:read"],
                },
            )
            exp_code = parse_qs(urlsplit(dec_c.json()["redirect_to"]).query)["code"][0]
            async with harness.session_factory() as db:
                code_rows: list[Any] = list(
                    (await db.scalars(select(harness.models.authorization_code))).all()
                )
                for row in code_rows:
                    row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                tok_rows: list[Any] = list(
                    (
                        await db.scalars(
                            select(harness.models.token).where(
                                harness.models.token.token_type == "access"
                            )
                        )
                    ).all()
                )
                for row in tok_rows:
                    row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                await db.commit()

            exp_code_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": reg["client_id"],
                    "code": exp_code,
                    "redirect_uri": reg["redirect_uris"][0],
                    "code_verifier": "n" * 50,
                },
            )
            assert exp_code_resp.status_code == 400
            assert exp_code_resp.json()["error"] == "invalid_grant"

            exp_tok_resp = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {exp_flow['tokens']['access_token']}"
                },
            )
            assert exp_tok_resp.status_code == 401
            assert 'error="invalid_token"' in exp_tok_resp.headers["WWW-Authenticate"]

            bad_ct = await client.post(
                "/oauth/token", json={"grant_type": "authorization_code"}
            )
            assert bad_ct.status_code == 400
            assert bad_ct.json()["error"] == "invalid_request"

            # Stale ticket (>24h expired) pruned, 1500-char state accepted, >4096 400.
            async with harness.session_factory() as db:
                db.add(
                    harness.models.auth_request(
                        id="stale-ticket-id",
                        client_id=reg["client_id"],
                        redirect_uri=reg["redirect_uris"][0],
                        requested_scopes=["items:read"],
                        expires_at=datetime.now(UTC) - timedelta(hours=30),
                        created_at=datetime.now(UTC) - timedelta(hours=31),
                    )
                )
                await db.commit()

            long_ok = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "state": "S" * 1500,
                    "code_challenge": compute_pkce_s256("z" * 48),
                    "code_challenge_method": "S256",
                },
            )
            assert long_ok.status_code == 302
            async with harness.session_factory() as db:
                assert (
                    await db.get(harness.models.auth_request, "stale-ticket-id") is None
                )

            too_long = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "state": "S" * 4097,
                    "code_challenge": compute_pkce_s256("y" * 48),
                    "code_challenge_method": "S256",
                },
            )
            assert too_long.status_code == 400
            assert too_long.json()["error"] == "invalid_request"

            # cleanup_user_oauth_records deletes grants/codes/tokens and nulls creator.
            async with harness.session_factory() as db:
                await cleanup_user_oauth_records(
                    db, "user-member", models=harness.models
                )
                await cleanup_user_oauth_records(
                    db, "user-owner", models=harness.models
                )
                member_row = await db.get(_TestUser, "user-member")
                assert member_row is not None
                await db.delete(member_row)
                await db.commit()

            async with harness.session_factory() as db:
                assert (
                    await db.scalars(
                        select(harness.models.grant).where(
                            harness.models.grant.user_id == "user-member"
                        )
                    )
                ).all() == []
                assert (
                    await db.scalars(
                        select(harness.models.authorization_code).where(
                            harness.models.authorization_code.user_id == "user-member"
                        )
                    )
                ).all() == []
                assert (await db.scalars(select(harness.models.token))).all() == []
                static_row = await db.scalar(
                    select(harness.models.client).where(
                        harness.models.client.client_id == owner_static["client_id"]
                    )
                )
                assert static_row is not None
                assert static_row.created_by_user_id is None
                dyn_row = await db.scalar(
                    select(harness.models.client).where(
                        harness.models.client.client_id == reg["client_id"]
                    )
                )
                assert dyn_row is not None
    finally:
        await harness.engine.dispose()


async def test_create_admin_client_service_validation_returns_422() -> None:
    settings = OAuthSettings(
        supported_scopes=_TEST_SCOPES,
        frontend_base_url="https://app.example",
        resource_name="Example MCP",
    )
    harness = await _build_harness(oauth_settings=settings)
    try:
        async with harness.session_factory() as db:
            service = OAuthService(db, settings, harness.models)

            with pytest.raises(HTTPException) as bad_uri_exc:
                await service.create_admin_client(
                    actor_user_id="user-owner",
                    payload=OAuthAdminClientCreateRequest(
                        client_name="Bad URI Client",
                        redirect_uris=["http://insecure.example/cb"],
                    ),
                )
            assert bad_uri_exc.value.status_code == 422

            with pytest.raises(HTTPException) as bad_scope_exc:
                await service.create_admin_client(
                    actor_user_id="user-owner",
                    payload=OAuthAdminClientCreateRequest(
                        client_name="Bad Scope Client",
                        redirect_uris=["https://partner.example/cb"],
                        scopes=["unknown:scope"],
                    ),
                )
            assert bad_scope_exc.value.status_code == 422

            with pytest.raises(HTTPException) as empty_scope_exc:
                await service.create_admin_client(
                    actor_user_id="user-owner",
                    payload=OAuthAdminClientCreateRequest(
                        client_name="Empty Scope Client",
                        redirect_uris=["https://partner.example/cb"],
                        scopes=[],
                    ),
                )
            assert empty_scope_exc.value.status_code == 422
    finally:
        await harness.engine.dispose()


async def test_async_concurrent_code_redemption_and_refresh_rotation_are_atomic(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "async_oauth_race.db"
    barrier_active = False
    arrived = 0
    release = asyncio.Event()

    async def _barrier_hook() -> None:
        nonlocal arrived
        if not barrier_active:
            return
        arrived += 1
        if arrived >= 2:
            release.set()
        await asyncio.wait_for(release.wait(), timeout=5.0)

    harness = await _build_harness(
        database_url=f"sqlite+aiosqlite:///{db_file}",
        lookup_hook=_barrier_hook,
    )
    human_headers = {"Authorization": "Bearer test-user-member"}
    try:
        async with harness.client as client:
            reg = await _register_public_client(client)
            verifier = "c" * 64
            auth_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": reg["redirect_uris"][0],
                    "response_type": "code",
                    "state": "race-code",
                    "code_challenge": compute_pkce_s256(verifier),
                    "code_challenge_method": "S256",
                    "resource": "http://test/mcp",
                },
            )
            assert auth_resp.status_code == 302
            req_id = parse_qs(urlsplit(auth_resp.headers["location"]).query)[
                "request_id"
            ][0]
            dec = await client.post(
                "/api/v1/oauth/authorize/decision",
                headers=human_headers,
                json={
                    "request_id": req_id,
                    "decision": "approve",
                    "approved_scopes": ["items:read"],
                },
            )
            assert dec.status_code == 200
            code = parse_qs(urlsplit(dec.json()["redirect_to"]).query)["code"][0]

            # Both concurrent requests pass SELECT before racing on UPDATE RETURNING.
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

            statuses = sorted([r1.status_code, r2.status_code])
            assert statuses == [200, 400], (
                r1.status_code,
                r1.text,
                r2.status_code,
                r2.text,
            )
            winner = r1 if r1.status_code == 200 else r2
            loser = r2 if r1.status_code == 200 else r1
            assert loser.json()["error"] == "invalid_grant"

            # Loser's post-rollback replay detection must revoke the winner's grant!
            revoked_check = await client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {winner.json()['access_token']}"},
            )
            assert revoked_check.status_code == 401

            # Concurrent refresh-token rotation: one wins, loser revokes entire grant.
            flow = await _complete_pkce_grant(
                client,
                human_headers,
                client_id=reg["client_id"],
                redirect_uri=reg["redirect_uris"][0],
                verifier="r" * 64,
            )
            rt1 = flow["tokens"]["refresh_token"]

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

            # Winner's rotated access & refresh tokens are immediately revoked!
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
        await harness.engine.dispose()


def test_build_bearer_challenge_formatting_escaping_and_injection_guards() -> None:
    """Verify RFC 9728 / RFC 6750 Bearer WWW-Authenticate challenge formatting."""
    # Bare challenge when origin is None or blank and no other parameters are set.
    assert build_bearer_challenge() == "Bearer"
    assert build_bearer_challenge(origin=None) == "Bearer"
    assert build_bearer_challenge(origin="") == "Bearer"
    assert build_bearer_challenge(origin="   ") == "Bearer"
    assert build_bearer_challenge(origin="/") == "Bearer"
    assert build_bearer_challenge(origin=None, error="", scope="  ") == "Bearer"

    # Error without origin.
    assert (
        build_bearer_challenge(origin=None, error="invalid_token")
        == 'Bearer error="invalid_token"'
    )

    # Default resource_path="/mcp" and trailing-slash normalization.
    assert (
        build_bearer_challenge(origin="https://api.example.com")
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource/mcp"'
    )
    assert (
        build_bearer_challenge(
            origin="https://api.example.com/",
            resource_path="/mcp/",
        )
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource/mcp"'
    )

    # Custom nested resource_path, root "/", and whitespace-padded resource_path.
    assert (
        build_bearer_challenge(
            origin="https://api.example.com",
            resource_path="/v2/custom-mcp/",
        )
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource/v2/custom-mcp"'
    )
    assert (
        build_bearer_challenge(
            origin="https://api.example.com",
            resource_path=" /mcp ",
        )
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource/mcp"'
    )
    assert (
        build_bearer_challenge(
            origin="https://api.example.com",
            resource_path="   ",
        )
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource"'
    )
    assert (
        build_bearer_challenge(
            origin="https://api.example.com",
            resource_path="/",
        )
        == 'Bearer resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource"'
    )

    # All optional parameters included in canonical order.
    full = build_bearer_challenge(
        origin="https://api.example.com/",
        resource_path="/mcp",
        error="insufficient_scope",
        error_description="Write scope required",
        scope="items:write",
    )
    assert full == (
        'Bearer error="insufficient_scope", '
        'error_description="Write scope required", '
        'scope="items:write", '
        'resource_metadata='
        '"https://api.example.com/.well-known/oauth-protected-resource/mcp"'
    )

    # RFC 9110 quoted-string escaping for backslashes and double quotes.
    escaped = build_bearer_challenge(
        origin=None,
        error="invalid_token",
        error_description='Token "abc\\def" rejected',
        scope='read\\"write',
    )
    assert escaped == (
        'Bearer error="invalid_token", '
        'error_description="Token \\"abc\\\\def\\" rejected", '
        'scope="read\\\\\\"write"'
    )

    # Reject CR, LF, NUL, and other ASCII control characters in every parameter.
    bad_inputs = (
        "val\r\nX-Injected: 1",
        "val\rbad",
        "val\nbad",
        "val\x00bad",
        "val\tbad",
        "val\x1fbad",
        "val\x7fbad",
    )
    for bad in bad_inputs:
        with pytest.raises(ValueError, match="origin"):
            build_bearer_challenge(origin=f"https://api.example.com/{bad}")
        with pytest.raises(ValueError, match="resource_path"):
            build_bearer_challenge(origin=None, resource_path=f"/mcp/{bad}")
        with pytest.raises(ValueError, match="error"):
            build_bearer_challenge(error=bad)
        with pytest.raises(ValueError, match="error_description"):
            build_bearer_challenge(error_description=bad)
        with pytest.raises(ValueError, match="scope"):
            build_bearer_challenge(scope=bad)


async def test_oauth_wiring_resource_path_consistency_guard_and_overrides() -> None:
    """Verify runtime guard on OAuthWiring.resource_path vs OAuthSettings."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    _enable_sqlite_foreign_keys(engine)
    async with engine.begin() as conn:
        await conn.run_sync(_TestBase.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def _get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    def _owner_principal() -> OAuthPrincipal:
        return OAuthPrincipal(
            user_id="user-owner",
            is_active=True,
            is_member=True,
            is_admin=True,
        )

    def _noop_limit() -> None:
        return None

    async def _lookup(db: AsyncSession, user_id: str) -> OAuthPrincipal | None:
        return _owner_principal()

    try:
        # 1. Mismatched resource_path raises RuntimeError across all three routers.
        mismatched_settings = OAuthSettings(
            supported_scopes=_TEST_SCOPES,
            frontend_base_url="https://app.example",
            resource_path="/custom-mcp",
            resource_name="Mismatched MCP",
        )

        def _get_mismatched_settings() -> OAuthSettings:
            return mismatched_settings

        mismatch_wiring = OAuthWiring(
            models=_TEST_MODELS,
            get_db=_get_db,
            get_oauth_settings=_get_mismatched_settings,
            require_consent_user=_owner_principal,
            require_admin_user=_owner_principal,
            lookup_principal=_lookup,
            resolve_public_origin=_resolve_origin,
            rate_limit_discovery=_noop_limit,
            rate_limit_register=_noop_limit,
            rate_limit_authorize=_noop_limit,
            rate_limit_token=_noop_limit,
            resource_path="/mcp",
        )
        mismatch_routers = create_oauth_routers(mismatch_wiring)
        mismatch_app = FastAPI()
        mismatch_app.include_router(mismatch_routers.public_router)
        mismatch_app.include_router(mismatch_routers.api_router, prefix="/api/v1")
        mismatch_app.include_router(mismatch_routers.admin_router, prefix="/api/v1")

        expected_msg = (
            "OAuth resource_path mismatch: "
            "OAuthWiring.resource_path='/mcp' != "
            "OAuthSettings.resource_path='/custom-mcp'"
        )
        async with AsyncClient(
            transport=ASGITransport(app=mismatch_app), base_url="http://test"
        ) as client:
            for path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-authorization-server",
                "/api/v1/oauth/grants",
                "/api/v1/admin/oauth/clients",
            ):
                with pytest.raises(RuntimeError, match=re.escape(expected_msg)):
                    await client.get(path)

        # 2. Normalized-equivalent paths ("/mcp/" vs "/mcp") pass & overrides work.
        base_settings = OAuthSettings(
            supported_scopes=_TEST_SCOPES,
            frontend_base_url="https://app.example",
            resource_path="/mcp",
            resource_name="Original MCP",
        )

        def _get_base_settings() -> OAuthSettings:
            return base_settings

        ok_wiring = OAuthWiring(
            models=_TEST_MODELS,
            get_db=_get_db,
            get_oauth_settings=_get_base_settings,
            require_consent_user=_owner_principal,
            require_admin_user=_owner_principal,
            lookup_principal=_lookup,
            resolve_public_origin=_resolve_origin,
            rate_limit_discovery=_noop_limit,
            rate_limit_register=_noop_limit,
            rate_limit_authorize=_noop_limit,
            rate_limit_token=_noop_limit,
            resource_path="/mcp/",
        )
        ok_routers = create_oauth_routers(ok_wiring)
        ok_app = FastAPI()
        ok_app.include_router(ok_routers.public_router)
        ok_app.include_router(ok_routers.api_router, prefix="/api/v1")
        ok_app.include_router(ok_routers.admin_router, prefix="/api/v1")

        async with AsyncClient(
            transport=ASGITransport(app=ok_app), base_url="http://test"
        ) as client:
            resp = await client.get("/.well-known/oauth-protected-resource")
            assert resp.status_code == 200
            assert resp.json()["resource_name"] == "Original MCP"

            # dependency_overrides[wiring.get_oauth_settings] is honored.
            overridden_ok = OAuthSettings(
                supported_scopes=_TEST_SCOPES,
                frontend_base_url="https://app.example",
                resource_path="/mcp/",
                resource_name="Overridden MCP",
            )
            ok_app.dependency_overrides[_get_base_settings] = lambda: overridden_ok
            resp2 = await client.get("/.well-known/oauth-protected-resource")
            assert resp2.status_code == 200
            assert resp2.json()["resource_name"] == "Overridden MCP"

            # Overriding to a mismatched resource_path is still caught by the guard.
            overridden_bad = OAuthSettings(
                supported_scopes=_TEST_SCOPES,
                frontend_base_url="https://app.example",
                resource_path="/other",
                resource_name="Bad Override MCP",
            )
            ok_app.dependency_overrides[_get_base_settings] = lambda: overridden_bad
            with pytest.raises(
                RuntimeError,
                match=re.escape(
                    "OAuth resource_path mismatch: "
                    "OAuthWiring.resource_path='/mcp' != "
                    "OAuthSettings.resource_path='/other'"
                ),
            ):
                await client.get("/.well-known/oauth-protected-resource")
    finally:
        await engine.dispose()


async def test_async_refresh_atomic_failure_branches_only_revoke_on_rotation(
    tmp_path: Path,
) -> None:
    """Verify every async refresh_access_token rotated_id is None branch."""
    db_file = tmp_path / "async_refresh_branches.db"
    mutate_mode: str | None = None
    target_refresh_hash: str | None = None
    harness_ref: list[_Harness] = []

    async def _mutating_hook() -> None:
        if mutate_mode is None or target_refresh_hash is None:
            return
        h = harness_ref[0]
        async with h.session_factory() as other_db:
            row = await other_db.scalar(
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
                await other_db.delete(row)
            await other_db.commit()

    harness = await _build_harness(
        database_url=f"sqlite+aiosqlite:///{db_file}",
        lookup_hook=_mutating_hook,
    )
    harness_ref.append(harness)
    human_headers = {"Authorization": "Bearer test-user-member"}

    try:
        async with harness.client as client:
            reg = await _register_public_client(client)

            async def _issue_pair(seed: str) -> tuple[str, str]:
                flow = await _complete_pkce_grant(
                    client,
                    human_headers,
                    client_id=reg["client_id"],
                    redirect_uri=reg["redirect_uris"][0],
                    verifier=seed * 64,
                )
                return (
                    str(flow["tokens"]["access_token"]),
                    str(flow["tokens"]["refresh_token"]),
                )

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

            # 2. Concurrent revocation -> does NOT falsely trigger reuse revocation.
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
        await harness.engine.dispose()



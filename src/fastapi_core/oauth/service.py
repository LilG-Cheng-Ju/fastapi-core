"""Core OAuth 2.1 authorization server engine (decoupled from host domains)."""

import inspect
import secrets
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import urlsplit

from fastapi import HTTPException, status
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from fastapi_core.oauth._crypto import (
    _PKCE_CHALLENGE_RE as _PKCE_CHALLENGE_RE,
)
from fastapi_core.oauth._crypto import (
    _PKCE_VERIFIER_RE as _PKCE_VERIFIER_RE,
)
from fastapi_core.oauth._crypto import (
    compute_pkce_s256 as compute_pkce_s256,
)
from fastapi_core.oauth._crypto import (
    generate_prefixed_token as generate_prefixed_token,
)
from fastapi_core.oauth._crypto import (
    hash_secret as hash_secret,
)
from fastapi_core.oauth._crypto import (
    verify_pkce_s256 as verify_pkce_s256,
)
from fastapi_core.oauth._sync import (
    _SYNC_SESSION_LOCK_INIT as _SYNC_SESSION_LOCK_INIT,
)
from fastapi_core.oauth._sync import (
    _SYNC_SESSION_LOCK_KEY as _SYNC_SESSION_LOCK_KEY,
)
from fastapi_core.oauth._sync import (
    _get_sync_session_lock as _get_sync_session_lock,
)
from fastapi_core.oauth._sync import (
    _run_sync_db as _run_sync_db,
)
from fastapi_core.oauth._validators import (
    _CONTROL_CHAR_RE as _CONTROL_CHAR_RE,
)
from fastapi_core.oauth._validators import (
    _IGNORED_STANDARD_SCOPES as _IGNORED_STANDARD_SCOPES,
)
from fastapi_core.oauth._validators import (
    _LOOPBACK_HOSTS as _LOOPBACK_HOSTS,
)
from fastapi_core.oauth._validators import (
    _MAX_CLIENT_NAME_LENGTH as _MAX_CLIENT_NAME_LENGTH,
)
from fastapi_core.oauth._validators import (
    _MAX_REDIRECT_URI_LENGTH as _MAX_REDIRECT_URI_LENGTH,
)
from fastapi_core.oauth._validators import (
    _MAX_REDIRECT_URIS as _MAX_REDIRECT_URIS,
)
from fastapi_core.oauth._validators import (
    _MAX_STATE_LENGTH as _MAX_STATE_LENGTH,
)
from fastapi_core.oauth._validators import (
    _SUPPORTED_AUTH_METHODS as _SUPPORTED_AUTH_METHODS,
)
from fastapi_core.oauth._validators import (
    _SUPPORTED_GRANT_TYPES as _SUPPORTED_GRANT_TYPES,
)
from fastapi_core.oauth._validators import (
    _SUPPORTED_RESPONSE_TYPES as _SUPPORTED_RESPONSE_TYPES,
)
from fastapi_core.oauth._validators import (
    OAuthProtocolError as OAuthProtocolError,
)
from fastapi_core.oauth._validators import (
    _normalize_utc as _normalize_utc,
)
from fastapi_core.oauth._validators import (
    append_query_params as append_query_params,
)
from fastapi_core.oauth._validators import (
    parse_basic_auth_header as parse_basic_auth_header,
)
from fastapi_core.oauth._validators import (
    parse_scope_string as parse_scope_string,
)
from fastapi_core.oauth._validators import (
    redirect_uri_matches as redirect_uri_matches,
)
from fastapi_core.oauth._validators import (
    sanitize_client_name as sanitize_client_name,
)
from fastapi_core.oauth._validators import (
    validate_redirect_uri as validate_redirect_uri,
)
from fastapi_core.oauth._validators import (
    validate_redirect_uris as validate_redirect_uris,
)
from fastapi_core.oauth.config import (
    DbSession,
    OAuthPrincipal,
    OAuthSettings,
    PrincipalLookupFn,
)
from fastapi_core.oauth.lifecycle import (
    cleanup_user_oauth_records as cleanup_user_oauth_records,
)
from fastapi_core.oauth.lifecycle import (
    cleanup_user_oauth_records_sync as cleanup_user_oauth_records_sync,
)
from fastapi_core.oauth.lifecycle import (
    revoke_all_user_grants as revoke_all_user_grants,
)
from fastapi_core.oauth.lifecycle import (
    revoke_all_user_grants_sync as revoke_all_user_grants_sync,
)
from fastapi_core.oauth.middleware import _build_resource_uri
from fastapi_core.oauth.models import OAuthModels
from fastapi_core.oauth.schemas import (
    ClientRegistrationResponse,
    OAuthAdminClientCreatedResponse,
    OAuthAdminClientCreateRequest,
    OAuthAdminClientResponse,
    OAuthAuthorizeDecisionRequest,
    OAuthAuthorizeDecisionResponse,
    OAuthAuthorizePreviewResponse,
    OAuthGrantResponse,
    OAuthTokenResponse,
)


class OAuthService:
    """Stateless async service implementing OAuth 2.1 flows and persistence.

    Accepts either an async SQLAlchemy ``AsyncSession`` (awaited directly on the
    event loop) or a synchronous SQLAlchemy ``Session`` (offloaded to the worker
    threadpool under a per-session lock so the event loop is never blocked).
    """

    def __init__(
        self, db: DbSession, settings: OAuthSettings, models: OAuthModels
    ) -> None:
        self.db: DbSession = db
        self.settings = settings
        self.models = models

    # ------------------------------------------------------------------
    # Internal Sync / Async SQLAlchemy Session Helpers
    # ------------------------------------------------------------------

    async def _db_add(self, *instances: Any) -> None:
        if isinstance(self.db, Session):
            db = self.db

            def _add_all() -> None:
                for instance in instances:
                    db.add(instance)

            await _run_sync_db(db, _add_all)
            return
        for instance in instances:
            self.db.add(instance)

    async def _db_get(self, entity: type[Any], ident: Any) -> Any:
        if isinstance(self.db, Session):
            return await _run_sync_db(self.db, self.db.get, entity, ident)
        return await self.db.get(entity, ident)

    async def _db_scalar(self, statement: Any) -> Any:
        if isinstance(self.db, Session):
            return await _run_sync_db(self.db, self.db.scalar, statement)
        return await self.db.scalar(statement)

    async def _db_scalars_all(self, statement: Any) -> list[Any]:
        if isinstance(self.db, Session):
            db = self.db
            return await _run_sync_db(db, lambda: list(db.scalars(statement).all()))
        return list((await self.db.scalars(statement)).all())

    async def _db_execute(self, statement: Any) -> None:
        if isinstance(self.db, Session):
            await _run_sync_db(self.db, self.db.execute, statement)
            return
        await self.db.execute(statement)

    async def _db_execute_first(self, statement: Any) -> Any:
        if isinstance(self.db, Session):
            db = self.db
            return await _run_sync_db(db, lambda: db.execute(statement).first())
        return (await self.db.execute(statement)).first()

    async def _db_execute_all(self, statement: Any) -> list[Any]:
        if isinstance(self.db, Session):
            db = self.db
            return await _run_sync_db(db, lambda: list(db.execute(statement).all()))
        return list((await self.db.execute(statement)).all())

    async def _db_flush(self) -> None:
        if isinstance(self.db, Session):
            await _run_sync_db(self.db, self.db.flush)
            return
        await self.db.flush()

    async def _db_commit(self) -> None:
        if isinstance(self.db, Session):
            db = self.db

            def _commit_without_expiring() -> None:
                prev_expire = db.expire_on_commit
                db.expire_on_commit = False
                try:
                    db.commit()
                finally:
                    db.expire_on_commit = prev_expire

            await _run_sync_db(db, _commit_without_expiring)
            return
        await self.db.commit()

    async def _db_rollback(self) -> None:
        if isinstance(self.db, Session):
            await _run_sync_db(self.db, self.db.rollback)
            return
        await self.db.rollback()

    async def _db_refresh(self, instance: Any) -> None:
        if isinstance(self.db, Session):
            await _run_sync_db(self.db, self.db.refresh, instance)
            return
        await self.db.refresh(instance)

    async def _db_set_attr(self, instance: Any, attr: str, value: Any) -> None:
        if isinstance(self.db, Session):
            await _run_sync_db(self.db, setattr, instance, attr, value)
            return
        setattr(instance, attr, value)

    async def _read_client_meta(self, client: Any) -> tuple[str, list[str]]:
        if isinstance(self.db, Session):
            return await _run_sync_db(
                self.db,
                lambda: (str(client.client_id), list(client.grant_types or [])),
            )
        return str(client.client_id), list(client.grant_types or [])

    async def _resolve_principal(
        self,
        lookup_principal: PrincipalLookupFn,
        user_id: str,
    ) -> OAuthPrincipal | None:
        lookup_fn = cast(
            Callable[
                [DbSession, str],
                OAuthPrincipal | None | Awaitable[OAuthPrincipal | None],
            ],
            lookup_principal,
        )
        if isinstance(self.db, Session):
            result = await _run_sync_db(self.db, lookup_fn, self.db, user_id)
        else:
            result = lookup_fn(self.db, user_id)
        if inspect.isawaitable(result):
            return await result
        return result

    # ------------------------------------------------------------------
    # Dynamic Client Registration (RFC 7591)
    # ------------------------------------------------------------------

    async def register_dynamic_client(
        self, payload: dict[str, Any]
    ) -> ClientRegistrationResponse:
        """Register a dynamic OAuth 2.1 client and return RFC 7591 metadata."""
        if not isinstance(payload, dict):
            raise OAuthProtocolError(
                "invalid_client_metadata", "Registration payload must be a JSON object"
            )

        redirect_uris = validate_redirect_uris(payload.get("redirect_uris"))
        client_name = sanitize_client_name(
            payload.get("client_name"), default="MCP Client"
        )

        raw_auth_method = payload.get("token_endpoint_auth_method", "none")
        if (
            not isinstance(raw_auth_method, str)
            or raw_auth_method not in _SUPPORTED_AUTH_METHODS
        ):
            raise OAuthProtocolError(
                "invalid_client_metadata",
                "Unsupported token_endpoint_auth_method",
            )

        raw_grant_types = payload.get("grant_types")
        if raw_grant_types is None:
            grant_types = ["authorization_code", "refresh_token"]
        else:
            if not isinstance(raw_grant_types, list) or not raw_grant_types:
                raise OAuthProtocolError(
                    "invalid_client_metadata",
                    "grant_types must be a non-empty list",
                )
            grant_types = []
            for gt in raw_grant_types:
                if not isinstance(gt, str) or gt not in _SUPPORTED_GRANT_TYPES:
                    raise OAuthProtocolError(
                        "invalid_client_metadata",
                        f"Unsupported grant_type: {gt}",
                    )
                if gt not in grant_types:
                    grant_types.append(gt)
            if "authorization_code" not in grant_types:
                raise OAuthProtocolError(
                    "invalid_client_metadata",
                    "grant_types must include authorization_code",
                )

        raw_response_types = payload.get("response_types")
        if raw_response_types is None:
            response_types = ["code"]
        else:
            if not isinstance(raw_response_types, list) or not raw_response_types:
                raise OAuthProtocolError(
                    "invalid_client_metadata",
                    "response_types must be a non-empty list",
                )
            response_types = []
            for rt in raw_response_types:
                if not isinstance(rt, str) or rt not in _SUPPORTED_RESPONSE_TYPES:
                    raise OAuthProtocolError(
                        "invalid_client_metadata",
                        f"Unsupported response_type: {rt}",
                    )
                if rt not in response_types:
                    response_types.append(rt)

        raw_scope = payload.get("scope")
        if raw_scope is not None and not isinstance(raw_scope, str):
            raise OAuthProtocolError(
                "invalid_client_metadata", "scope must be a space-separated string"
            )
        # RFC 7591 §2: silently drop unsupported scopes and default to all if none left.
        scopes = parse_scope_string(
            raw_scope,
            allowed_scopes=self.settings.supported_scopes,
            default_if_empty=True,
            drop_unknown=True,
        )

        client_id = f"{self.settings.client_id_prefix}{secrets.token_urlsafe(24)}"
        plaintext_secret: str | None = None
        secret_hash: str | None = None
        if raw_auth_method != "none":
            plaintext_secret, _, secret_hash = generate_prefixed_token(
                self.settings.client_secret_prefix,
                prefix_length=self.settings.token_prefix_length,
            )

        now = datetime.now(UTC)
        client = self.models.client(
            client_id=client_id,
            client_secret_hash=secret_hash,
            client_name=client_name,
            redirect_uris=redirect_uris,
            grant_types=grant_types,
            response_types=response_types,
            token_endpoint_auth_method=raw_auth_method,
            scopes=scopes,
            is_dynamic=True,
            is_active=True,
            created_by_user_id=None,
            created_at=now,
            updated_at=now,
        )
        await self._db_add(client)
        await self._db_commit()

        return ClientRegistrationResponse(
            client_id=client_id,
            client_id_issued_at=int(now.timestamp()),
            client_secret=plaintext_secret,
            client_secret_expires_at=0 if plaintext_secret is not None else None,
            client_name=client_name,
            redirect_uris=list(redirect_uris),
            grant_types=list(grant_types),
            response_types=list(response_types),
            token_endpoint_auth_method=raw_auth_method,
            scope=" ".join(scopes),
        )

    # ------------------------------------------------------------------
    # Authorization Request & Interactive Consent
    # ------------------------------------------------------------------

    async def create_authorization_request(
        self,
        *,
        origin: str,
        client_id: str | None,
        redirect_uri: str | None,
        response_type: str | None,
        scope: str | None,
        state: str | None,
        code_challenge: str | None,
        code_challenge_method: str | None,
        resource: str | None,
    ) -> tuple[Any | None, str | None]:
        """Validate GET /oauth/authorize params.

        Returns (auth_request, None) on success, or (None, error_redirect_url) for
        redirectable OAuth errors after client_id and redirect_uri are verified.
        Raises OAuthProtocolError (400/503) directly when redirect is unsafe.
        """
        if not client_id:
            raise OAuthProtocolError(
                "invalid_request", "Missing client_id parameter"
            )
        client = await self._db_scalar(
            select(self.models.client).where(
                self.models.client.client_id == client_id,
                self.models.client.is_active.is_(True),
            )
        )
        if client is None:
            raise OAuthProtocolError(
                "invalid_client", "Unknown or inactive client_id"
            )
        if not redirect_uri or not redirect_uri_matches(
            redirect_uri, list(client.redirect_uris or [])
        ):
            raise OAuthProtocolError(
                "invalid_redirect_uri", "Invalid or unregistered redirect_uri"
            )

        if state is not None and (
            len(state) > _MAX_STATE_LENGTH or _CONTROL_CHAR_RE.search(state)
        ):
            raise OAuthProtocolError(
                "invalid_request", "Invalid state parameter"
            )

        if not self.settings.frontend_base_url:
            raise OAuthProtocolError(
                "server_error",
                "OAuth consent frontend not configured",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        def _error_redirect(error: str, description: str) -> tuple[None, str]:
            params: dict[str, str] = {
                "error": error,
                "error_description": description,
                "iss": origin,
            }
            if state is not None:
                params["state"] = state
            return None, append_query_params(redirect_uri, params)

        if response_type != "code" or "code" not in (client.response_types or []):
            return _error_redirect(
                "unsupported_response_type",
                "Only response_type=code is supported",
            )

        # PKCE is required for all public and dynamically registered clients.
        is_static_confidential = (
            not client.is_dynamic and client.client_secret_hash is not None
        )
        has_challenge = bool(code_challenge)
        has_method = bool(code_challenge_method)
        if not is_static_confidential:
            if not code_challenge or code_challenge_method != "S256":
                return _error_redirect(
                    "invalid_request",
                    "PKCE with code_challenge_method=S256 is required",
                )
            if not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
                return _error_redirect(
                    "invalid_request",
                    "Malformed PKCE code_challenge",
                )
        elif (has_challenge or has_method) and (
            not has_challenge
            or code_challenge_method != "S256"
            or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge or "")
        ):
            return _error_redirect(
                "invalid_request",
                "PKCE requires code_challenge_method=S256 and a valid code_challenge",
            )

        allowed_client_scopes = [
            s
            for s in (client.scopes or list(self.settings.supported_scopes))
            if s in self.settings.supported_scopes
        ]
        if not allowed_client_scopes:
            allowed_client_scopes = list(self.settings.supported_scopes)

        try:
            requested_scopes = parse_scope_string(
                scope,
                allowed_scopes=allowed_client_scopes,
                default_if_empty=True,
            )
        except OAuthProtocolError as exc:
            return _error_redirect(exc.error, exc.error_description)

        expected_resource = _build_resource_uri(origin, self.settings.resource_path)
        normalized_resource: str | None = None
        if resource is not None and resource.strip():
            normalized_resource = resource.strip().rstrip("/")
            if normalized_resource != expected_resource:
                return _error_redirect(
                    "invalid_target",
                    "Requested resource indicator does not match this MCP resource",
                )

        now = datetime.now(UTC)
        await self._prune_expired_ephemeral_records(now)
        auth_req = self.models.auth_request(
            id=secrets.token_urlsafe(32),
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            state=state,
            requested_scopes=requested_scopes,
            resource=normalized_resource,
            code_challenge=code_challenge if has_challenge else None,
            code_challenge_method="S256" if has_challenge else None,
            expires_at=now + timedelta(seconds=self.settings.auth_request_ttl_seconds),
            consumed_at=None,
            created_at=now,
        )
        await self._db_add(auth_req)
        await self._db_commit()
        return auth_req, None

    async def preview_authorization_request(
        self, request_id: str
    ) -> OAuthAuthorizePreviewResponse:
        """Load an unconsumed, unexpired authorization request for consent UI."""
        auth_req = await self._db_get(self.models.auth_request, request_id)
        if auth_req is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Authorization request not found",
            )
        now = datetime.now(UTC)
        if auth_req.consumed_at is not None:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Authorization request has already been used",
            )
        expires_at = _normalize_utc(auth_req.expires_at)
        if expires_at is None or expires_at <= now:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Authorization request has expired",
            )
        client = await self._db_scalar(
            select(self.models.client).where(
                self.models.client.client_id == auth_req.client_id,
                self.models.client.is_active.is_(True),
            )
        )
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="OAuth client is no longer active",
            )

        redirect_host = urlsplit(auth_req.redirect_uri).netloc
        return OAuthAuthorizePreviewResponse(
            request_id=auth_req.id,
            client_id=client.client_id,
            client_name=client.client_name,
            redirect_uri=auth_req.redirect_uri,
            redirect_host=redirect_host,
            is_dynamic=client.is_dynamic,
            requested_scopes=list(auth_req.requested_scopes or []),
            available_scopes=list(self.settings.supported_scopes),
            resource=auth_req.resource,
            expires_at=expires_at,
        )

    async def decide_authorization_request(
        self,
        *,
        user_id: str,
        origin: str,
        payload: OAuthAuthorizeDecisionRequest,
    ) -> OAuthAuthorizeDecisionResponse:
        """Atomically consume a consent ticket and return the client redirect URL."""
        auth_req = await self._db_get(self.models.auth_request, payload.request_id)
        if auth_req is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Authorization request not found",
            )
        now = datetime.now(UTC)
        if auth_req.consumed_at is not None:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Authorization request has already been used",
            )
        expires_at = _normalize_utc(auth_req.expires_at)
        if expires_at is None or expires_at <= now:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Authorization request has expired",
            )

        client = await self._db_scalar(
            select(self.models.client).where(
                self.models.client.client_id == auth_req.client_id,
                self.models.client.is_active.is_(True),
            )
        )
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="OAuth client is no longer active",
            )

        auth_req_id: str = auth_req.id
        auth_req_client_id: str = auth_req.client_id
        auth_req_redirect_uri: str = auth_req.redirect_uri
        auth_req_state: str | None = auth_req.state
        auth_req_resource: str | None = auth_req.resource
        auth_req_code_challenge: str | None = auth_req.code_challenge
        auth_req_code_challenge_method: str | None = auth_req.code_challenge_method

        approved_scopes: list[str] = []
        if payload.decision == "approve":
            requested_set = set(auth_req.requested_scopes or [])
            supported_set = set(self.settings.supported_scopes)
            seen: set[str] = set()
            for scope_name in payload.approved_scopes:
                if scope_name not in requested_set or scope_name not in supported_set:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Invalid approved scope: {scope_name}",
                    )
                if scope_name not in seen:
                    seen.add(scope_name)
                    approved_scopes.append(scope_name)
            if not approved_scopes:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="At least one scope must be approved",
                )

        # Atomic single-use consumption prevents double-submit races.
        consumed_id = await self._db_scalar(
            update(self.models.auth_request)
            .where(
                self.models.auth_request.id == auth_req_id,
                self.models.auth_request.consumed_at.is_(None),
                self.models.auth_request.expires_at > now,
            )
            .values(consumed_at=now)
            .returning(self.models.auth_request.id)
            .execution_options(synchronize_session=False)
        )
        if consumed_id is None:
            await self._db_rollback()
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Authorization request has already been used or expired",
            )

        if payload.decision == "deny":
            await self._db_commit()
            params: dict[str, str] = {
                "error": "access_denied",
                "error_description": "User denied the authorization request",
                "iss": origin,
            }
            if auth_req_state is not None:
                params["state"] = auth_req_state
            return OAuthAuthorizeDecisionResponse(
                redirect_to=append_query_params(auth_req_redirect_uri, params)
            )

        plaintext_code, _, code_hash = generate_prefixed_token(
            self.settings.code_prefix,
            prefix_length=self.settings.token_prefix_length,
        )
        auth_code = self.models.authorization_code(
            code_hash=code_hash,
            client_id=auth_req_client_id,
            user_id=user_id,
            grant_id=None,
            redirect_uri=auth_req_redirect_uri,
            scopes=approved_scopes,
            resource=auth_req_resource,
            code_challenge=auth_req_code_challenge,
            code_challenge_method=auth_req_code_challenge_method,
            expires_at=now + timedelta(seconds=self.settings.auth_code_ttl_seconds),
            used_at=None,
            created_at=now,
        )
        await self._db_add(auth_code)
        await self._db_commit()

        callback_params: dict[str, str] = {
            "code": plaintext_code,
            "iss": origin,
        }
        if auth_req_state is not None:
            callback_params["state"] = auth_req_state
        return OAuthAuthorizeDecisionResponse(
            redirect_to=append_query_params(auth_req_redirect_uri, callback_params)
        )

    # ------------------------------------------------------------------
    # Client Authentication & Token Lifecycle
    # ------------------------------------------------------------------

    async def authenticate_client(
        self,
        *,
        authorization_header: str | None,
        form_client_id: str | None,
        form_client_secret: str | None,
    ) -> Any:
        """Authenticate client via HTTP Basic, form POST, or public client_id."""
        used_basic = False
        client_id: str | None = None
        client_secret: str | None = None

        if authorization_header and authorization_header.strip():
            used_basic = True
            basic_id, basic_secret = parse_basic_auth_header(authorization_header)
            if form_client_secret is not None:
                raise OAuthProtocolError(
                    "invalid_request",
                    "Multiple client authentication mechanisms are not allowed",
                )
            if form_client_id is not None and form_client_id != basic_id:
                raise OAuthProtocolError(
                    "invalid_request",
                    "Mismatched client_id between Basic header and request body",
                )
            client_id = basic_id
            client_secret = basic_secret
        else:
            client_id = form_client_id
            client_secret = form_client_secret

        auth_error_headers = (
            {"WWW-Authenticate": 'Basic realm="OAuth"'} if used_basic else None
        )
        if not client_id:
            raise OAuthProtocolError(
                "invalid_client",
                "Missing client_id",
                status_code=status.HTTP_401_UNAUTHORIZED,
                headers=auth_error_headers,
            )

        client = await self._db_scalar(
            select(self.models.client).where(
                self.models.client.client_id == client_id,
                self.models.client.is_active.is_(True),
            )
        )
        if client is None:
            raise OAuthProtocolError(
                "invalid_client",
                "Unknown or inactive client",
                status_code=status.HTTP_401_UNAUTHORIZED,
                headers=auth_error_headers,
            )

        is_confidential = (
            client.client_secret_hash is not None
            or client.token_endpoint_auth_method != "none"
        )
        if is_confidential:
            if (
                not client_secret
                or not client.client_secret_hash
                or not secrets.compare_digest(
                    hash_secret(client_secret), client.client_secret_hash
                )
            ):
                raise OAuthProtocolError(
                    "invalid_client",
                    "Invalid client credentials",
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    headers=auth_error_headers,
                )
        elif client_secret is not None and client_secret != "":
            raise OAuthProtocolError(
                "invalid_client",
                "Public client must not send client_secret",
                status_code=status.HTTP_401_UNAUTHORIZED,
                headers=auth_error_headers,
            )

        return client

    async def _prune_expired_ephemeral_records(
        self, now: datetime, *, retention_hours: int = 24
    ) -> None:
        """Lazily prune long-expired consent tickets and auth codes."""
        cutoff = now - timedelta(hours=retention_hours)
        delete_requests = delete(self.models.auth_request).where(
            self.models.auth_request.expires_at < cutoff
        )
        delete_codes = delete(self.models.authorization_code).where(
            self.models.authorization_code.expires_at < cutoff
        )
        if isinstance(self.db, Session):
            db = self.db

            def _sync_prune() -> None:
                db.execute(delete_requests)
                db.execute(delete_codes)

            await _run_sync_db(db, _sync_prune)
            return
        await self.db.execute(delete_requests)
        await self.db.execute(delete_codes)

    async def _revoke_grant_and_tokens(self, grant_id: str, now: datetime) -> None:
        revoke_grant = (
            update(self.models.grant)
            .where(
                self.models.grant.id == grant_id,
                self.models.grant.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        revoke_tokens = (
            update(self.models.token)
            .where(
                self.models.token.grant_id == grant_id,
                self.models.token.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        if isinstance(self.db, Session):
            db = self.db

            def _sync_revoke() -> None:
                db.execute(revoke_grant)
                db.execute(revoke_tokens)

            await _run_sync_db(db, _sync_revoke)
            return
        await self.db.execute(revoke_grant)
        await self.db.execute(revoke_tokens)

    async def _issue_token_pair(
        self,
        *,
        grant: Any,
        now: datetime,
        scopes: list[str] | None = None,
    ) -> OAuthTokenResponse:
        effective_scopes = list(scopes if scopes is not None else (grant.scopes or []))
        access_plain, access_prefix, access_hash = generate_prefixed_token(
            self.settings.access_token_prefix,
            prefix_length=self.settings.token_prefix_length,
        )
        refresh_plain, refresh_prefix, refresh_hash = generate_prefixed_token(
            self.settings.refresh_token_prefix,
            prefix_length=self.settings.token_prefix_length,
        )
        access_row = self.models.token(
            grant_id=grant.id,
            token_type="access",
            token_hash=access_hash,
            token_prefix=access_prefix,
            scopes=effective_scopes,
            expires_at=now + timedelta(seconds=self.settings.access_token_ttl_seconds),
            rotated_at=None,
            revoked_at=None,
            created_at=now,
        )
        refresh_row = self.models.token(
            grant_id=grant.id,
            token_type="refresh",
            token_hash=refresh_hash,
            token_prefix=refresh_prefix,
            scopes=None,
            expires_at=now + timedelta(seconds=self.settings.refresh_token_ttl_seconds),
            rotated_at=None,
            revoked_at=None,
            created_at=now,
        )
        await self._db_add(access_row, refresh_row)
        return OAuthTokenResponse(
            access_token=access_plain,
            token_type="Bearer",
            expires_in=self.settings.access_token_ttl_seconds,
            refresh_token=refresh_plain,
            scope=" ".join(effective_scopes),
        )

    async def exchange_authorization_code(
        self,
        *,
        client: Any,
        origin: str,
        code: str | None,
        redirect_uri: str | None,
        code_verifier: str | None,
        resource: str | None,
        lookup_principal: PrincipalLookupFn,
    ) -> OAuthTokenResponse:
        """Exchange a single-use authorization code for access + refresh tokens."""
        client_id, client_grant_types = await self._read_client_meta(client)
        if "authorization_code" not in client_grant_types:
            raise OAuthProtocolError(
                "unauthorized_client",
                "Client is not authorized for authorization_code grant",
            )
        if not code or not redirect_uri:
            raise OAuthProtocolError(
                "invalid_request",
                "code and redirect_uri are required",
            )

        code_row = await self._db_scalar(
            select(self.models.authorization_code).where(
                self.models.authorization_code.code_hash == hash_secret(code)
            )
        )
        if code_row is None or code_row.client_id != client_id:
            raise OAuthProtocolError(
                "invalid_grant", "Invalid authorization code"
            )

        code_row_id: str = code_row.id
        code_row_user_id: str = code_row.user_id
        code_row_scopes = list(code_row.scopes or [])
        code_row_grant_id: str | None = code_row.grant_id

        now = datetime.now(UTC)
        if code_row.used_at is not None:
            # RFC 6749 §4.1.2 / OAuth 2.1: revoke the grant issued on code replay.
            if code_row_grant_id is not None:
                await self._revoke_grant_and_tokens(code_row_grant_id, now)
                await self._db_commit()
            raise OAuthProtocolError(
                "invalid_grant", "Authorization code has already been used"
            )

        expires_at = _normalize_utc(code_row.expires_at)
        if expires_at is None or expires_at <= now:
            raise OAuthProtocolError(
                "invalid_grant", "Authorization code has expired"
            )

        if redirect_uri != code_row.redirect_uri:
            raise OAuthProtocolError(
                "invalid_grant", "redirect_uri mismatch"
            )

        # RFC 9700 §2.1.1: prevent PKCE downgrade/injection attacks.
        if code_row.code_challenge is None:
            if code_verifier is not None and code_verifier != "":
                raise OAuthProtocolError(
                    "invalid_grant",
                    "Unexpected code_verifier for non-PKCE authorization code",
                )
        else:
            if not code_verifier or code_row.code_challenge_method != "S256":
                raise OAuthProtocolError(
                    "invalid_grant", "Missing or invalid PKCE code_verifier"
                )
            if not verify_pkce_s256(code_verifier, code_row.code_challenge):
                raise OAuthProtocolError(
                    "invalid_grant", "PKCE verification failed"
                )

        expected_resource = _build_resource_uri(origin, self.settings.resource_path)
        bound_resource = code_row.resource
        if resource is not None and resource.strip():
            normalized_res = resource.strip().rstrip("/")
            if normalized_res != expected_resource:
                raise OAuthProtocolError(
                    "invalid_target",
                    "Requested resource indicator does not match this MCP resource",
                )
            if bound_resource is not None and normalized_res != bound_resource:
                raise OAuthProtocolError(
                    "invalid_target",
                    "Requested resource indicator does not match authorization request",
                )
            bound_resource = normalized_res

        principal = await self._resolve_principal(lookup_principal, code_row_user_id)
        if principal is None or not principal.is_active or not principal.is_member:
            raise OAuthProtocolError(
                "invalid_grant", "Authorizing user account is inactive or unauthorized"
            )

        # Atomic single-use update guards against concurrent code redemption races.
        consumed_id = await self._db_scalar(
            update(self.models.authorization_code)
            .where(
                self.models.authorization_code.id == code_row_id,
                self.models.authorization_code.used_at.is_(None),
                self.models.authorization_code.expires_at > now,
            )
            .values(used_at=now)
            .returning(self.models.authorization_code.id)
            .execution_options(synchronize_session=False)
        )
        if consumed_id is None:
            await self._db_rollback()
            fresh = await self._db_get(self.models.authorization_code, code_row_id)
            if fresh is not None and fresh.grant_id is not None:
                await self._revoke_grant_and_tokens(fresh.grant_id, now)
                await self._db_commit()
            raise OAuthProtocolError(
                "invalid_grant", "Authorization code has already been used"
            )

        grant = self.models.grant(
            user_id=code_row_user_id,
            client_id=client_id,
            scopes=code_row_scopes,
            resource=bound_resource,
            last_used_at=now,
            revoked_at=None,
            created_at=now,
        )
        await self._db_add(grant)
        await self._db_flush()

        await self._db_execute(
            update(self.models.authorization_code)
            .where(self.models.authorization_code.id == code_row_id)
            .values(grant_id=grant.id)
            .execution_options(synchronize_session=False)
        )
        response = await self._issue_token_pair(grant=grant, now=now)
        await self._db_commit()
        return response

    async def refresh_access_token(
        self,
        *,
        client: Any,
        origin: str,
        refresh_token: str | None,
        scope: str | None,
        resource: str | None,
        lookup_principal: PrincipalLookupFn,
    ) -> OAuthTokenResponse:
        """Rotate a refresh token atomically with full-grant reuse detection."""
        client_id, client_grant_types = await self._read_client_meta(client)
        if "refresh_token" not in client_grant_types:
            raise OAuthProtocolError(
                "unauthorized_client",
                "Client is not authorized for refresh_token grant",
            )
        if not refresh_token:
            raise OAuthProtocolError(
                "invalid_request", "refresh_token is required"
            )

        token_row = await self._db_scalar(
            select(self.models.token).where(
                self.models.token.token_hash == hash_secret(refresh_token),
                self.models.token.token_type == "refresh",
            )
        )
        if token_row is None:
            raise OAuthProtocolError("invalid_grant", "Invalid refresh token")

        token_row_id: str = token_row.id
        grant = await self._db_get(self.models.grant, token_row.grant_id)
        # Verify owning client BEFORE touching rotation or revocation state!
        if grant is None or grant.client_id != client_id:
            raise OAuthProtocolError("invalid_grant", "Invalid refresh token")

        grant_id: str = grant.id
        grant_user_id: str = grant.user_id

        now = datetime.now(UTC)
        if token_row.rotated_at is not None:
            # Refresh token reuse detected -> revoke entire grant and all tokens.
            await self._revoke_grant_and_tokens(grant_id, now)
            await self._db_commit()
            raise OAuthProtocolError(
                "invalid_grant",
                "Refresh token reuse detected; authorization grant revoked",
            )

        if token_row.revoked_at is not None or grant.revoked_at is not None:
            raise OAuthProtocolError(
                "invalid_grant", "Refresh token has been revoked"
            )
        expires_at = _normalize_utc(token_row.expires_at)
        if expires_at is None or expires_at <= now:
            raise OAuthProtocolError(
                "invalid_grant", "Refresh token has expired"
            )

        expected_resource = _build_resource_uri(origin, self.settings.resource_path)
        if resource is not None and resource.strip():
            normalized_res = resource.strip().rstrip("/")
            if normalized_res != expected_resource:
                raise OAuthProtocolError(
                    "invalid_target",
                    "Requested resource indicator does not match this MCP resource",
                )
            if grant.resource is not None and normalized_res != grant.resource:
                raise OAuthProtocolError(
                    "invalid_target",
                    "Requested resource indicator does not match grant resource",
                )

        grant_scopes = list(grant.scopes or [])
        if scope is not None and scope.strip():
            effective_scopes = parse_scope_string(
                scope,
                allowed_scopes=grant_scopes,
                default_if_empty=False,
            )
            if not effective_scopes:
                effective_scopes = grant_scopes
        else:
            effective_scopes = grant_scopes

        principal = await self._resolve_principal(lookup_principal, grant_user_id)
        if principal is None or not principal.is_active or not principal.is_member:
            raise OAuthProtocolError(
                "invalid_grant", "User account is inactive or unauthorized"
            )

        # Atomic single-use rotation prevents concurrent refresh races.
        rotated_id = await self._db_scalar(
            update(self.models.token)
            .where(
                self.models.token.id == token_row_id,
                self.models.token.rotated_at.is_(None),
                self.models.token.revoked_at.is_(None),
                self.models.token.expires_at > now,
            )
            .values(rotated_at=now)
            .returning(self.models.token.id)
            .execution_options(synchronize_session=False)
        )
        if rotated_id is None:
            await self._db_rollback()
            fresh = await self._db_get(self.models.token, token_row_id)
            if fresh is not None and fresh.rotated_at is not None:
                await self._revoke_grant_and_tokens(grant_id, now)
                await self._db_commit()
                raise OAuthProtocolError(
                    "invalid_grant",
                    "Refresh token reuse detected; authorization grant revoked",
                )
            if fresh is not None and fresh.revoked_at is not None:
                raise OAuthProtocolError(
                    "invalid_grant", "Refresh token has been revoked"
                )
            if fresh is not None:
                fresh_expires_at = _normalize_utc(fresh.expires_at)
                if fresh_expires_at is None or fresh_expires_at <= now:
                    raise OAuthProtocolError(
                        "invalid_grant", "Refresh token has expired"
                    )
            raise OAuthProtocolError("invalid_grant", "Invalid refresh token")

        await self._db_set_attr(grant, "last_used_at", now)
        response = await self._issue_token_pair(
            grant=grant, now=now, scopes=effective_scopes
        )
        await self._db_commit()
        return response

    async def revoke_token(
        self,
        *,
        client: Any,
        token: str | None,
    ) -> None:
        """RFC 7009 token revocation scoped strictly to the authenticated client."""
        if not token:
            raise OAuthProtocolError(
                "invalid_request", "Missing token parameter"
            )
        client_id, _ = await self._read_client_meta(client)
        token_row = await self._db_scalar(
            select(self.models.token).where(
                self.models.token.token_hash == hash_secret(token)
            )
        )
        if token_row is None:
            return
        grant = await self._db_get(self.models.grant, token_row.grant_id)
        if grant is None or grant.client_id != client_id:
            return
        await self._revoke_grant_and_tokens(grant.id, datetime.now(UTC))
        await self._db_commit()

    # ------------------------------------------------------------------
    # Bearer Access Token Verification
    # ------------------------------------------------------------------

    async def verify_access_token(
        self, raw_token: str
    ) -> tuple[str, frozenset[str]]:
        """Validate an OAuth 2.1 access token and return (user_id, scopes).

        Raises HTTPException(401) for unknown, non-access, revoked, expired, or
        inactive-client tokens. Host app is responsible for checking user active
        status and RBAC membership.
        """
        row = await self._db_execute_first(
            select(self.models.token, self.models.grant, self.models.client)
            .join(
                self.models.grant,
                self.models.token.grant_id == self.models.grant.id,
            )
            .join(
                self.models.client,
                self.models.grant.client_id == self.models.client.client_id,
            )
            .where(
                self.models.token.token_hash == hash_secret(raw_token),
                self.models.token.token_type == "access",
            )
        )
        now = datetime.now(UTC)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked OAuth access token",
            )
        token_row, grant, client = cast(tuple[Any, Any, Any], row)
        if token_row.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked OAuth access token",
            )
        expires_at = _normalize_utc(token_row.expires_at)
        if expires_at is None or expires_at <= now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OAuth access token has expired",
            )
        if grant.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OAuth authorization grant has been revoked",
            )
        if not client.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OAuth client is inactive",
            )

        # Snapshot fields before optional commit so expire_on_commit=True never
        # triggers a lazy SELECT on the event loop thread.
        user_id: str = grant.user_id
        effective_scopes = frozenset(
            token_row.scopes if token_row.scopes is not None else (grant.scopes or [])
        )

        # Throttle grant.last_used_at writes to avoid write amplification on MCP reads.
        last_used = _normalize_utc(grant.last_used_at)
        if (
            last_used is None
            or (now - last_used).total_seconds()
            >= self.settings.last_used_min_interval_seconds
        ):
            await self._db_set_attr(grant, "last_used_at", now)
            await self._db_commit()

        return user_id, effective_scopes

    # ------------------------------------------------------------------
    # User Grant Management
    # ------------------------------------------------------------------

    async def list_user_grants(self, user_id: str) -> list[OAuthGrantResponse]:
        """List all OAuth grants belonging to a user, newest first."""
        stmt = (
            select(
                self.models.grant,
                self.models.client.client_name,
                self.models.client.is_dynamic,
            )
            .join(
                self.models.client,
                self.models.grant.client_id == self.models.client.client_id,
            )
            .where(self.models.grant.user_id == user_id)
            .order_by(self.models.grant.created_at.desc())
        )
        rows = await self._db_execute_all(stmt)
        results: list[OAuthGrantResponse] = []
        for raw_grant, client_name, is_dynamic in rows:
            grant = cast(Any, raw_grant)
            results.append(
                OAuthGrantResponse(
                    id=grant.id,
                    client_id=grant.client_id,
                    client_name=cast(str, client_name),
                    is_dynamic=cast(bool, is_dynamic),
                    scopes=list(grant.scopes or []),
                    last_used_at=grant.last_used_at,
                    revoked_at=grant.revoked_at,
                    created_at=grant.created_at,
                )
            )
        return results

    async def revoke_user_grant(self, *, user_id: str, grant_id: str) -> None:
        """Revoke a user-owned grant and all its tokens (404 if not owned)."""
        grant = await self._db_scalar(
            select(self.models.grant).where(
                self.models.grant.id == grant_id,
                self.models.grant.user_id == user_id,
            )
        )
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="OAuth grant not found",
            )
        await self._revoke_grant_and_tokens(grant.id, datetime.now(UTC))
        await self._db_commit()

    # ------------------------------------------------------------------
    # Admin Static Client Management & User Governance Hooks
    # ------------------------------------------------------------------

    async def list_admin_clients(self) -> list[OAuthAdminClientResponse]:
        """List all registered OAuth clients (static and dynamic), newest first."""
        clients = await self._db_scalars_all(
            select(self.models.client).order_by(self.models.client.created_at.desc())
        )
        return [OAuthAdminClientResponse.model_validate(c) for c in clients]

    async def create_admin_client(
        self,
        *,
        actor_user_id: str,
        payload: OAuthAdminClientCreateRequest,
    ) -> OAuthAdminClientCreatedResponse:
        """Provision a static confidential or public OAuth client."""
        try:
            client_name = sanitize_client_name(payload.client_name)
            redirect_uris = validate_redirect_uris(payload.redirect_uris)
        except OAuthProtocolError as exc:
            raise HTTPException(
                status_code=422,
                detail=exc.error_description,
            ) from exc

        supported_set = set(self.settings.supported_scopes)
        if payload.scopes is None:
            scopes = list(self.settings.supported_scopes)
        else:
            scopes = []
            seen: set[str] = set()
            for sc in payload.scopes:
                if sc not in supported_set:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Unsupported scope: {sc}",
                    )
                if sc not in seen:
                    seen.add(sc)
                    scopes.append(sc)
            if not scopes:
                raise HTTPException(
                    status_code=422,
                    detail="scopes must contain at least one valid scope",
                )

        client_id = f"{self.settings.client_id_prefix}{secrets.token_urlsafe(24)}"
        plaintext_secret: str | None = None
        secret_hash: str | None = None
        if payload.token_endpoint_auth_method != "none":
            plaintext_secret, _, secret_hash = generate_prefixed_token(
                self.settings.client_secret_prefix,
                prefix_length=self.settings.token_prefix_length,
            )

        now = datetime.now(UTC)
        client = self.models.client(
            client_id=client_id,
            client_secret_hash=secret_hash,
            client_name=client_name,
            redirect_uris=redirect_uris,
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method=payload.token_endpoint_auth_method,
            scopes=scopes,
            is_dynamic=False,
            is_active=True,
            created_by_user_id=actor_user_id,
            created_at=now,
            updated_at=now,
        )
        await self._db_add(client)
        await self._db_commit()
        await self._db_refresh(client)

        return OAuthAdminClientCreatedResponse.model_validate(client).model_copy(
            update={"client_secret": plaintext_secret}
        )

    async def deactivate_admin_client(self, client_id: str) -> None:
        """Deactivate a registered OAuth client and revoke all its grants and tokens."""
        client = await self._db_scalar(
            select(self.models.client).where(
                self.models.client.client_id == client_id
            )
        )
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="OAuth client not found",
            )
        now = datetime.now(UTC)
        target_client_id: str = client.client_id
        grant_ids_subq = select(self.models.grant.id).where(
            self.models.grant.client_id == target_client_id
        )
        revoke_grants = (
            update(self.models.grant)
            .where(
                self.models.grant.client_id == target_client_id,
                self.models.grant.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        revoke_tokens = (
            update(self.models.token)
            .where(
                self.models.token.grant_id.in_(grant_ids_subq),
                self.models.token.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        if isinstance(self.db, Session):
            db = self.db

            def _sync_deactivate() -> None:
                client.is_active = False
                db.execute(revoke_grants)
                db.execute(revoke_tokens)
                prev_expire = db.expire_on_commit
                db.expire_on_commit = False
                try:
                    db.commit()
                finally:
                    db.expire_on_commit = prev_expire

            await _run_sync_db(db, _sync_deactivate)
            return

        client.is_active = False
        await self.db.execute(revoke_grants)
        await self.db.execute(revoke_tokens)
        await self.db.commit()

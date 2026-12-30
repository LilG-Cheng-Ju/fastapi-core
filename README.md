# fastapi-core

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/LilG-Cheng-Ju/fastapi-core/actions/workflows/ci.yml/badge.svg)](https://github.com/LilG-Cheng-Ju/fastapi-core/actions/workflows/ci.yml)

Reusable, framework-native FastAPI core library for production APIs and MCP servers — built with native `Depends` factories, pure ASGI middleware, and `APIRouter` factories (zero custom route decorators).

## Features

| Subpackage | What it provides |
|---|---|
| `fastapi_core.oauth` | Self-contained MCP OAuth 2.1 Authorization Server (RFC 9728, 8414, 7591 DCR, 7636 PKCE `S256` mandatory for public/DCR clients, 8252 §7.3 loopback ports, 8707 `resource`, 9207 `iss`, 9700 §2.1.1 downgrade rejection, 7009 client-scoped revocation) with dynamic SQLAlchemy 2.0 ORM models (sync `Session` + async `AsyncSession`, configurable `user_id_length`), RFC 9728 `WWW-Authenticate` `build_bearer_challenge` helper, runtime `resource_path` consistency guard, and scoped non-credentialed CORS middleware. |
| `fastapi_core.security` | Strict SSRF URL/IP validation (`ssrf`), bounded in-memory sliding-window rate limiting with trusted-proxy XFF extraction (`ratelimit`), pure ASGI edge security headers (including optional `Permissions-Policy` and validated `extra_headers`), `X-Request-ID` correlation, and masked `500` responses (`headers`), plus HTTP origin validation and fail-closed public origin resolution (`origin`). |
| `fastapi_core.resilience` | Thread-safe monotonic-clock `CircuitBreaker` with `reset()`, single half-open probe, and conflict-checked registry (`circuit_breaker`), plus event-loop-aware shared `httpx.AsyncClient` (`trust_env=False`) and `request_with_resilience` supporting exponential backoff, jitter, and bounded `429 Retry-After` (`http`). |
| `fastapi_core.observability` | Request-correlated Cloud Logging JSON / dev logging with opt-in secret redaction across messages and tracebacks (`logging`) and timeout-bounded `/healthz` + `/readyz` probe router factory supporting both sync `Session` and async `AsyncSession` (`health`). |
| `fastapi_core.openapi` | Zero-MCP OpenAPI schema pruning (`prune_openapi_schema`, `build_pruned_openapi_schema`, `prune_unreferenced_schemas`) with boundary-aware prefix filters, `operationId` shortening/deduplication (`<= 64` chars), `HTTPBearer` security injection, and cycle-safe `$ref` cleanup (`prune`). |

## Installation

Install directly from Git with [`uv`](https://docs.astral.sh/uv/):

```bash
uv add "fastapi-core @ git+https://github.com/LilG-Cheng-Ju/fastapi-core.git@v0.3.0"
```

Prebuilt wheel (`.whl`) and source distribution (`.tar.gz`) artifacts are also published on [GitHub Releases](https://github.com/LilG-Cheng-Ju/fastapi-core/releases) for every `v*` tag and can be installed directly by artifact URL.

## Quickstart

### App Wiring (Logging, Middleware, Health & OAuth 2.1)

```python
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from fastapi_core.oauth import (
    OAuthSettings,
    OAuthWiring,
    PublicOAuthCorsMiddleware,
    create_oauth_models,
    create_oauth_routers,
)
from fastapi_core.observability.health import create_health_router
from fastapi_core.observability.logging import configure_logging
from fastapi_core.resilience.http import close_shared_http_client
from fastapi_core.security.headers import install_edge_middleware
from fastapi_core.security.ratelimit import RateLimitConfig, rate_limit_by_ip

# 1. Define models once on your host DeclarativeBase (see Alembic guide below).
oauth_models = create_oauth_models(Base, user_fk="users.id")

IS_DEV = False
configure_logging(is_dev=IS_DEV)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    yield
    await close_shared_http_client()


def get_oauth_settings() -> OAuthSettings:
    return OAuthSettings(
        supported_scopes=("read", "write"),
        frontend_base_url="https://app.example.com",  # None fails closed (503)
        consent_path="/oauth/consent",
        public_base_url="https://api.example.com",
        resource_path="/mcp",
        resource_name="Example MCP",
        client_id_prefix="app_cid_",
    )


def get_rate_limit_config() -> RateLimitConfig:
    return RateLimitConfig(enabled=True, limit=60, window_sec=60.0, trusted_proxy_hops=1)


def resolve_public_origin(_request: Request, settings: OAuthSettings) -> str:
    return (settings.public_base_url or "https://api.example.com").rstrip("/")


oauth_routers = create_oauth_routers(
    OAuthWiring(
        models=oauth_models,
        get_db=get_db,
        get_oauth_settings=get_oauth_settings,
        require_consent_user=require_consent_user,  # returns OAuthPrincipal
        require_admin_user=require_admin_user,      # returns OAuthPrincipal
        lookup_principal=lookup_principal,          # async (db, user_id) -> OAuthPrincipal | None
        resolve_public_origin=resolve_public_origin,
        rate_limit_discovery=rate_limit_by_ip("oauth_discovery", config_dependency=get_rate_limit_config),
        rate_limit_register=rate_limit_by_ip("oauth_register", limit=10, trusted_proxy_hops=1),
        rate_limit_authorize=rate_limit_by_ip("oauth_authorize", limit=30, trusted_proxy_hops=1),
        rate_limit_token=rate_limit_by_ip("oauth_token", limit=30, trusted_proxy_hops=1),
        resource_path="/mcp",
    )
)

app = FastAPI(title="example-api", lifespan=lifespan)

# Mount routers
app.include_router(
    create_health_router(
        service_name="example-api",
        get_db=get_db,
        get_dev_env=(lambda: "development") if IS_DEV else None,
    )
)
app.include_router(oauth_routers.public_router)
app.include_router(oauth_routers.api_router, prefix="/api/v1")
app.include_router(oauth_routers.admin_router, prefix="/api/v1")

# Middleware order (Starlette wraps last-added outermost):
# EdgeSecurityMiddleware -> CORSMiddleware -> PublicOAuthCorsMiddleware (outermost)
# Trade-off: OPTIONS preflights handled by PublicOAuthCorsMiddleware return before
# EdgeSecurityMiddleware, so those preflight responses omit X-Request-ID/edge headers.
install_edge_middleware(app, is_dev=IS_DEV)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)
app.add_middleware(
    PublicOAuthCorsMiddleware,
    allowed_paths=oauth_routers.public_cors_paths,
)
```

### Sync SQLAlchemy Quickstart

Host applications using synchronous SQLAlchemy 2.0 (`Session` / `sessionmaker`) work out of the box without blocking the asyncio event loop. `OAuthService` offloads sync database work to the worker threadpool under a per-session lock (keeping one `Session` per request), and `create_health_router` runs bounded single-flight sync probes on an isolated engine connection. Because sync `Session` operations are offloaded to worker threads, SQLite requires `connect_args={"check_same_thread": False}` (server-based drivers such as PostgreSQL do not need this flag).

```python
from collections.abc import Generator

from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from fastapi_core.oauth import (
    OAuthPrincipal,
    OAuthWiring,
    cleanup_user_oauth_records_sync,
    create_oauth_models,
    create_oauth_routers,
    revoke_all_user_grants_sync,
)
from fastapi_core.observability.health import create_health_router
from fastapi_core.security.headers import install_edge_middleware
from fastapi_core.security.ratelimit import rate_limit_by_ip

# 1. Bind OAuth tables to a host user table with external provider UIDs (e.g. 128 chars).
oauth_models = create_oauth_models(Base, user_fk="users.uid", user_id_length=128)

# SQLite requires check_same_thread=False because OAuthService and create_health_router
# offload sync Session operations to worker threads (not needed for PostgreSQL).
engine = create_engine(
    "sqlite:///./example.db",
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def lookup_principal(db: Session, user_id: str) -> OAuthPrincipal | None:
    user = db.get(User, user_id)
    if user is None:
        return None
    return OAuthPrincipal(
        user_id=user.uid,
        is_active=user.is_active,
        is_member=user.is_member,
        is_admin=user.is_admin,
    )


# 2. Pure-sync user lifecycle helpers for transactional sync services / `def` routes.
def disable_or_delete_user(db: Session, user_id: str, *, delete_account: bool) -> None:
    revoke_all_user_grants_sync(db, user_id, models=oauth_models)
    if delete_account:
        cleanup_user_oauth_records_sync(db, user_id, models=oauth_models)
        # ... delete host user row in the same transaction ...
    db.commit()


# 3. Wire OAuth routers, sync /readyz probe, and custom edge headers.
oauth_routers = create_oauth_routers(
    OAuthWiring(
        models=oauth_models,
        get_db=get_db,
        get_oauth_settings=get_oauth_settings,
        require_consent_user=require_consent_user,
        require_admin_user=require_admin_user,
        lookup_principal=lookup_principal,  # sync (db, user_id) -> OAuthPrincipal | None
        resolve_public_origin=resolve_public_origin,
        rate_limit_discovery=rate_limit_by_ip("oauth_discovery", limit=60),
        rate_limit_register=rate_limit_by_ip("oauth_register", limit=10),
        rate_limit_authorize=rate_limit_by_ip("oauth_authorize", limit=30),
        rate_limit_token=rate_limit_by_ip("oauth_token", limit=30),
        resource_path="/mcp",
    )
)

app = FastAPI(title="example-api")
app.include_router(create_health_router(service_name="example-api", get_db=get_db))
app.include_router(oauth_routers.public_router)
app.include_router(oauth_routers.api_router, prefix="/api/v1")
app.include_router(oauth_routers.admin_router, prefix="/api/v1")

install_edge_middleware(
    app,
    is_dev=False,
    permissions_policy="geolocation=(), microphone=(), camera=()",
    extra_headers=(("Cross-Origin-Opener-Policy", "same-origin"),),
)
```

### SSRF Guard, Keyed Rate Limiting & Resilient HTTP

```python
from fastapi import APIRouter, Depends

from fastapi_core.resilience.http import request_with_resilience
from fastapi_core.security.ratelimit import rate_limit_by_key
from fastapi_core.security.ssrf import ensure_public_url

router = APIRouter()


def current_api_key() -> str | None:
    return "client-key-123"


@router.get(
    "/api/v1/proxy/status",
    dependencies=[Depends(rate_limit_by_key(current_api_key, limit=20, window_sec=60.0))],
)
async def fetch_remote_status(target_url: str) -> dict[str, int]:
    safe_url = await ensure_public_url(target_url, allowed_schemes=frozenset({"https"}))
    # Idempotent methods (GET/HEAD/OPTIONS/PUT/DELETE) retry on 429/502/503/504 and
    # transport/timeout errors; POST/PATCH only retry on pre-send connect/pool errors
    # unless retry_non_idempotent=True. Supports exponential backoff, jitter, and
    # bounded numeric 429 Retry-After headers.
    response = await request_with_resilience(
        "remote-api",
        "GET",
        safe_url,
        max_attempts=3,
        backoff_sec=0.2,
        backoff_factor=2.0,
        max_backoff_sec=2.0,
        jitter_sec=0.1,
    )
    return {"status_code": response.status_code}
```

### Secret-Redacted Logging, Origin Helpers, RFC 9728 Challenges & OpenAPI Pruning

```python
from fastapi import FastAPI, HTTPException, Request

from fastapi_core.oauth import build_bearer_challenge
from fastapi_core.observability.logging import configure_logging
from fastapi_core.openapi import build_pruned_openapi_schema, prune_openapi_schema
from fastapi_core.security.origin import resolve_public_origin, validate_http_origin

# 1. Redact Bearer tokens, ?token= query params, and custom token prefixes across
# log messages and tracebacks (exc_info) in JSON/dev formats (plus stack_info in dev/filter).
configure_logging(
    is_dev=False,
    redact_secrets=True,
    token_prefixes=("app_pat_", "app_oat_"),
)

# 2. Validate configured origins and resolve request origins (with fail-closed option).
canonical_origin = validate_http_origin(
    "https://api.example.com/",
    field_name="PUBLIC_BASE_URL",
    require_https=True,
)


def unauthorized_mcp_error(request: Request) -> HTTPException:
    origin = resolve_public_origin(
        str(request.base_url),
        request.headers.get("x-forwarded-proto"),
        public_base_url=canonical_origin,
        fail_closed=True,
    )
    challenge = build_bearer_challenge(
        origin=origin,
        resource_path="/mcp",
        error="invalid_token",
        error_description="Bearer token is missing or expired",
    )
    return HTTPException(
        status_code=401,
        detail="Authentication required",
        headers={"WWW-Authenticate": challenge},
    )


# 3. Export a pruned OpenAPI schema for agent / tool clients (zero MCP SDK dependency).
def export_agent_openapi(app: FastAPI) -> dict[str, object]:
    return build_pruned_openapi_schema(
        title="example-api",
        version="1.0.0",
        routes=app.routes,
        server_url=canonical_origin,
        include_prefixes=("/api/v1",),
        exclude_prefixes=("/api/v1/admin",),
        operation_id_split_token="_api_v1_",
        bearer_description="Personal access token or OAuth 2.1 access token.",
    )


# Or prune an already-built OpenAPI dict without mutating the original cached schema:
# slim_schema = prune_openapi_schema(app.openapi(), include_prefixes=("/api/v1",))
```

## Alembic Migration Guide

`fastapi_core.oauth` binds its ORM models onto your host SQLAlchemy `DeclarativeBase` rather than using a global metadata registry.

1. Call `create_oauth_models(Base, user_fk="users.id", user_id_length=36)` in a shared model module (only **once** per `Base`, adjusting `user_fk` and `user_id_length` if your user table or PK column differs — e.g. `user_fk="users.uid", user_id_length=128` for external auth provider UIDs):

```python
# app/models/__init__.py
from sqlalchemy.orm import DeclarativeBase

from fastapi_core.oauth import create_oauth_models


class Base(DeclarativeBase):
    pass


# Ensure your User model is declared on Base before autogenerating migrations.
# Default user_id_length=36 fits UUIDs; pass e.g. 128 for external auth provider UIDs.
oauth_models = create_oauth_models(Base, user_fk="users.id", user_id_length=36)
```

2. Import that module in `alembic/env.py` so `target_metadata = Base.metadata` sees all 5 OAuth tables:

```python
# alembic/env.py
from app import models  # registers User and all 5 OAuth tables on Base.metadata

target_metadata = models.Base.metadata
```

3. Generate and apply the migration:

```bash
alembic revision --autogenerate -m "add oauth tables"
alembic upgrade head
```

**Created tables:**

- `oauth_clients` — registered dynamic (RFC 7591) and static admin clients (`client_id` unique, SHA-256 `client_secret_hash`, `created_by_user_id` sized `String(user_id_length)`)
- `oauth_auth_requests` — short-lived single-use consent tickets (`state` column is `Text`, capped at `4096` chars in the service)
- `oauth_grants` — persistent user-to-client authorization grants (`user_id` `String(user_id_length)` FK -> `user_fk`)
- `oauth_authorization_codes` — single-use hashed authorization codes bound to PKCE `S256` and `resource` (`user_id` `String(user_id_length)` FK -> `user_fk`)
- `oauth_tokens` — hashed access and rotating refresh tokens bound to `oauth_grants.id`

> **SQLite tip:** Enable `render_as_batch=True` inside `context.configure(...)` in `alembic/env.py` so Alembic can emulate `ALTER TABLE` operations safely on SQLite.

## Security Highlights

- **Fail-closed defaults**: `frontend_base_url=None` yields `503` instead of falling back to localhost; all four `rate_limit_*` dependencies on `OAuthWiring` are required; `OAuthWiring.resource_path` vs `OAuthSettings.resource_path` mismatches fail fast with `RuntimeError`; `resolve_public_origin(..., fail_closed=True)` refuses unconfigured host fallback; the shared `httpx.AsyncClient` sets `trust_env=False`.
- **Token & replay hardening**: SHA-256 hashed secrets/codes/tokens, constant-time PKCE `S256` verification, RFC 9700 §2.1.1 downgrade rejection, authorization code replay and confirmed refresh-token rotation reuse revoke the entire grant (with post-rollback re-read preventing false reuse revocations on concurrent revocation/expiry), and `build_bearer_challenge` rejects CR/LF/NUL control characters with RFC 9110 quoting.
- **Strict SSRF & origin checks**: `ssrf` unwraps IPv4-mapped IPv6, explicitly blocks NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`), and enforces `is_global` plus standard exclusions (blocking RFC 6598 CGNAT `100.64.0.0/10`); `validate_http_origin` rejects userinfo, query, fragment, control chars, and non-HTTPS origins when `require_https=True`.
- **Safe HTTP retries**: `request_with_resilience` only retries non-idempotent methods (`POST`/`PATCH`) on pre-send connect/pool errors unless `retry_non_idempotent=True`, validates retry/backoff parameters before touching circuit breaker state, and caps numeric `429 Retry-After` delays via `max_retry_after_sec`.
- **Spoof-resistant IP extraction**: Joins multiple `X-Forwarded-For` header lines and selects the rightmost `trusted_proxy_hops` entry (`trusted_proxy_hops=0` ignores XFF completely).
- **Log secret redaction**: Opt-in `redact_secrets` / `SecretRedactionFilter` and formatter-level redaction mask `Bearer` tokens, `?token=`/`&token=` query strings, and custom `token_prefixes` across log messages and `exc_info` tracebacks in both JSON and dev formats (plus `stack_info` in `SecretRedactionFilter` and dev logs).
- **Masked edge errors & validated custom headers**: Pure ASGI `EdgeSecurityMiddleware` masks unhandled pre-response exceptions as `500` JSON with `X-Request-ID` and security headers (including optional `Permissions-Policy` and RFC 9110-validated `extra_headers`, rejecting managed/framing/hop-by-hop names) intact; `/readyz` enforces bounded timeouts (with single-flight protection for sync `Session` probes) and logs only exception type names.
- **Scoped non-credentialed OAuth CORS**: `PublicOAuthCorsMiddleware` enables `*` only on configured OAuth/MCP routes and strips `Access-Control-Allow-Credentials`.

See [docs/SPEC.md](docs/SPEC.md#6-known-limitations) for known limitations (in-process rate limiters/circuit breakers and DNS-rebinding TOCTOU).

## Development & CI Checks

```bash
uv sync --frozen --extra dev
uv run ruff check .
uv run mypy src tests
uv run pytest -q
uv build
```

## Documentation

- [AGENTS.md](AGENTS.md) — repository layout, boundaries, and contributor rules
- [docs/SPEC.md](docs/SPEC.md) — public API contracts, defaults, schemas, and security invariants
- [docs/DECISIONS.md](docs/DECISIONS.md) — architecture decision records (ADRs)

## License

MIT License — see [LICENSE](LICENSE).

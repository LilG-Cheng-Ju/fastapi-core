# Specification (`fastapi-core` v0.2.0)

Lightweight Spec-Driven Development (SDD) contract for `fastapi-core`. Keep this document synchronized with code and test changes. See [DECISIONS.md](DECISIONS.md) for architectural rationale.

## 0. Scope & Runtime Contract

- **Distribution / import**: `fastapi-core` (`import fastapi_core`, `__version__ = "0.2.0"`)
- **Python**: `>=3.11` (CI matrix: `3.11`, `3.12`)
- **Typing**: PEP 561 `py.typed`, strict `mypy` (`pydantic.mypy`)
- **Composition model**: FastAPI `Depends` factories, pure ASGI middleware, and `APIRouter` factories — zero custom route decorators and no `BaseHTTPMiddleware`
- **Runtime dependencies**:
  - `anyio>=4.1.0,<5.0.0`
  - `fastapi>=0.118.0,<1.0.0`
  - `httpx>=0.28.0,<1.0.0`
  - `pydantic>=2.10.0,<3.0.0`
  - `python-multipart>=0.0.9,<1.0.0`
  - `sqlalchemy[asyncio]>=2.0.36,<3.0.0`

---

## 1. `fastapi_core.oauth`

Self-contained MCP OAuth 2.1 Authorization Server. Must have **zero imports** from other `fastapi_core.*` subpackages.

### 1.1 Supported Standards

| Standard | Behavior |
|---|---|
| RFC 9728 | Protected Resource Metadata (`/.well-known/oauth-protected-resource` and resource-scoped path) |
| RFC 8414 | Authorization Server Metadata (`/.well-known/oauth-authorization-server`) |
| RFC 7591 | Dynamic Client Registration (`POST /oauth/register`) |
| RFC 7636 | PKCE `S256` mandatory for public/DCR clients (`plain` rejected; optional for pre-registered static confidential clients) |
| RFC 8252 §7.3 | Loopback dynamic port matching for `http://localhost`, `http://127.0.0.1`, `http://[::1]` |
| RFC 8707 | `resource` indicator validation and binding (`invalid_target` on mismatch) |
| RFC 9207 | `iss` parameter returned in authorization responses and redirects |
| RFC 9700 §2.1.1 | PKCE downgrade rejection at the token endpoint |
| RFC 7009 | Client-scoped token revocation (`POST /oauth/revoke`) |
| RFC 6749 §6 | Refresh-time scope downscoping preserves original `grant.scopes` |

### 1.2 Public Exports

`DbDependency`, `DbSession`, `OAuthModels`, `OAuthPrincipal`, `OAuthProtocolError`, `OAuthRouters`, `OAuthService`, `OAuthSettings`, `OAuthWiring`, `OriginResolverFn`, `PrincipalDependency`, `PrincipalLookupFn`, `PublicOAuthCorsMiddleware`, `RateLimitDependency`, `SettingsDependency`, `build_public_oauth_cors_paths`, `cleanup_user_oauth_records`, `cleanup_user_oauth_records_sync`, `compute_pkce_s256`, `create_oauth_models`, `create_oauth_routers`, `generate_prefixed_token`, `hash_secret`, `revoke_all_user_grants`, `revoke_all_user_grants_sync`, `verify_pkce_s256`.

### 1.3 Configuration & Wiring Contracts

#### `OAuthSettings` (frozen dataclass)

| Field | Type | Default | Notes |
|---|---|---|---|
| `supported_scopes` | `tuple[str, ...]` | *(required)* | Advertised and enforced scopes |
| `frontend_base_url` | `str \| None` | `None` | **Fail-closed**: `/oauth/authorize` returns `503` if unset |
| `consent_path` | `str` | `"/oauth/consent"` | Joined safely onto `frontend_base_url` |
| `public_base_url` | `str \| None` | `None` | Optional canonical public origin |
| `resource_path` | `str` | `"/mcp"` | Normalized without duplicate slashes |
| `resource_name` | `str` | `"MCP Resource"` | Advertised in RFC 9728 metadata |
| `auth_request_ttl_seconds` | `int` | `600` | Interactive consent ticket TTL |
| `auth_code_ttl_seconds` | `int` | `60` | Single-use authorization code TTL |
| `access_token_ttl_seconds` | `int` | `3600` | Bearer access token TTL |
| `refresh_token_ttl_seconds` | `int` | `30 * 86400` | Rotating refresh token TTL |
| `last_used_min_interval_seconds` | `int` | `300` | Write throttle for `grant.last_used_at` |
| `client_id_prefix` | `str` | `"oauth_cid_"` | Neutral prefix for generated client IDs |
| `client_secret_prefix` | `str` | `"oauth_ocs_"` | Neutral prefix for generated client secrets |
| `code_prefix` | `str` | `"oauth_ocd_"` | Neutral prefix for authorization codes |
| `access_token_prefix` | `str` | `"oauth_oat_"` | Neutral prefix for access tokens |
| `refresh_token_prefix` | `str` | `"oauth_ort_"` | Neutral prefix for refresh tokens |
| `token_prefix_length` | `int` | `14` | Non-secret display prefix length stored in DB |

#### `OAuthPrincipal` (frozen dataclass)

`user_id: str`, `is_active: bool`, `is_member: bool`, `is_admin: bool = False`.

#### Type Aliases

- `DbSession = AsyncSession | Session`
- `DbDependency = Callable[[], AsyncGenerator[AsyncSession, None]] | Callable[[], Generator[Session, None, None]]`
- `SettingsDependency = Callable[..., OAuthSettings]`
- `PrincipalDependency = Callable[..., OAuthPrincipal | Awaitable[OAuthPrincipal]]`
- `PrincipalLookupFn = Callable[[AsyncSession, str], OAuthPrincipal | None | Awaitable[OAuthPrincipal | None]] | Callable[[Session, str], OAuthPrincipal | None | Awaitable[OAuthPrincipal | None]]`
- `OriginResolverFn = Callable[[Request, OAuthSettings], str]`
- `RateLimitDependency = Callable[..., None]`

#### `OAuthWiring` (frozen dataclass)

Required fields: `models`, `get_db`, `get_oauth_settings`, `require_consent_user`, `require_admin_user`, `lookup_principal`, `resolve_public_origin`, `rate_limit_discovery`, `rate_limit_register`, `rate_limit_authorize`, `rate_limit_token`.
Optional field: `resource_path: str = "/mcp"`. `OAuthWiring.resource_path` (which registers routes and CORS paths) must match `OAuthSettings.resource_path` (which populates and validates RFC 9728/8707 `resource` URIs).

### 1.4 Database Schema (`create_oauth_models(base, *, user_fk="users.id", user_id_length=36)`)

Returns `OAuthModels(client, auth_request, grant, authorization_code, token)`. Call once per SQLAlchemy `DeclarativeBase`. Every model sets `__mapper_args__ = {"confirm_deleted_rows": False}`.

- `user_id_length: int = 36` is validated **before** declaring any ORM classes on `base`: passing a `bool`, non-`int`, or value `< 1` raises `ValueError` without mutating `base.metadata`.
- `String(user_id_length)` is applied to `oauth_clients.created_by_user_id`, `oauth_grants.user_id`, and `oauth_authorization_codes.user_id` (default `36` preserves exact UUID-width schema; pass e.g. `128` for longer external provider UIDs).

#### `oauth_clients`
| Column | Type | Nullable | Constraints / Defaults |
|---|---|---|---|
| `id` | `String(36)` | No | PK, UUID4 string default |
| `client_id` | `String(128)` | No | `UNIQUE` |
| `client_secret_hash` | `String(64)` | Yes | SHA-256 hex digest (`None` for public clients) |
| `client_name` | `String(160)` | No | Control chars stripped |
| `redirect_uris` | `JSON` | No | Default `list` |
| `grant_types` | `JSON` | No | Default `list` |
| `response_types` | `JSON` | No | Default `list` |
| `token_endpoint_auth_method` | `String(32)` | No | Default `"none"`, `server_default="none"` |
| `scopes` | `JSON` | No | Default `list` |
| `is_dynamic` | `Boolean` | No | Default `True`, `server_default=sa.true()` |
| `is_active` | `Boolean` | No | Default `True`, `server_default=sa.true()` |
| `created_by_user_id` | `String(user_id_length)` | Yes | FK `user_fk` (`ON DELETE SET NULL`), indexed (default `36`) |
| `created_at` | `DateTime(timezone=True)` | No | Default UTC now |
| `updated_at` | `DateTime(timezone=True)` | No | Default/onupdate UTC now |

#### `oauth_auth_requests`
| Column | Type | Nullable | Constraints / Defaults |
|---|---|---|---|
| `id` | `String(64)` | No | PK, `secrets.token_urlsafe(32)` |
| `client_id` | `String(128)` | No | FK `oauth_clients.client_id` (`ON DELETE CASCADE`), indexed |
| `redirect_uri` | `String(1024)` | No | Validated URI |
| `state` | `Text` | Yes | Service enforces max length `4096` chars |
| `requested_scopes` | `JSON` | No | Default `list` |
| `resource` | `String(512)` | Yes | RFC 8707 indicator |
| `code_challenge` | `String(128)` | Yes | PKCE S256 challenge |
| `code_challenge_method` | `String(16)` | Yes | `"S256"` |
| `expires_at` | `DateTime(timezone=True)` | No | Indexed |
| `consumed_at` | `DateTime(timezone=True)` | Yes | Single-use consumption timestamp |
| `created_at` | `DateTime(timezone=True)` | No | Default UTC now |

#### `oauth_grants`
| Column | Type | Nullable | Constraints / Defaults |
|---|---|---|---|
| `id` | `String(36)` | No | PK, UUID4 string default |
| `user_id` | `String(user_id_length)` | No | FK `user_fk` (`ON DELETE CASCADE`), indexed (default `36`) |
| `client_id` | `String(128)` | No | FK `oauth_clients.client_id` (`ON DELETE CASCADE`), indexed |
| `scopes` | `JSON` | No | Default `list` |
| `resource` | `String(512)` | Yes | Bound RFC 8707 indicator |
| `last_used_at` | `DateTime(timezone=True)` | Yes | Throttled update |
| `revoked_at` | `DateTime(timezone=True)` | Yes | Soft revocation marker |
| `created_at` | `DateTime(timezone=True)` | No | Default UTC now |

#### `oauth_authorization_codes`
| Column | Type | Nullable | Constraints / Defaults |
|---|---|---|---|
| `id` | `String(36)` | No | PK, UUID4 string default |
| `code_hash` | `String(64)` | No | `UNIQUE`, indexed (SHA-256 hex) |
| `client_id` | `String(128)` | No | FK `oauth_clients.client_id` (`ON DELETE CASCADE`), indexed |
| `user_id` | `String(user_id_length)` | No | FK `user_fk` (`ON DELETE CASCADE`), indexed (default `36`) |
| `grant_id` | `String(36)` | Yes | FK `oauth_grants.id` (`ON DELETE SET NULL`), indexed |
| `redirect_uri` | `String(1024)` | No | Exact match enforced on exchange |
| `scopes` | `JSON` | No | Default `list` |
| `resource` | `String(512)` | Yes | Bound RFC 8707 indicator |
| `code_challenge` | `String(128)` | Yes | Verified via constant-time S256 |
| `code_challenge_method` | `String(16)` | Yes | `"S256"` |
| `expires_at` | `DateTime(timezone=True)` | No | Indexed |
| `used_at` | `DateTime(timezone=True)` | Yes | Single-use consumption timestamp |
| `created_at` | `DateTime(timezone=True)` | No | Default UTC now |

#### `oauth_tokens`
| Column | Type | Nullable | Constraints / Defaults |
|---|---|---|---|
| `id` | `String(36)` | No | PK, UUID4 string default |
| `grant_id` | `String(36)` | No | FK `oauth_grants.id` (`ON DELETE CASCADE`), indexed |
| `token_type` | `String(16)` | No | `"access"` or `"refresh"` |
| `token_hash` | `String(64)` | No | `UNIQUE`, indexed (SHA-256 hex) |
| `token_prefix` | `String(16)` | No | Non-secret prefix for identification |
| `scopes` | `JSON` | Yes | Optional downscoped token scopes |
| `expires_at` | `DateTime(timezone=True)` | No | Indexed |
| `rotated_at` | `DateTime(timezone=True)` | Yes | Refresh rotation marker |
| `revoked_at` | `DateTime(timezone=True)` | Yes | Revocation marker |
| `created_at` | `DateTime(timezone=True)` | No | Default UTC now |

### 1.5 HTTP Router Contracts (`create_oauth_routers(wiring) -> OAuthRouters`)

`OAuthRouters` returns `public_router`, `api_router`, `admin_router`, and `public_cors_paths: dict[str, str]`. Mount `public_router` at root; mount `api_router` and `admin_router` under your authenticated API prefix (e.g. `/api/v1`).

| Router | Method & Path | Rate Limit / Auth | Responses |
|---|---|---|---|
| `public_router` | `GET /.well-known/oauth-protected-resource` | `rate_limit_discovery` | `200` RFC 9728 metadata |
| `public_router` | `GET /.well-known/oauth-protected-resource<normalized_resource_path>` | `rate_limit_discovery` | `200` RFC 9728 metadata (deduplicated when `resource_path == "/"`) |
| `public_router` | `GET /.well-known/oauth-authorization-server` | `rate_limit_discovery` | `200` RFC 8414 metadata |
| `public_router` | `POST /oauth/register` | `rate_limit_register` | `201` RFC 7591 client + `no-store` / `400` OAuth error |
| `public_router` | `GET /oauth/authorize` | `rate_limit_authorize` | `302` consent UI (or error redirect with `iss` + `state`), `400` JSON for invalid client/redirect URI, `503` if `frontend_base_url` is `None` |
| `public_router` | `POST /oauth/token` | `rate_limit_token` | `200` token pair (`Bearer`) + `no-store`; requires `application/x-www-form-urlencoded` (non-form -> `400 invalid_request`) |
| `public_router` | `POST /oauth/revoke` | `rate_limit_token` | `200 {}` + `no-store`; client-scoped revocation |
| `api_router` | `GET /oauth/authorize/preview` | `require_consent_user` | `200` consent preview payload |
| `api_router` | `POST /oauth/authorize/decision` | `require_consent_user` | `200 {"redirect_to": "..."}` |
| `api_router` | `GET /oauth/grants` | `require_consent_user` | `200 list[OAuthGrantResponse]` |
| `api_router` | `DELETE /oauth/grants/{grant_id}` | `require_consent_user` | `204` (`404` if not owned by user) |
| `admin_router` | `GET /admin/oauth/clients` | `require_admin_user` | `200 list[OAuthAdminClientResponse]` |
| `admin_router` | `POST /admin/oauth/clients` | `require_admin_user` | `201` client (returns plaintext `client_secret` once) |
| `admin_router` | `DELETE /admin/oauth/clients/{client_id}` | `require_admin_user` | `204` deactivates client and revokes its grants/tokens |

Protocol errors serialize via `OAuthProtocolError.to_json_response()` as `{"error": "...", "error_description": "..."}` with `Cache-Control: no-store` and `Pragma: no-cache` (default status `400`; `401` for client auth failures; `503` when misconfigured).

### 1.6 `PublicOAuthCorsMiddleware` & `build_public_oauth_cors_paths`

- `build_public_oauth_cors_paths(resource_path: str = "/mcp") -> dict[str, str]` normalizes trailing slashes and `"/"` cleanly without double slashes, returning allowed methods for the well-known discovery endpoints (`GET, OPTIONS`), `/oauth/register`, `/oauth/token`, `/oauth/revoke`, and the resource path (`POST, OPTIONS` by default for stateless JSON-RPC MCP; pass a customized `allowed_paths` dict if browser SSE `GET`/`DELETE` preflights are required).
- `PublicOAuthCorsMiddleware(app, *, allowed_paths, allow_headers=None, expose_headers=None)`:
  - Passes non-HTTP scopes, unlisted paths, and requests without `Origin` straight through.
  - Default `allow_headers`: `Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, X-Request-ID`.
  - Default `expose_headers`: `WWW-Authenticate, Mcp-Session-Id, X-Request-ID, Retry-After`.
  - On `OPTIONS` preflight: rejects unlisted requested headers with `400 Disallowed CORS header`; otherwise returns `204` with `Access-Control-Allow-Origin: *` and `Access-Control-Max-Age: 600`.
  - On normal responses: sets `Access-Control-Allow-Origin: *`, `Access-Control-Expose-Headers`, and explicitly strips `Access-Control-Allow-Credentials`.
  - Middleware-ordering trade-off: when mounted outermost (recommended so OAuth responses are handled before credentialed `CORSMiddleware`), `OPTIONS` preflights return before `EdgeSecurityMiddleware` and therefore omit `X-Request-ID` and edge security headers.

### 1.7 Service & Helper Contracts

- `OAuthService(db: DbSession, settings: OAuthSettings, models: OAuthModels)`: stateless async service supporting both SQLAlchemy `AsyncSession` and synchronous `Session`:
  - **Session dispatch**: branches to sync handling strictly on `isinstance(db, Session)`; `AsyncSession` and duck-typed async sessions follow the untouched async path directly on the event loop.
  - **Sync execution & thread safety**: blocking sync `Session` operations are offloaded via `starlette.concurrency.run_in_threadpool` under a per-`Session` `threading.Lock` stored in `db.info`. Sync `Result`/`ScalarResult` rows are materialized (`.first()` / `.all()`) inside the worker thread so the event loop never performs SQL I/O.
  - **`expire_on_commit=True` & rollback safety**: sync commits snapshot required attributes beforehand and temporarily set `db.expire_on_commit = False` (restored in `finally` under the session lock), preventing post-commit lazy-load SQL on the event loop even with default `sessionmaker(expire_on_commit=True)`. Concurrent rollback paths capture needed IDs into locals before `rollback()`.
  - **Session scoping assumption**: hosts should inject one `Session` per request. Sharing a single sync `Session` across concurrent tasks serializes them on worker threads under the per-session lock.
  - **`lookup_principal` dispatch**: passes the raw `self.db` session; when `db` is a sync `Session`, the callable is invoked in the worker thread under the session lock, and if its return value is awaitable (`inspect.isawaitable(...)`) it is awaited on the event loop. An `async def lookup_principal` given a sync `Session` runs on the event loop and must not perform blocking I/O.
  - `verify_access_token(raw_token: str) -> tuple[str, frozenset[str]]`: raises `HTTPException(401)` on unknown, non-access, revoked, expired, or inactive-client tokens and throttles `grant.last_used_at` writes. Host app checks user active status and RBAC.
- Crypto/token utilities: `hash_secret(plaintext)`, `generate_prefixed_token(prefix, *, num_bytes=32, prefix_length=14)`, `compute_pkce_s256(verifier)`, `verify_pkce_s256(verifier, expected_challenge)` (constant-time `secrets.compare_digest`).
- Lifecycle utilities (all leave transaction commit to the caller):
  - `await revoke_all_user_grants(db: DbSession, user_id: str, *, models: OAuthModels, now: datetime | None = None) -> int` (caller commits; for sync `Session`, delegates to `revoke_all_user_grants_sync` in the worker threadpool under the per-session lock).
  - `revoke_all_user_grants_sync(db: Session, user_id: str, *, models: OAuthModels, now: datetime | None = None) -> int` (pure synchronous execution directly on `db`, no threadpool or lock, caller commits; safe inside transactional sync services and `def` routes).
  - `await cleanup_user_oauth_records(db: DbSession, user_id: str, *, models: OAuthModels) -> None` (deletes user tokens, codes, grants, and nulls `created_by_user_id` before user deletion; caller commits; delegates to `cleanup_user_oauth_records_sync` for sync `Session`).
  - `cleanup_user_oauth_records_sync(db: Session, user_id: str, *, models: OAuthModels) -> None` (pure synchronous counterpart executed directly on `db`, no threadpool or lock, caller commits).

### 1.8 Security Invariants

- Plaintext secrets, authorization codes, and access/refresh tokens are never persisted; only SHA-256 hex digests and short non-secret display prefixes are stored.
- Authorization codes and auth requests are single-use (via atomic `UPDATE ... RETURNING`); replaying a used authorization code revokes the issued grant and all its tokens.
- Reusing a rotated refresh token revokes the entire grant and all its tokens.
- PKCE `S256` is mandatory for public and DCR clients (`plain` rejected); pre-registered static confidential clients may omit PKCE, and downgrade attempts are rejected per RFC 9700 §2.1.1 when a challenge is supplied at authorization time.
- Confidential client authentication accepts HTTP Basic (`client_secret_basic`) and form POST (`client_secret_post`) interchangeably regardless of the client's registered `token_endpoint_auth_method`.
- Unknown `client_id` or unregistered `redirect_uri` always yields `400` JSON (never a redirect, preventing open redirects).
- Redirect URIs reject wildcards (`*`), fragments (`#`), userinfo (`@`), control chars/whitespace, and non-loopback `http://` schemes (max 10 URIs, 1024 chars each).
- `client_name` strips control characters and is capped at 160 chars; `state` is capped at 4096 chars.
- Expired ephemeral auth requests and authorization codes are pruned opportunistically during OAuth flows. Dynamic `oauth_clients` rows are not automatically pruned.

---

## 2. `fastapi_core.security`

### 2.1 SSRF Protection (`fastapi_core.security.ssrf`)

- `is_public_ip(raw_ip: str) -> bool`:
  - Parses via `ipaddress.ip_address`. Invalid inputs return `False`.
  - Unwraps IPv4-mapped IPv6 (`addr.ipv4_mapped`) before checking.
  - Explicitly rejects NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`) prefixes.
  - Requires `addr.is_global` AND `not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified)` — blocks RFC 6598 CGNAT (`100.64.0.0/10`) and other non-globally-routable ranges.
- `await ensure_public_url_target(hostname: str | None) -> None`:
  - Strips whitespace, trailing `.`, and optional surrounding `[...]` brackets on IPv6 literals.
  - Literal IPs are checked directly with `is_public_ip`.
  - Hostnames are resolved via `await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)`. Empty results, `OSError`, or any non-public resolved IP raise `ValueError`.
- `await ensure_public_url(url: str, *, allowed_schemes: frozenset[str] = frozenset({"http", "https"})) -> str`:
  - Validates scheme membership, non-empty hostname, and `await ensure_public_url_target(parsed.hostname)`. Returns `url` on success or raises `ValueError`.

### 2.2 Rate Limiting (`fastapi_core.security.ratelimit`)

- `DEFAULT_MAX_TRACKED_KEYS = 4096`
- `RateLimitConfig` (frozen dataclass): `enabled: bool = True`, `limit: int = 60`, `window_sec: float = 60.0`, `trusted_proxy_hops: int = 0`.
- `SlidingWindowRateLimiter(max_keys: int = 4096, clock: Callable[[], float] | None = None)`:
  - Thread-safe via an internal `threading.Lock` protecting `check()` (including eviction) and `reset()`.
  - Validates `max_keys >= 1` (`ValueError` otherwise).
  - `check(key: str, limit: int, window_sec: float = 60.0) -> int | None`: validates `window_sec > 0` (`ValueError` otherwise); returns `None` when allowed (or when `limit <= 0`), otherwise integer `Retry-After` seconds (`>= 1`). Evicts stale keys, then oldest active key when reaching `max_keys`.
  - `reset() -> None`: clears all tracked counters.
- Module helpers: `get_default_rate_limiter()`, `reset_rate_limiters()`.
- `enforce_key_rate_limit(key, limit, *, window_sec=60.0, limiter=None, detail="Rate limit exceeded. Please retry shortly.") -> None`: raises `HTTPException(429)` with `Retry-After` header.
- `extract_client_ip(request: Request, trusted_proxy_hops: int = 0) -> str`:
  - Returns direct socket host (`request.client.host`, fallback `"unknown"`) when `trusted_proxy_hops <= 0` or `X-Forwarded-For` is absent/empty.
  - Otherwise joins all `X-Forwarded-For` header lines (`request.headers.getlist("x-forwarded-for")`) with `","` and selects the `trusted_proxy_hops`-th entry from the right (`max(0, len(hops) - trusted_proxy_hops)`) to ignore spoofed leftmost hops.
- FastAPI `Depends` factories:
  - `rate_limit_by_ip(bucket, *, limit=60, window_sec=60.0, trusted_proxy_hops=0, enabled=True, config_dependency=None, limiter=None)`
  - `rate_limit_by_key(key_dependency, *, limit=60, window_sec=60.0, enabled=True, config_dependency=None, limiter=None)` (skips when `key_dependency` returns `None`).
  - Passing `config_dependency` binds `config: Annotated[RateLimitConfig, Depends(config_dependency)]`, enabling runtime DI overrides via `app.dependency_overrides`.

### 2.3 Edge Security Middleware (`fastapi_core.security.headers`)

- `REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")`
- `EdgeSecurityConfig` (frozen dataclass with `slots=True`):

| Field | Default |
|---|---|
| `is_dev` | `False` |
| `no_store_prefixes` | `("/api/", "/mcp", "/oauth/")` |
| `no_store_exclude_prefixes` | `()` |
| `pragma_no_cache_prefixes` | `("/oauth/",)` |
| `relaxed_csp_paths` | `("/docs", "/redoc")` |
| `default_csp` | `"default-src 'none'; frame-ancestors 'none'"` |
| `relaxed_csp` | `"frame-ancestors 'none'"` |
| `referrer_policy` | `"strict-origin-when-cross-origin"` |
| `frame_options` | `"DENY"` |
| `mask_unhandled_exceptions` | `True` |
| `request_id_header` | `"X-Request-ID"` |
| `permissions_policy` | `None` (`str \| None`) |
| `extra_headers` | `()` (`tuple[tuple[str, str], ...]`) |

- **`EdgeSecurityConfig.__post_init__` validation** (raises `ValueError` on invalid input):
  - `permissions_policy`: must be `str | None`. Non-`None` values reject CR/LF/NUL and other ASCII control characters except HTAB (`\t`), leading or trailing whitespace, and non-`latin-1` characters.
  - `extra_headers`: each entry must be a 2-element `(name, value)` tuple or list of strings and is normalized to `tuple[tuple[str, str], ...]`.
    - Header names must be non-empty RFC 9110 tokens (`^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$`).
    - Header values enforce the same validation as `permissions_policy` (no CR/LF/NUL/CTL except HTAB, no leading/trailing whitespace, `latin-1` encodable).
    - Rejects case-insensitive duplicate header names.
    - Rejects managed header names (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, `Cache-Control`, `Pragma`, `Permissions-Policy`, and the configured `request_id_header`).
    - Rejects framing and hop-by-hop header names (`Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Host`, `Proxy-Connection`).
- Prefix matching boundary rule: `"/"` matches all paths; prefixes ending in `"/"` use `path.startswith(prefix)`; other prefixes match `path == prefix or path.startswith(f"{prefix}/")` (so `/mcp` matches `/mcp` and `/mcp/v1`, not `/mcp-other`).
- `apply_security_headers(path: str, headers: MutableHeaders, *, config: EdgeSecurityConfig) -> None` applies headers in order using `headers.setdefault(...)` (preserving any explicit route-level values):
  1. Baseline headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy` (relaxed on `relaxed_csp_paths` only when `is_dev=True`), `Cache-Control: no-store` (when matching `no_store_prefixes` and not `no_store_exclude_prefixes`), and `Pragma: no-cache` (when matching `pragma_no_cache_prefixes`).
  2. `Permissions-Policy` when `config.permissions_policy` is configured and non-empty.
  3. Each `(header_name, header_value)` in `config.extra_headers` in order.
- `EdgeSecurityMiddleware` (pure ASGI):
  - Passes non-HTTP scopes straight through.
  - Accepts incoming `X-Request-ID` only if matching `REQUEST_ID_PATTERN`; otherwise generates `uuid.uuid4().hex[:16]`.
  - Binds `request_id_ctx` and always resets the token in `finally`.
  - Tracks `response_started`; injects `request_id_header` and applies edge security headers on `http.response.start`.
  - When `mask_unhandled_exceptions=True` and an unhandled `Exception` occurs **before** `response_started`, sends `JSONResponse(500, {"detail": "Internal server error", "request_id": req_id})` through the wrapped `send` so masked 500s also carry `X-Request-ID`, baseline security headers, `Permissions-Policy`, and `extra_headers`. Re-raises if `response_started` is already `True`.
- `install_edge_middleware(app, *, config=None, is_dev=False, no_store_prefixes=..., no_store_exclude_prefixes=..., pragma_no_cache_prefixes=..., relaxed_csp_paths=..., mask_unhandled_exceptions=True, permissions_policy=None, extra_headers=()) -> None` registers `EdgeSecurityMiddleware` cleanly on a `FastAPI` instance. When `config` is provided, it takes precedence and all individual keyword options are ignored.

---

## 3. `fastapi_core.resilience.http`

### 3.1 Constants

| Constant | Default |
|---|---|
| `DEFAULT_HTTP_TIMEOUT_SEC` | `5.0` |
| `DEFAULT_HTTP_POOL_MAX_CONNECTIONS` | `40` |
| `DEFAULT_HTTP_POOL_MAX_KEEPALIVE` | `15` |
| `DEFAULT_HTTP_POOL_KEEPALIVE_EXPIRY_SEC` | `30.0` |
| `DEFAULT_HTTP_RETRY_MAX_ATTEMPTS` | `2` |
| `DEFAULT_HTTP_RETRY_BACKOFF_SEC` | `0.15` |
| `DEFAULT_CIRCUIT_BREAKER_FAILURE_THRESHOLD` | `4` |
| `DEFAULT_CIRCUIT_BREAKER_RECOVERY_SEC` | `30.0` |
| `DEFAULT_RETRYABLE_STATUS_CODES` | `frozenset({429, 502, 503, 504})` |

### 3.2 Contracts & State Machine

- `UpstreamUnavailableError(RuntimeError)`: carries `.upstream: str`.
- `CircuitBreaker(name, failure_threshold=4, recovery_sec=30.0, clock=None)`:
  - Validates `failure_threshold >= 1` and `recovery_sec >= 0`.
  - States: `"closed"`, `"open"`, `"half_open"`.
  - After `failure_threshold` consecutive failures, transitions to `"open"` and fails fast with `UpstreamUnavailableError`.
  - Once `recovery_sec` elapses on the monotonic clock, transitions to `"half_open"` and permits **exactly one** in-flight probe (concurrent callers fail fast).
  - Success resets `failure_count = 0` and closes the circuit; failure in `"half_open"` immediately re-opens it.
  - `abort_probe()` releases the half-open probe slot when a probe is cancelled or exits unsettled (e.g., `asyncio.CancelledError`).
- `get_circuit_breaker(name, *, failure_threshold=..., recovery_sec=...)` and `reset_circuit_breakers()`.
- `get_shared_http_client(*, timeout=5.0, max_connections=40, max_keepalive_connections=15, keepalive_expiry=30.0, trust_env=False)`: lazily initializes an `httpx.AsyncClient` bound to the active event loop (recreates if closed or loop changed). Kwargs apply only on initial creation (or after close/event-loop change) and are ignored on subsequent calls. Defaults to `trust_env=False`.
- `await close_shared_http_client()`: closes the shared client and resets registered circuit breakers.
- `await request_with_resilience(upstream, method, url, *, client=None, max_attempts=2, backoff_sec=0.15, retryable_status_codes=DEFAULT_RETRYABLE_STATUS_CODES, retry_non_idempotent=False, **kwargs) -> httpx.Response`:
  - Checks `breaker.before_call()`, then resolves `client` / `get_shared_http_client()` inside the `try:` block so `abort_probe()` still runs if initialization raises.
  - Idempotent methods (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`) retry on `httpx.TimeoutException`, `httpx.TransportError`, and status codes in `retryable_status_codes` up to `max(1, max_attempts)` (closing intermediate retryable responses via `await response.aclose()` before sleeping for `backoff_sec`).
  - Non-idempotent methods (e.g., `POST`, `PATCH`) only retry on pre-send errors (`httpx.ConnectError`, `httpx.ConnectTimeout`, `httpx.PoolTimeout`) unless `retry_non_idempotent=True`.
  - Non-429 `< 500` responses call `breaker.record_success()`. Exhausted retries, 429, and 5xx call `breaker.record_failure()`.
  - Always calls `breaker.abort_probe()` in `finally` if not settled.

---

## 4. `fastapi_core.observability`

### 4.1 Structured Logging (`fastapi_core.observability.logging`)

- `request_id_ctx: ContextVar[str]` (default `"-"`) and `get_request_id() -> str`.
- `JsonLogFormatter`: single-line JSON with fields `timestamp` (UTC ISO-8601), `severity` (`record.levelname`), `logger`, `message`, `request_id`, and optional `exception` (formatted traceback when `exc_info` is set). Aligned with Cloud Logging severity parsing.
- `configure_logging(is_dev: bool = False, *, level: int = logging.INFO, stream: TextIO | None = None) -> None`:
  - Idempotently replaces prior tagged library stream handlers so repeated startups/reloads never duplicate log lines.
  - Uses human-readable format when `is_dev=True` and `JsonLogFormatter` when `is_dev=False`.

### 4.2 Health Probes (`fastapi_core.observability.health`)

- `DEFAULT_READYZ_TIMEOUT_SECONDS = 2.0`
- `create_health_router(*, service_name: str, get_db: Callable[[], AsyncGenerator[AsyncSession, None]] | Callable[[], Generator[Session, None, None]] | None = None, get_dev_env=None, readyz_timeout_seconds=2.0, liveness_path="/healthz", readiness_path="/readyz", tags=None) -> APIRouter`
- **Liveness (`GET /healthz`)**: returns `200 {"status": "ok", "service": service_name}`; includes `"env": env` only when `get_dev_env` returns a non-empty string.
- **Readiness (`GET /readyz`)**:
  - When `get_db` is `None`: returns `200 {"status": "ok", "service": service_name}`.
  - When `get_db` is provided:
    - **Async `AsyncSession` / duck-typed async path** (`not isinstance(db, Session)`): executes `await asyncio.wait_for(db.execute(text("SELECT 1")), timeout=readyz_timeout_seconds)` directly on the event loop (byte-identical to v0.1.0).
    - **Sync `Session` path** (`isinstance(db, Session)`):
      - **Single-flight in-flight guard**: tracks the active sync probe per router instance; if a previous sync probe is still running, immediately fails fast with `503` (raising `TimeoutError` caught by the readiness handler) instead of queueing additional blocked worker threads.
      - **Bounded worker-thread execution**: runs via `await asyncio.wait_for(anyio.to_thread.run_sync(..., abandon_on_cancel=True), timeout=readyz_timeout_seconds)` (requires `anyio>=4.1.0`), coordinating start/abort state under a lock so cancellation before the worker begins releases the single-flight slot immediately.
      - **Isolated `Engine.connect()` probe**: when safe (`type(db).execute is Session.execute`, `"execute" not in db.__dict__`, `not db.in_transaction()`, and `isinstance(db.get_bind(), Engine)`), probes using `with engine.connect() as conn: conn.execute(text("SELECT 1"))` inside the worker thread so the injected `Session` stays untouched and avoids cross-thread `Session.close()` races on timeout. Connection-bound, in-transaction, or `execute`-overridden `Session` instances fall back to in-thread `db.execute(text("SELECT 1"))`.
    - Success: `200 {"status": "ok", "service": service_name, "database": "ok"}`.
    - Error or timeout: logs **only** `type(exc).__name__` (no connection strings or exception details) and returns `503 {"status": "unavailable", "service": service_name, "database": "unavailable"}`.

---

## 5. Known Limitations

- **Database dialect requirement (`UPDATE ... RETURNING`)**: `fastapi_core.oauth` uses atomic `UPDATE ... RETURNING` statements for single-use auth-request/code consumption, refresh-token rotation, and bulk grant revocation. PostgreSQL and SQLite `>= 3.35` are supported; MySQL is unsupported.
- **Process-local rate limits and circuit breakers**: `SlidingWindowRateLimiter` and `CircuitBreaker` store state in process memory. Counts and breaker states are not shared across multiple worker processes or container replicas. Pair them with API-gateway or shared-store limits when strict global quotas are required.
- **DNS-rebinding TOCTOU in SSRF guards**: `ensure_public_url_target` and `ensure_public_url` resolve DNS prior to the caller opening a socket. A malicious authoritative DNS server with near-zero TTL could return a public IP during validation and a private IP on the subsequent HTTP request. For high-assurance egress, combine with network-level egress firewalls, disable automatic redirects to unvalidated targets, or pin the validated IP at transport level.
- **Reverse-proxy header trust**: `extract_client_ip` assumes `trusted_proxy_hops` matches the exact number of upstream proxies that append client addresses to `X-Forwarded-For`. Setting it too high allows clients to spoof IPs; setting it to `0` behind a proxy collapses all callers onto the proxy IP.
- **Opportunistic OAuth table pruning**: Expired `oauth_auth_requests` and `oauth_authorization_codes` rows are pruned opportunistically during OAuth requests, and dynamically registered `oauth_clients` rows are never automatically pruned. Deployments experiencing heavy unauthenticated `/oauth/authorize` or `/oauth/register` traffic should schedule periodic cleanup.

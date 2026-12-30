# Architecture Decisions (`fastapi-core`)

Concise Architecture Decision Records (ADRs) documenting the core design trade-offs in `fastapi-core`.

## ADR-001: Native FastAPI Composition (No Custom Decorators)

- **Status**: Accepted
- **Context**: Core libraries often wrap FastAPI routes in custom decorators or subclass `FastAPI` to enforce auth, rate limiting, or headers. Those abstractions hide OpenAPI metadata, break `app.dependency_overrides`, complicate testing, and increase upgrade risk across FastAPI/Pydantic versions.
- **Decision**: Expose only framework-native primitives: `Depends` factories (`rate_limit_by_ip`, `rate_limit_by_key`), pure ASGI middleware (`EdgeSecurityMiddleware`, `PublicOAuthCorsMiddleware`), and `APIRouter` factories (`create_oauth_routers`, `create_health_router`).
- **Consequences**: Host applications retain full control over routing, OpenAPI generation, DI overrides (via `config_dependency`), and middleware ordering with minimal magic.

## ADR-002: Self-Contained `oauth` Subpackage & Dynamic SQLAlchemy Model Factory

- **Status**: Accepted
- **Context**: Embedding an OAuth 2.1 Authorization Server directly into a host application's domain layer tightly couples protocol logic to a specific `DeclarativeBase`, user table, and config model, preventing reuse and complicating security review.
- **Decision**: Keep `fastapi_core.oauth` strictly decoupled with zero imports from other `fastapi_core.*` subpackages (AST-verified in tests). Inject host dependencies via `OAuthWiring`, and bind the 5 OAuth tables dynamically onto the caller's `DeclarativeBase` via `create_oauth_models(base, *, user_fk="users.id", user_id_length=36)`.
- **Consequences**: The OAuth engine works with any SQLAlchemy 2.0 sync or async host schema (supporting both UUID-length `36` and longer external-provider UIDs such as `128`) and Alembic migration pipeline, can be audited as a single module tree, and never forces a global library metadata registry. Hosts must call `create_oauth_models` once per `DeclarativeBase`.

## ADR-003: Fail-Closed Security Defaults

- **Status**: Accepted
- **Context**: Permissive development defaults frequently leak into production deployments when an operator omits an environment variable or skips optional wiring.
- **Decision**: Make security-sensitive defaults fail closed:
  - `OAuthSettings.frontend_base_url` defaults to `None` (returning `503` on `/oauth/authorize` rather than redirecting to a hard-coded localhost origin).
  - All four `rate_limit_*` callbacks on `OAuthWiring` are required (no silent no-op defaults).
  - `get_shared_http_client` defaults to `trust_env=False` so stray proxy/netrc environment variables cannot reroute outbound requests.
  - `is_public_ip` unwraps IPv4-mapped IPv6, explicitly blocks NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`) prefixes, and requires `is_global` alongside standard non-routable exclusions (blocking CGNAT `100.64.0.0/10`).
  - `extract_client_ip` defaults to `trusted_proxy_hops=0` and selects the rightmost trusted hop from `X-Forwarded-For` when proxies are configured.
- **Consequences**: Local development requires explicit opt-in (e.g. setting `frontend_base_url` or `is_dev=True`), eliminating accidental production exposure.

## ADR-004: SHA-256 Token Hashing & Atomic Single-Use Rotation / Consumption

- **Status**: Accepted
- **Context**: High-entropy opaque OAuth credentials (authorization codes, access tokens, refresh tokens, client secrets) are vulnerable to full compromise if stored in plaintext in database backups or read replicas. Replay attacks also threaten bearer/code exchanges.
- **Decision**: Persist only SHA-256 hex digests plus a short non-secret display prefix (`token_prefix`), never plaintext credentials. Use slow password hashing only for human-chosen passwords — high-entropy CSPRNG tokens (`secrets.token_urlsafe(32)`) gain no brute-force benefit from slow KDFs while hurting token-endpoint latency. Mark auth requests and authorization codes single-use, rotate refresh tokens on every use, and immediately revoke the entire grant and all issued tokens upon code replay or rotated refresh-token reuse.
- **Consequences**: Read-only database disclosure does not yield usable credentials, verification stays fast and constant-time-safe, and stolen refresh tokens or replayed codes fail loudly by invalidating the session grant.

## ADR-005: Pure ASGI `EdgeSecurityMiddleware` Over `BaseHTTPMiddleware`

- **Status**: Accepted
- **Context**: Starlette's `BaseHTTPMiddleware` spawns an extra task group and buffers response bodies, which interferes with streaming/SSE responses, propagates exceptions inconsistently, and adds measurable per-request overhead.
- **Decision**: Implement both `EdgeSecurityMiddleware` and `PublicOAuthCorsMiddleware` as pure ASGI callables operating directly on `(scope, receive, send)`. Track `response_started` so unhandled exceptions before headers are sent produce a masked `500` JSON body carrying `X-Request-ID` and security headers, while mid-stream exceptions are re-raised cleanly. Always reset `request_id_ctx` in `finally` and pass non-HTTP scopes straight through.
- **Consequences**: Streaming and WebSocket scopes work with zero buffering overhead, correlation IDs never leak across tasks, and error responses retain edge security headers consistently.

## ADR-006: Process-Local Bounded Resilience Primitives

- **Status**: Accepted
- **Context**: Requiring Redis or an external service mesh just to use a core FastAPI library introduces heavy operational coupling for small and medium deployments.
- **Decision**: Ship bounded, zero-dependency in-process primitives: thread-safe (`threading.Lock`) `SlidingWindowRateLimiter` (capped at `max_keys=4096` with stale-then-oldest eviction) and `CircuitBreaker` (monotonic clock, single half-open probe, `abort_probe()` on cancellation). Expose clock injection and `reset_*()` helpers for deterministic testing.
- **Consequences**: Deployments get immediate DoS/blast-radius protection and bounded memory with zero extra infrastructure. Multi-replica deployments requiring global rate quotas should layer edge/gateway or shared-store rate limiting alongside these primitives.

## ADR-007: Dual Sync + Async SQLAlchemy Support (Non-Blocking Threadpool, Per-Session Lock & Single-Flight Readiness)

- **Status**: Accepted
- **Context**: FastAPI services adopt either async (`AsyncSession`) or synchronous (`Session`, typically `sessionmaker(autocommit=False, autoflush=False)` with default `expire_on_commit=True`) SQLAlchemy 2.0 stacks. Running blocking sync SQLAlchemy calls directly on the asyncio event loop stalls concurrent requests, while forcing sync hosts to bridge coroutine-only helpers via `anyio.from_thread.run(...)` risks threadpool token exhaustion deadlocks under load. Similarly, a naive threadpool `/readyz` probe can race with FastAPI dependency teardown (`Session.close()`) on timeout or pile up hung worker threads when the database stalls.
- **Decision**:
  - **Strict `isinstance(db, Session)` dispatch**: Both `fastapi_core.oauth` and `fastapi_core.observability.health` branch to sync handling strictly when `isinstance(db, Session)`. `AsyncSession` instances and duck-typed async fakes stay on the untouched async path.
  - **Per-session locked threadpool & `expire_on_commit=True` safety**: `OAuthService` offloads sync `Session` operations via `starlette.concurrency.run_in_threadpool` serialized by a per-`Session` `threading.Lock` stored in `db.info`. Sync `Result`/`ScalarResult` rows are materialized (`.first()` / `.all()`) inside the worker thread, scalar fields needed after rollback/commit are captured into locals beforehand, and sync commits temporarily set `db.expire_on_commit = False` (restored in `finally` under the lock) so subsequent ORM attribute reads never trigger lazy-load SQL on the event loop.
  - **Pure-sync governance helpers**: Provide `revoke_all_user_grants_sync` and `cleanup_user_oauth_records_sync` (direct sync execution, no threadpool or lock, caller commits) as the single source of truth, with the async functions' `Session` branches delegating to them via `_run_sync_db`. Sync services and `def` routes call the `*_sync` helpers directly without re-entering the threadpool.
  - **Isolated `Engine.connect()` + single-flight `/readyz` guard**: `create_health_router` executes sync readiness probes via `asyncio.wait_for(anyio.to_thread.run_sync(..., abandon_on_cancel=True), timeout=...)` using an isolated `Engine.connect()` connection when safe (avoiding cross-thread `Session.close()` races on timeout) and falling back to in-thread `db.execute(...)` for transactional, connection-bound, or `execute`-overridden sessions. A per-router single-flight guard returns a fast `503` if a prior sync probe is still running so a hung database cannot exhaust the worker threadpool.
- **Consequences**: Existing `AsyncSession` callers experience zero behavioral drift or overhead; sync `Session` hosts gain non-blocking OAuth 2.1, transactional sync user-lifecycle helpers, and bounded `/readyz` probes. Requires `anyio>=4.1.0,<5.0.0` as an explicit runtime dependency for `abandon_on_cancel=True`. Hosts should provide one `Session` per request (sharing a sync `Session` across concurrent tasks serializes on the per-session lock), and an `async def lookup_principal` given a sync `Session` is awaited on the event loop and therefore must not perform blocking I/O.

## ADR-008: Modular OAuth Internals, Re-Read Refresh Race Classification & Fail-Fast Resource Path Guard

- **Status**: Accepted
- **Context**: As `fastapi_core.oauth` grew, `service.py` combined cryptography, validation, sync session bridging, user lifecycle helpers, and OAuth 2.1 state transitions in one large file. In addition, three subtle correctness/ergonomics gaps existed: (1) splitting sync vs. async business logic into separate state machines risks security drift across code paths, (2) treating every failed atomic refresh-token `UPDATE ... RETURNING` as refresh-token reuse can falsely revoke an active grant when a concurrent revocation, expiration, or deletion wins the race, and (3) a mismatch between `OAuthWiring.resource_path` (route/CORS registration) and `OAuthSettings.resource_path` (RFC 9728/8707 metadata and token binding) previously failed silently with broken discovery/validation at runtime.
- **Decision**:
  - **Focused internal modules with full compatibility re-exports**: Split `service.py` internals into `_crypto.py`, `_validators.py`, `_sync.py`, `lifecycle.py`, and zero-dependency `challenge.py` (`build_bearer_challenge`), while re-exporting all previously importable symbols from both `fastapi_core.oauth` and `fastapi_core.oauth.service`. Preserve `OAuthService`'s single async business-logic implementation over `_db_*` dispatch instead of duplicating a separate sync state machine.
  - **Rollback + re-read refresh race classification**: Mirror `exchange_authorization_code` when `refresh_access_token`'s atomic rotation update returns no row (`rotated_id is None`): roll back, re-read the token row, and revoke the full grant only when `fresh.rotated_at is not None`. Concurrent revocation (`revoked_at is not None`), expiry (`expires_at <= now`), and missing/deleted rows return their specific `invalid_grant` errors without triggering reuse revocation.
  - **Runtime `resource_path` consistency guard**: Precompute `_normalize_resource_path(wiring.resource_path)` inside `create_oauth_routers` and wrap `Depends(wiring.get_oauth_settings)` in an internal dependency function that validates `_normalize_resource_path(oauth_settings.resource_path)` on every route across `public_router`, `api_router`, and `admin_router`, raising `RuntimeError` on mismatch while keeping `app.dependency_overrides[wiring.get_oauth_settings]` intact.
- **Consequences**: `fastapi_core.oauth` remains self-contained (zero cross-package imports) and easy to audit with a single source of truth for security checks across sync and async sessions, concurrent refresh races no longer cause false grant revocations, and `resource_path` misconfigurations fail fast without breaking FastAPI DI overrides.

## ADR-009: Thread-Safe Circuit Breaker, Strict Registry Conflict Detection & Bounded `Retry-After` Backoff

- **Status**: Accepted
- **Context**: Applications mixing async routes with worker threads or sync tasks can touch `CircuitBreaker` and `_circuit_breakers` concurrently; without locks, half-open probe admission or registry mutations can race. Furthermore, silently ignoring differing `failure_threshold`/`recovery_sec` passed to `get_circuit_breaker` hides configuration bugs, and fixed-interval retries without backoff, jitter, or `429 Retry-After` handling amplify upstream thundering herds while unbounded `Retry-After` headers can stall worker coroutines indefinitely.
- **Decision**:
  - **Isolated, locked circuit breaker & registry**: Move `CircuitBreaker`, `UpstreamUnavailableError`, `get_circuit_breaker`, and `reset_circuit_breakers` into `fastapi_core.resilience.circuit_breaker` (re-exported from both `resilience.http` and `resilience`). Guard every `CircuitBreaker` state read/write (including new `reset()`) with a per-instance `threading.Lock`, and guard the global registry with `_registry_lock`.
  - **Strict conflict detection with `None` reuse**: Change `get_circuit_breaker(name, *, failure_threshold=None, recovery_sec=None)` so omitting arguments reuses any custom-configured breaker (as `request_with_resilience` does), while passing explicit arguments that conflict with an existing breaker raises `ValueError`.
  - **Backwards-compatible exponential backoff, jitter & capped `Retry-After`**: Add `backoff_factor` (default `1.0`), `max_backoff_sec` (default `None`), `jitter_sec` (default `0.0`), `respect_retry_after` (default `True`), and `max_retry_after_sec` (default `5.0`) to `request_with_resilience`, validating all numeric parameters up-front before `breaker.before_call()`. On retryable `429` responses, honor valid finite non-negative numeric delta-seconds `Retry-After` headers capped at `max_retry_after_sec`, falling back to computed backoff on missing, HTTP-date, negative, or malformed headers.
- **Consequences**: Existing callers keep identical v0.2.0 defaults and import paths, concurrent thread/task access to circuit breakers is race-free, registry misconfigurations surface immediately, and retry storms are damped safely without allowing upstream headers to pin request latency unboundedly.

## ADR-010: Formatter-Aware Log Secret Redaction, Fail-Closed Origin Helpers & Zero-MCP OpenAPI Pruning

- **Status**: Accepted
- **Context**: Three recurring host-application concerns kept being re-implemented inconsistently: (1) redacting `Bearer` tokens, `?token=` URLs, and app-specific token prefixes from logs without missing secrets inside formatted `exc_info` tracebacks or `stack_info`, (2) validating canonical HTTP(S) origins and resolving public origins behind reverse proxies without silently falling back to untrusted `Host` headers in strict contexts, and (3) producing slim OpenAPI schemas for agent/tool consumers without pulling in an `mcp` SDK dependency or mutating FastAPI's cached `app.openapi()` dictionary.
- **Decision**:
  - **Filter + formatter secret redaction**: Provide `redact_secrets`, `SecretRedactionFilter`, redaction-aware `JsonLogFormatter`, and `configure_logging(..., redact_secrets=False, token_prefixes=())`. Apply redaction in both the filter (rewriting messages, `exc_text`, and `stack_info`) and the formatter (both JSON and an internal dev redacting formatter) so chained exceptions and tracebacks are guaranteed sanitized regardless of how a record is emitted.
  - **Dedicated `fastapi_core.security.origin` helpers**: Expose `validate_http_origin` (rejecting control chars, whitespace, userinfo, query, fragment, optional path/non-HTTPS rules with loopback exception) and `@overload`-typed `resolve_public_origin(..., fail_closed=...)` in `security.origin` so host apps share strict origin handling without violating `oauth/`'s zero-cross-package-import boundary.
  - **Zero-MCP `fastapi_core.openapi` subpackage**: Implement non-mutating deep-copy schema pruning (`prune_unreferenced_schemas`, `prune_openapi_schema`, `build_pruned_openapi_schema`) using only FastAPI's built-in `get_openapi`, with boundary-aware prefix filtering, `<= 64`-char `operationId` shortening/deduplication, optional `HTTPBearer` security injection, and cycle-safe recursive `$ref` pruning.
- **Consequences**: Secret redaction is opt-in and safe across both JSON and dev logs, origin validation and fail-closed resolution are statically type-checked and reusable, and slim OpenAPI generation requires zero extra runtime dependencies.


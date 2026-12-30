# AGENTS.md

Repository guide for AI coding agents and human contributors working on `fastapi-core`.

## Overview

`fastapi-core` (`v0.3.0`, MIT License, Python `>=3.11`) is a reusable, framework-native FastAPI core library distributed with a `src/` layout (`import fastapi_core`) and PEP 561 type information (`py.typed`).

It exposes five cohesive subpackages built strictly from native FastAPI primitives (`Depends` factories, pure ASGI middleware, and `APIRouter` factories) with zero custom route decorators:

- `fastapi_core.oauth` — decoupled MCP OAuth 2.1 Authorization Server, RFC 9728 `WWW-Authenticate` challenge builder, and dynamic SQLAlchemy model factory (sync + async SQLAlchemy 2.0)
- `fastapi_core.security` — outbound SSRF guards (`ssrf`), bounded sliding-window rate limiting (`ratelimit`), pure ASGI edge security / request-ID middleware (`headers`), and HTTP origin validation/resolution (`origin`)
- `fastapi_core.resilience` — thread-safe circuit breaker (`circuit_breaker`) and event-loop-aware shared `httpx.AsyncClient` with bounded retry/backoff/`Retry-After` helper (`http`)
- `fastapi_core.observability` — request-correlated JSON/dev logging with optional secret redaction (`logging`) and liveness/readiness probe router factory (`health`)
- `fastapi_core.openapi` — zero-MCP OpenAPI schema pruning, `operationId` normalization/deduplication, and `HTTPBearer` security injection (`prune`)

## Repository Layout

```text
.
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── AGENTS.md
├── LICENSE
├── README.md
├── docs/
│   ├── DECISIONS.md
│   └── SPEC.md
├── pyproject.toml
├── src/fastapi_core/
│   ├── __init__.py
│   ├── py.typed
│   ├── oauth/
│   │   ├── __init__.py
│   │   ├── _crypto.py
│   │   ├── _sync.py
│   │   ├── _validators.py
│   │   ├── challenge.py
│   │   ├── config.py
│   │   ├── lifecycle.py
│   │   ├── middleware.py
│   │   ├── models.py
│   │   ├── router.py
│   │   ├── schemas.py
│   │   └── service.py
│   ├── security/
│   │   ├── __init__.py
│   │   ├── headers.py
│   │   ├── origin.py
│   │   ├── ratelimit.py
│   │   └── ssrf.py
│   ├── resilience/
│   │   ├── __init__.py
│   │   ├── circuit_breaker.py
│   │   └── http.py
│   ├── observability/
│   │   ├── __init__.py
│   │   ├── health.py
│   │   └── logging.py
│   └── openapi/
│       ├── __init__.py
│       └── prune.py
└── tests/
    ├── test_headers.py
    ├── test_health.py
    ├── test_http_resilience.py
    ├── test_logging.py
    ├── test_oauth.py
    ├── test_oauth_sync.py
    ├── test_openapi.py
    ├── test_origin.py
    ├── test_ratelimit.py
    └── test_ssrf.py
```

## Package Boundaries & Rules

- **Zero cross-package imports inside `oauth/`**: `src/fastapi_core/oauth/` must remain completely self-contained with zero imports from other `fastapi_core.*` subpackages (enforced via AST test in `tests/test_oauth.py`).
- **Native FastAPI composition only**: Use `Depends(...)`, pure ASGI middleware (`__call__(scope, receive, send)`), and router factories. Do not introduce custom route decorators or Starlette `BaseHTTPMiddleware`.
- **Fail-closed defaults**: Keep defaults safe without extra configuration — e.g., `OAuthSettings.frontend_base_url = None`, required `rate_limit_*` fields on `OAuthWiring`, `trust_env=False` on the shared `httpx.AsyncClient`, strict `is_global` SSRF filtering, and `trusted_proxy_hops=0` for `X-Forwarded-For` parsing.
- **Public-repo neutrality**: Keep code, tests, comments, and documentation generic and reusable. Never add host-application names, domain-specific terminology, personal handles, real emails, or secrets. Use placeholder examples such as `example-api`, `app_cid_`, `app_pat_`, `https://api.example.com`, and `https://app.example.com`.
- **Strict typing & warnings**: Maintain Python 3.11+ compatibility, full type annotations (`disallow_untyped_defs = true`, `strict_equality = true`, `pydantic.mypy`), and zero deprecation warnings in tests (`filterwarnings = ["error::DeprecationWarning"]`).

## Verified Commands

Run all commands from the repository root with `uv`:

```bash
uv sync --frozen --extra dev
uv run ruff check .
uv run mypy src tests
uv run pytest -q
uv build
```

CI (`.github/workflows/ci.yml`) runs these checks across Python `3.11` and `3.12` with `permissions: contents: read` and SHA-pinned GitHub Actions. Tagged releases (`v*`) run `.github/workflows/release.yml`, verifying the test matrix and version tag parity before building and attaching wheel/sdist artifacts to a GitHub Release.

## Spec-Driven Development (SDD) Sync Rule

Before modifying public APIs, defaults, HTTP contracts, database schemas, or security invariants:

1. Read [docs/SPEC.md](docs/SPEC.md) and [docs/DECISIONS.md](docs/DECISIONS.md).
2. Update [docs/SPEC.md](docs/SPEC.md) in the same change whenever behavior, signatures, defaults, or table schemas change.
3. Record new architectural trade-offs or superseding choices in [docs/DECISIONS.md](docs/DECISIONS.md).
4. Keep [README.md](README.md) quickstart and migration snippets aligned with the implemented APIs.

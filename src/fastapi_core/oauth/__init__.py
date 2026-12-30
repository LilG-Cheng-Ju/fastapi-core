"""Decoupled MCP OAuth 2.1 authorization server package."""

from fastapi_core.oauth.challenge import build_bearer_challenge
from fastapi_core.oauth.config import (
    DbDependency,
    DbSession,
    OAuthPrincipal,
    OAuthSettings,
    OAuthWiring,
    OriginResolverFn,
    PrincipalDependency,
    PrincipalLookupFn,
    RateLimitDependency,
    SettingsDependency,
)
from fastapi_core.oauth.lifecycle import (
    cleanup_user_oauth_records,
    cleanup_user_oauth_records_sync,
    revoke_all_user_grants,
    revoke_all_user_grants_sync,
)
from fastapi_core.oauth.middleware import (
    PublicOAuthCorsMiddleware,
    build_public_oauth_cors_paths,
)
from fastapi_core.oauth.models import OAuthModels, create_oauth_models
from fastapi_core.oauth.router import OAuthRouters, create_oauth_routers
from fastapi_core.oauth.service import (
    OAuthProtocolError,
    OAuthService,
    compute_pkce_s256,
    generate_prefixed_token,
    hash_secret,
    verify_pkce_s256,
)

__all__ = [
    "DbDependency",
    "DbSession",
    "OAuthModels",
    "OAuthPrincipal",
    "OAuthProtocolError",
    "OAuthRouters",
    "OAuthService",
    "OAuthSettings",
    "OAuthWiring",
    "OriginResolverFn",
    "PrincipalDependency",
    "PrincipalLookupFn",
    "PublicOAuthCorsMiddleware",
    "RateLimitDependency",
    "SettingsDependency",
    "build_bearer_challenge",
    "build_public_oauth_cors_paths",
    "cleanup_user_oauth_records",
    "cleanup_user_oauth_records_sync",
    "compute_pkce_s256",
    "create_oauth_models",
    "create_oauth_routers",
    "generate_prefixed_token",
    "hash_secret",
    "revoke_all_user_grants",
    "revoke_all_user_grants_sync",
    "verify_pkce_s256",
]

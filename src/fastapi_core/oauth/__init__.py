"""Decoupled MCP OAuth 2.1 authorization server package."""

from fastapi_core.oauth.config import (
    DbDependency,
    OAuthPrincipal,
    OAuthSettings,
    OAuthWiring,
    OriginResolverFn,
    PrincipalDependency,
    PrincipalLookupFn,
    RateLimitDependency,
    SettingsDependency,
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
    cleanup_user_oauth_records,
    compute_pkce_s256,
    generate_prefixed_token,
    hash_secret,
    revoke_all_user_grants,
    verify_pkce_s256,
)

__all__ = [
    "DbDependency",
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
    "build_public_oauth_cors_paths",
    "cleanup_user_oauth_records",
    "compute_pkce_s256",
    "create_oauth_models",
    "create_oauth_routers",
    "generate_prefixed_token",
    "hash_secret",
    "revoke_all_user_grants",
    "verify_pkce_s256",
]

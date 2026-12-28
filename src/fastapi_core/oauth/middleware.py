"""Scoped non-credentialed ASGI CORS middleware for public OAuth/MCP endpoints."""

from collections.abc import Sequence

from fastapi import Response, status
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_PUBLIC_OAUTH_ALLOW_HEADERS = (
    "Authorization, Content-Type, Accept, MCP-Protocol-Version, "
    "Mcp-Session-Id, X-Request-ID"
)
_PUBLIC_OAUTH_ALLOW_HEADERS_SET = frozenset(
    h.strip().lower() for h in _PUBLIC_OAUTH_ALLOW_HEADERS.split(",")
)
_PUBLIC_OAUTH_EXPOSE_HEADERS = (
    "WWW-Authenticate, Mcp-Session-Id, X-Request-ID, Retry-After"
)


def _normalize_resource_path(resource_path: str) -> str:
    """Normalize a resource path to a leading-slash form without trailing slashes."""
    stripped = resource_path.strip("/")
    return f"/{stripped}" if stripped else "/"


def _build_resource_uri(origin: str, resource_path: str) -> str:
    """Join an origin and normalized resource path without double/trailing slashes."""
    base = origin.rstrip("/")
    normalized = _normalize_resource_path(resource_path)
    return base if normalized == "/" else f"{base}{normalized}"


def _build_resource_metadata_path(resource_path: str) -> str:
    """Return the RFC 9728 protected-resource metadata path for a resource path."""
    normalized = _normalize_resource_path(resource_path)
    if normalized == "/":
        return "/.well-known/oauth-protected-resource"
    return f"/.well-known/oauth-protected-resource{normalized}"


def build_public_oauth_cors_paths(resource_path: str = "/mcp") -> dict[str, str]:
    """Return the path-to-methods map for public OAuth/MCP CORS handling."""
    normalized_resource_path = _normalize_resource_path(resource_path)
    resource_metadata_path = _build_resource_metadata_path(normalized_resource_path)
    paths: dict[str, str] = {
        "/.well-known/oauth-protected-resource": "GET, OPTIONS",
    }
    paths[resource_metadata_path] = "GET, OPTIONS"
    paths.update(
        {
            "/.well-known/oauth-authorization-server": "GET, OPTIONS",
            "/oauth/register": "POST, OPTIONS",
            "/oauth/token": "POST, OPTIONS",
            "/oauth/revoke": "POST, OPTIONS",
            normalized_resource_path: "POST, OPTIONS",
        }
    )
    return paths


class PublicOAuthCorsMiddleware:
    """Outermost non-credentialed CORS handler scoped strictly to OAuth/MCP paths."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_paths: dict[str, str],
        allow_headers: Sequence[str] | None = None,
        expose_headers: Sequence[str] | None = None,
    ) -> None:
        self.app = app
        self.allowed_paths = allowed_paths
        if allow_headers is None:
            self._allow_headers = _PUBLIC_OAUTH_ALLOW_HEADERS
            self._allow_headers_set = _PUBLIC_OAUTH_ALLOW_HEADERS_SET
        else:
            cleaned_allow = [h.strip() for h in allow_headers if h.strip()]
            self._allow_headers = ", ".join(cleaned_allow)
            self._allow_headers_set = frozenset(h.lower() for h in cleaned_allow)

        if expose_headers is None:
            self._expose_headers = _PUBLIC_OAUTH_EXPOSE_HEADERS
        else:
            cleaned_expose = [h.strip() for h in expose_headers if h.strip()]
            self._expose_headers = ", ".join(cleaned_expose)

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        allowed_methods = self.allowed_paths.get(path)
        if allowed_methods is None:
            await self.app(scope, receive, send)
            return

        raw_headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in scope.get("headers", [])
        }
        if "origin" not in raw_headers:
            await self.app(scope, receive, send)
            return

        if scope.get("method") == "OPTIONS":
            req_headers = raw_headers.get("access-control-request-headers", "")
            requested = [
                h.strip().lower() for h in req_headers.split(",") if h.strip()
            ]
            if any(h not in self._allow_headers_set for h in requested):
                resp = Response(
                    content="Disallowed CORS header",
                    status_code=status.HTTP_400_BAD_REQUEST,
                    media_type="text/plain",
                )
                await resp(scope, receive, send)
                return

            preflight = Response(
                status_code=status.HTTP_204_NO_CONTENT,
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": allowed_methods,
                    "Access-Control-Allow-Headers": self._allow_headers,
                    "Access-Control-Max-Age": "600",
                },
            )
            await preflight(scope, receive, send)
            return

        async def _send_with_public_cors(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Access-Control-Allow-Origin"] = "*"
                if self._expose_headers:
                    headers["Access-Control-Expose-Headers"] = self._expose_headers
                elif "access-control-expose-headers" in headers:
                    del headers["access-control-expose-headers"]
                if "access-control-allow-credentials" in headers:
                    del headers["access-control-allow-credentials"]
            await send(message)

        await self.app(scope, receive, _send_with_public_cors)

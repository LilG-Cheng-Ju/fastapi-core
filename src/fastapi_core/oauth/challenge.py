"""Zero-dependency RFC 9728 WWW-Authenticate Bearer challenge builder."""

import re

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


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


def _quote_auth_param(value: str) -> str:
    """Encode a value as an RFC 9110 quoted-string."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_bearer_challenge(
    *,
    origin: str | None = None,
    resource_path: str = "/mcp",
    error: str | None = None,
    error_description: str | None = None,
    scope: str | None = None,
) -> str:
    """Build an RFC 6750 / RFC 9728 ``WWW-Authenticate: Bearer`` header value.

    Rejects ASCII control characters (including CR, LF, and NUL) in any
    parameter with ``ValueError`` to prevent HTTP header injection.
    """
    for param_name, value in (
        ("origin", origin),
        ("resource_path", resource_path),
        ("error", error),
        ("error_description", error_description),
        ("scope", scope),
    ):
        if value is not None and _CONTROL_CHAR_RE.search(value):
            raise ValueError(f"{param_name} must not contain control characters")

    params: list[str] = []
    if error is not None and error.strip():
        params.append(f"error={_quote_auth_param(error)}")
    if error_description is not None and error_description.strip():
        params.append(f"error_description={_quote_auth_param(error_description)}")
    if scope is not None and scope.strip():
        params.append(f"scope={_quote_auth_param(scope)}")

    if origin is not None and origin.strip():
        clean_origin = origin.strip().rstrip("/")
        if clean_origin:
            metadata_url = (
                f"{clean_origin}"
                f"{_build_resource_metadata_path(resource_path.strip())}"
            )
            params.append(f"resource_metadata={_quote_auth_param(metadata_url)}")

    if not params:
        return "Bearer"
    return f"Bearer {', '.join(params)}"

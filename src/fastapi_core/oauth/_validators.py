"""Protocol error, URI/scope validators, and parsing helpers for OAuth 2.1."""

import base64
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

from fastapi import status
from fastapi.responses import JSONResponse

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SUPPORTED_AUTH_METHODS = frozenset(
    {"none", "client_secret_post", "client_secret_basic"}
)
_SUPPORTED_GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
_SUPPORTED_RESPONSE_TYPES = frozenset({"code"})
_MAX_REDIRECT_URIS = 10
_MAX_REDIRECT_URI_LENGTH = 1024
_MAX_CLIENT_NAME_LENGTH = 160
# Some OAuth clients and enterprise IdPs issue encrypted state tokens > 1 KB.
_MAX_STATE_LENGTH = 4096
_IGNORED_STANDARD_SCOPES = frozenset({"offline_access", "openid", "profile", "email"})


class OAuthProtocolError(Exception):
    """RFC 6749 / RFC 7591 OAuth error serialized as {"error", "error_description"}."""

    def __init__(
        self,
        error: str,
        error_description: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(error_description)
        self.error = error
        self.error_description = error_description
        self.status_code = status_code
        self.headers = headers or {}

    def to_json_response(self) -> JSONResponse:
        headers = {
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            **self.headers,
        }
        return JSONResponse(
            status_code=self.status_code,
            content={
                "error": self.error,
                "error_description": self.error_description,
            },
            headers=headers,
        )


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def sanitize_client_name(raw: Any, *, default: str | None = None) -> str:
    """Strip control characters and validate client_name bounds."""
    if raw is None:
        if default is not None:
            return default
        raise OAuthProtocolError(
            "invalid_client_metadata", "client_name is required"
        )
    if not isinstance(raw, str):
        raise OAuthProtocolError(
            "invalid_client_metadata", "client_name must be a string"
        )
    cleaned = _CONTROL_CHAR_RE.sub("", raw).strip()
    if not cleaned:
        if default is not None:
            return default
        raise OAuthProtocolError(
            "invalid_client_metadata", "client_name cannot be blank"
        )
    if len(cleaned) > _MAX_CLIENT_NAME_LENGTH:
        raise OAuthProtocolError(
            "invalid_client_metadata",
            f"client_name must be at most {_MAX_CLIENT_NAME_LENGTH} characters",
        )
    return cleaned


def validate_redirect_uri(uri: Any) -> str:
    """Strictly validate redirect URI (HTTPS or loopback HTTP, no fragment/wildcard)."""
    if not isinstance(uri, str) or not uri:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri must be a non-empty string"
        )
    if len(uri) > _MAX_REDIRECT_URI_LENGTH:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri exceeds maximum length"
        )
    if _CONTROL_CHAR_RE.search(uri) or any(ch.isspace() for ch in uri):
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri contains invalid characters"
        )
    if "*" in uri:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri must not contain wildcards"
        )
    if "#" in uri:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri must not contain a fragment"
        )

    parsed = urlsplit(uri)
    if parsed.fragment:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri must not contain a fragment"
        )
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri must not contain userinfo"
        )
    try:
        _ = parsed.port
    except ValueError as exc:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uri has an invalid port"
        ) from exc

    hostname = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        if not hostname:
            raise OAuthProtocolError(
                "invalid_redirect_uri", "https redirect_uri requires a host"
            )
        return uri
    if parsed.scheme == "http":
        if hostname in _LOOPBACK_HOSTS:
            return uri
        raise OAuthProtocolError(
            "invalid_redirect_uri",
            "http redirect_uri is only allowed for loopback hosts "
            "(localhost, 127.0.0.1, ::1)",
        )
    raise OAuthProtocolError(
        "invalid_redirect_uri",
        "redirect_uri must use https:// or loopback http://",
    )


def validate_redirect_uris(raw_uris: Any) -> list[str]:
    """Validate and deduplicate a non-empty list of redirect URIs (max 10)."""
    if not isinstance(raw_uris, list) or not raw_uris:
        raise OAuthProtocolError(
            "invalid_redirect_uri", "redirect_uris must be a non-empty list"
        )
    if len(raw_uris) > _MAX_REDIRECT_URIS:
        raise OAuthProtocolError(
            "invalid_redirect_uri",
            f"At most {_MAX_REDIRECT_URIS} redirect_uris are permitted",
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for entry in raw_uris:
        valid = validate_redirect_uri(entry)
        if valid not in seen:
            seen.add(valid)
            deduped.append(valid)
    return deduped


def redirect_uri_matches(candidate: str, registered_uris: list[str]) -> bool:
    """Match redirect_uri exactly, plus RFC 8252 §7.3 dynamic loopback port matching."""
    try:
        validate_redirect_uri(candidate)
    except OAuthProtocolError:
        return False

    if candidate in registered_uris:
        return True

    parsed_cand = urlsplit(candidate)
    cand_host = (parsed_cand.hostname or "").lower()
    if parsed_cand.scheme != "http" or cand_host not in _LOOPBACK_HOSTS:
        return False

    for reg in registered_uris:
        parsed_reg = urlsplit(reg)
        reg_host = (parsed_reg.hostname or "").lower()
        if (
            parsed_reg.scheme == "http"
            and reg_host == cand_host
            and parsed_reg.path == parsed_cand.path
            and parsed_reg.query == parsed_cand.query
        ):
            return True
    return False


def append_query_params(base_uri: str, params: dict[str, str]) -> str:
    """Append OAuth response parameters to a validated redirect_uri cleanly."""
    parts = urlsplit(base_uri)
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    query_pairs.extend(params.items())
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_pairs), "")
    )


def parse_scope_string(
    raw_scope: str | None,
    *,
    allowed_scopes: tuple[str, ...] | list[str],
    default_if_empty: bool = True,
    drop_unknown: bool = False,
) -> list[str]:
    """Parse space-separated scopes, ignoring standard OIDC/offline scopes."""
    allowed_set = set(allowed_scopes)
    if raw_scope is None:
        return list(allowed_scopes) if default_if_empty else []

    tokens = [tok for tok in raw_scope.strip().split() if tok]
    filtered: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if tok in _IGNORED_STANDARD_SCOPES:
            continue
        if tok not in allowed_set:
            if drop_unknown:
                continue
            raise OAuthProtocolError(
                "invalid_scope", f"Unsupported scope requested: {tok}"
            )
        if tok not in seen:
            seen.add(tok)
            filtered.append(tok)

    if not filtered and default_if_empty:
        return list(allowed_scopes)
    return filtered


def parse_basic_auth_header(auth_header: str) -> tuple[str, str]:
    """Decode RFC 6749 §2.3.1 HTTP Basic client credentials."""
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        raise OAuthProtocolError(
            "invalid_client",
            "Malformed Authorization header",
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": 'Basic realm="OAuth"'},
        )
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
    except Exception as exc:
        raise OAuthProtocolError(
            "invalid_client",
            "Invalid Basic authorization encoding",
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": 'Basic realm="OAuth"'},
        ) from exc
    if ":" not in decoded:
        raise OAuthProtocolError(
            "invalid_client",
            "Invalid Basic authorization credentials",
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": 'Basic realm="OAuth"'},
        )
    raw_id, raw_secret = decoded.split(":", 1)
    return unquote_plus(raw_id), unquote_plus(raw_secret)

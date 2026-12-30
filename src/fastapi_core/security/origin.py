"""Canonical HTTP origin validation and proxy-aware public origin resolution."""

import re
from typing import Literal, overload
from urllib.parse import urlsplit

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def validate_http_origin(
    value: str,
    *,
    field_name: str = "origin",
    allow_path: bool = False,
    require_https: bool = False,
    allow_http_loopback: bool = True,
) -> str:
    """Validate and normalize an HTTP(S) origin string."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{field_name} must not contain control characters")

    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty")
    if any(ch.isspace() for ch in stripped):
        raise ValueError(f"{field_name} must not contain whitespace")

    cleaned = stripped.rstrip("/")
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"{field_name} must use http:// or https://")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{field_name} must include a valid host")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError(f"{field_name} must not contain userinfo")

    if parsed.netloc.endswith(":"):
        raise ValueError(f"{field_name} has an invalid port")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} has an invalid port") from exc

    if parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned:
        raise ValueError(f"{field_name} must not contain query or fragment")

    if not allow_path and parsed.path:
        raise ValueError(f"{field_name} must be a canonical origin without a path")

    if require_https and scheme == "http":
        is_loopback = parsed.hostname.lower() in _LOOPBACK_HOSTS
        if not (allow_http_loopback and is_loopback):
            raise ValueError(f"{field_name} must use https://")

    return f"{scheme}://{parsed.netloc}{parsed.path}"


@overload
def resolve_public_origin(
    base_url: str,
    forwarded_proto: str | None = None,
    *,
    public_base_url: str | None = None,
    fail_closed: Literal[False] = False,
) -> str: ...


@overload
def resolve_public_origin(
    base_url: str,
    forwarded_proto: str | None = None,
    *,
    public_base_url: str | None = None,
    fail_closed: Literal[True],
) -> str | None: ...


@overload
def resolve_public_origin(
    base_url: str,
    forwarded_proto: str | None = None,
    *,
    public_base_url: str | None = None,
    fail_closed: bool,
) -> str | None: ...


def resolve_public_origin(
    base_url: str,
    forwarded_proto: str | None = None,
    *,
    public_base_url: str | None = None,
    fail_closed: bool = False,
) -> str | None:
    """Resolve the public origin, preferring explicit config and HTTPS upgrades."""
    if public_base_url is not None:
        cleaned_public = public_base_url.strip().rstrip("/")
        if cleaned_public:
            return cleaned_public
    if fail_closed:
        return None

    base = base_url.strip().rstrip("/")
    proto = (forwarded_proto or "").split(",")[0].strip().lower()
    if proto == "https" and base.lower().startswith("http://"):
        return "https://" + base[len("http://") :]
    return base


__all__ = [
    "resolve_public_origin",
    "validate_http_origin",
]

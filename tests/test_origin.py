"""Unit tests for canonical HTTP origin validation and public origin resolution."""

import pytest

from fastapi_core.security import resolve_public_origin, validate_http_origin


def test_validate_http_origin_normalizes_valid_origins() -> None:
    assert (
        validate_http_origin("  HTTPS://api.example.com/  ")
        == "https://api.example.com"
    )
    assert (
        validate_http_origin("http://localhost:8000///")
        == "http://localhost:8000"
    )
    assert validate_http_origin("https://[::1]:8443/") == "https://[::1]:8443"
    assert validate_http_origin("http://127.0.0.1:8080") == "http://127.0.0.1:8080"


def test_validate_http_origin_path_control() -> None:
    with pytest.raises(ValueError, match="public_url must be a canonical origin"):
        validate_http_origin(
            "https://api.example.com/v1",
            field_name="public_url",
        )

    assert (
        validate_http_origin(
            "https://api.example.com/v1/",
            allow_path=True,
        )
        == "https://api.example.com/v1"
    )


def test_validate_http_origin_require_https_and_loopback() -> None:
    assert (
        validate_http_origin("https://api.example.com", require_https=True)
        == "https://api.example.com"
    )
    assert (
        validate_http_origin("http://localhost:8000", require_https=True)
        == "http://localhost:8000"
    )
    assert (
        validate_http_origin("http://LOCALHOST:3000", require_https=True)
        == "http://LOCALHOST:3000"
    )
    assert (
        validate_http_origin("http://127.0.0.1:8000", require_https=True)
        == "http://127.0.0.1:8000"
    )
    assert (
        validate_http_origin("http://[::1]:8000", require_https=True)
        == "http://[::1]:8000"
    )

    with pytest.raises(ValueError, match="api_origin must use https://"):
        validate_http_origin(
            "http://api.example.com",
            field_name="api_origin",
            require_https=True,
        )

    for loopback_url in (
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://[::1]:8000",
    ):
        with pytest.raises(ValueError, match="origin must use https://"):
            validate_http_origin(
                loopback_url,
                require_https=True,
                allow_http_loopback=False,
            )

    assert (
        validate_http_origin(
            "https://[::1]:8443",
            require_https=True,
            allow_http_loopback=False,
        )
        == "https://[::1]:8443"
    )


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        "/",
        "ftp://api.example.com",
        "javascript:alert(1)",
        "api.example.com",
        "https://",
        "http:///path",
        "https://user:pass@api.example.com",
        "https://user@api.example.com",
        "https://@api.example.com",
        "https://api.example.com?a=1",
        "https://api.example.com?",
        "https://api.example.com#frag",
        "https://api.example.com#",
        "https://api.example.com\n",
        "https://api.example.com\r\nX-Injected: 1",
        "https://api.example.com\x00",
        "https://api.example.com\x7f",
        "https://api. example.com",
        "https://api.example.com:",
        "https://[::1]:",
        "https://api.example.com:99999",
        "https://api.example.com:abc",
        "http://[::1",
    ],
)
def test_validate_http_origin_rejects_invalid_inputs(bad_value: str) -> None:
    with pytest.raises(ValueError):
        validate_http_origin(bad_value)


def test_validate_http_origin_rejects_non_string() -> None:
    with pytest.raises(ValueError, match="origin must be a string"):
        validate_http_origin(123)  # type: ignore[arg-type]


def test_resolve_public_origin_precedence_upgrade_and_fail_closed() -> None:
    # public_base_url takes precedence over base_url and forwarded_proto
    resolved: str = resolve_public_origin(
        "http://internal.local:8000/",
        "http",
        public_base_url="  https://api.example.com/  ",
    )
    assert resolved == "https://api.example.com"

    # x-forwarded-proto upgrades http:// to https://
    assert (
        resolve_public_origin("http://api.example.com/", "https")
        == "https://api.example.com"
    )
    assert (
        resolve_public_origin("HTTP://api.example.com/", "https, http")
        == "https://api.example.com"
    )

    # First comma-separated entry controls upgrade; never downgrades https://
    assert (
        resolve_public_origin("http://api.example.com/", "http, https")
        == "http://api.example.com"
    )
    assert (
        resolve_public_origin("https://api.example.com/", "http")
        == "https://api.example.com"
    )

    # Blank or slash-only public_base_url falls back to base_url when fail_closed=False
    assert (
        resolve_public_origin(
            "http://api.example.com/",
            "https",
            public_base_url="   ",
            fail_closed=False,
        )
        == "https://api.example.com"
    )
    assert (
        resolve_public_origin(
            "http://api.example.com/",
            "https",
            public_base_url="///",
            fail_closed=False,
        )
        == "https://api.example.com"
    )

    # fail_closed=True returns None when public_base_url is unset, blank, or slash-only
    assert (
        resolve_public_origin(
            "https://api.example.com/",
            "https",
            public_base_url=None,
            fail_closed=True,
        )
        is None
    )
    assert (
        resolve_public_origin(
            "https://api.example.com/",
            "https",
            public_base_url="  ",
            fail_closed=True,
        )
        is None
    )
    assert (
        resolve_public_origin(
            "https://api.example.com/",
            "https",
            public_base_url="///",
            fail_closed=True,
        )
        is None
    )
    assert (
        resolve_public_origin(
            "http://internal.local:8000/",
            None,
            public_base_url="https://api.example.com/",
            fail_closed=True,
        )
        == "https://api.example.com"
    )

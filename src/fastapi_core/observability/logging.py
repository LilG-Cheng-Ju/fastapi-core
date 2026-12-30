"""Structured logging configuration, secret redaction, and request ID context."""

import json
import logging
import re
import sys
import traceback
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import lru_cache
from types import TracebackType
from typing import TextIO

DEFAULT_REDACTION_REPLACEMENT = "[REDACTED]"

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_QUERY_TOKEN_RE = re.compile(r"""([?&]token=)[^&\s"']+""", re.IGNORECASE)

request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")


def get_request_id() -> str:
    """Return the active HTTP request correlation ID, or '-' outside requests."""
    return request_id_ctx.get()


@lru_cache(maxsize=64)
def _compile_prefix_pattern(prefixes: tuple[str, ...]) -> re.Pattern[str]:
    escaped = "|".join(re.escape(prefix) for prefix in prefixes)
    return re.compile(rf"(?<![A-Za-z0-9_])({escaped})[A-Za-z0-9_-]+")


def redact_secrets(
    text: str,
    *,
    token_prefixes: tuple[str, ...] = (),
    replacement: str = DEFAULT_REDACTION_REPLACEMENT,
) -> str:
    """Redact Bearer tokens, query-string tokens, and custom token prefixes."""
    if not text:
        return text

    sanitized = _BEARER_RE.sub(lambda m: f"{m.group(1)}{replacement}", text)
    sanitized = _QUERY_TOKEN_RE.sub(lambda m: f"{m.group(1)}{replacement}", sanitized)

    normalized_prefixes = tuple(
        sorted({p for p in token_prefixes if p}, key=lambda p: (-len(p), p))
    )
    if normalized_prefixes:
        pattern = _compile_prefix_pattern(normalized_prefixes)
        sanitized = pattern.sub(lambda m: f"{m.group(1)}{replacement}", sanitized)

    return sanitized


def _resolve_exc_info_tuple(
    exc_info: object,
) -> (
    tuple[type[BaseException], BaseException, TracebackType | None]
    | tuple[None, None, None]
):
    if exc_info is True:
        return sys.exc_info()
    if isinstance(exc_info, BaseException):
        return (type(exc_info), exc_info, exc_info.__traceback__)
    if isinstance(exc_info, tuple) and len(exc_info) == 3:
        exc_type, exc_value, exc_tb = exc_info
        if isinstance(exc_type, type) and issubclass(exc_type, BaseException):
            return (exc_type, exc_value, exc_tb)
    return (None, None, None)


class SecretRedactionFilter(logging.Filter):
    """Logging filter that redacts secrets from log messages, tracebacks, and stacks."""

    def __init__(
        self,
        *,
        token_prefixes: tuple[str, ...] = (),
        replacement: str = DEFAULT_REDACTION_REPLACEMENT,
    ) -> None:
        super().__init__()
        self._token_prefixes = token_prefixes
        self._replacement = replacement

    def redact(self, text: str) -> str:
        """Redact configured secret patterns from a text string."""
        return redact_secrets(
            text,
            token_prefixes=self._token_prefixes,
            replacement=self._replacement,
        )

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        sanitized = self.redact(message)
        if sanitized != message:
            record.msg = sanitized
            record.args = ()

        if record.exc_info:
            exc_tuple = _resolve_exc_info_tuple(record.exc_info)
            if exc_tuple[0] is not None:
                if isinstance(record.exc_text, str) and record.exc_text:
                    record.exc_text = self.redact(record.exc_text)
                else:
                    formatted = "".join(
                        traceback.format_exception(*exc_tuple)
                    ).rstrip("\n")
                    record.exc_text = self.redact(formatted)
        elif isinstance(record.exc_text, str) and record.exc_text:
            record.exc_text = self.redact(record.exc_text)

        if isinstance(record.stack_info, str):
            record.stack_info = self.redact(record.stack_info)

        return True


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = get_request_id()
        return True


class _FastAPICoreStreamHandler(logging.StreamHandler[TextIO]):
    """Tagged StreamHandler subclass so repeated app setups replace cleanly."""


class _RedactingFormatter(logging.Formatter):
    """Standard text formatter that redacts the entire rendered log record."""

    def __init__(
        self,
        fmt: str | None = None,
        *,
        token_prefixes: tuple[str, ...] = (),
        replacement: str = DEFAULT_REDACTION_REPLACEMENT,
    ) -> None:
        super().__init__(fmt)
        self._token_prefixes = token_prefixes
        self._replacement = replacement

    def format(self, record: logging.LogRecord) -> str:
        return redact_secrets(
            super().format(record),
            token_prefixes=self._token_prefixes,
            replacement=self._replacement,
        )


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON formatter aligned with Google Cloud Logging severity fields."""

    def __init__(
        self,
        *,
        redact: bool = False,
        token_prefixes: tuple[str, ...] = (),
        replacement: str = DEFAULT_REDACTION_REPLACEMENT,
    ) -> None:
        super().__init__()
        self._redact = redact or bool(token_prefixes)
        self._token_prefixes = token_prefixes
        self._replacement = replacement

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        exception_text: str | None = None
        if record.exc_info:
            exc_tuple = _resolve_exc_info_tuple(record.exc_info)
            if exc_tuple[0] is not None:
                exception_text = (
                    record.exc_text
                    if isinstance(record.exc_text, str) and record.exc_text
                    else self.formatException(exc_tuple)
                )
        elif isinstance(record.exc_text, str) and record.exc_text:
            exception_text = record.exc_text

        if self._redact:
            message = redact_secrets(
                message,
                token_prefixes=self._token_prefixes,
                replacement=self._replacement,
            )
            if exception_text is not None:
                exception_text = redact_secrets(
                    exception_text,
                    token_prefixes=self._token_prefixes,
                    replacement=self._replacement,
                )

        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": message,
            "request_id": getattr(record, "request_id", "-"),
        }
        if exception_text is not None:
            payload["exception"] = exception_text
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    is_dev: bool = False,
    *,
    level: int = logging.INFO,
    stream: TextIO | None = None,
    redact_secrets: bool = False,
    token_prefixes: tuple[str, ...] = (),
) -> None:
    """Configure root logging cleanly without duplicating handlers across reloads."""
    root = logging.getLogger()
    root.setLevel(level)
    for existing in list(root.handlers):
        if isinstance(existing, _FastAPICoreStreamHandler):
            root.removeHandler(existing)

    handler = _FastAPICoreStreamHandler(stream if stream is not None else sys.stdout)
    handler.addFilter(_RequestIdFilter())
    should_redact = redact_secrets or bool(token_prefixes)
    if should_redact:
        handler.addFilter(SecretRedactionFilter(token_prefixes=token_prefixes))

    dev_fmt = "%(asctime)s %(levelname)-7s [%(request_id)s] %(name)s: %(message)s"
    if is_dev:
        if should_redact:
            handler.setFormatter(
                _RedactingFormatter(dev_fmt, token_prefixes=token_prefixes)
            )
        else:
            handler.setFormatter(logging.Formatter(dev_fmt))
    else:
        handler.setFormatter(
            JsonLogFormatter(redact=should_redact, token_prefixes=token_prefixes)
        )
    root.addHandler(handler)


__all__ = [
    "DEFAULT_REDACTION_REPLACEMENT",
    "JsonLogFormatter",
    "SecretRedactionFilter",
    "configure_logging",
    "get_request_id",
    "redact_secrets",
    "request_id_ctx",
]

"""Unit tests for structured logging configuration, redaction, and request IDs."""

import io
import json
import logging
from collections.abc import Generator

import pytest

from fastapi_core.observability import (
    DEFAULT_REDACTION_REPLACEMENT,
    JsonLogFormatter,
    SecretRedactionFilter,
    configure_logging,
    get_request_id,
    redact_secrets,
    request_id_ctx,
)
from fastapi_core.observability.logging import _FastAPICoreStreamHandler


@pytest.fixture(autouse=True)
def _cleanup_logging_handlers() -> Generator[None, None, None]:
    root = logging.getLogger()
    previous_level = root.level
    yield
    for handler in list(root.handlers):
        if isinstance(handler, _FastAPICoreStreamHandler):
            root.removeHandler(handler)
    root.setLevel(previous_level)


def test_request_id_ctx_defaults_and_resets() -> None:
    assert get_request_id() == "-"
    token = request_id_ctx.set("req-42")
    try:
        assert get_request_id() == "req-42"
    finally:
        request_id_ctx.reset(token)
    assert get_request_id() == "-"


def test_json_formatter_emits_cloud_logging_fields_and_exception() -> None:
    formatter = JsonLogFormatter()
    logger = logging.getLogger("test.json")

    record = logger.makeRecord(
        name="test.json",
        level=logging.WARNING,
        fn="file.py",
        lno=10,
        msg="hello 世界",
        args=(),
        exc_info=None,
    )
    record.request_id = "req-unicode"
    parsed = json.loads(formatter.format(record))
    assert parsed["severity"] == "WARNING"
    assert parsed["logger"] == "test.json"
    assert parsed["message"] == "hello 世界"
    assert parsed["request_id"] == "req-unicode"
    assert "timestamp" in parsed
    assert "exception" not in parsed

    try:
        raise ValueError("boom")
    except ValueError as err:
        exc_record = logger.makeRecord(
            name="test.json",
            level=logging.ERROR,
            fn="file.py",
            lno=20,
            msg="failed",
            args=(),
            exc_info=(type(err), err, err.__traceback__),
        )
    exc_payload = json.loads(formatter.format(exc_record))
    assert exc_payload["severity"] == "ERROR"
    assert exc_payload["request_id"] == "-"
    assert "ValueError: boom" in exc_payload["exception"]


def test_configure_logging_is_idempotent_and_supports_dev_and_prod() -> None:
    root = logging.getLogger()
    json_buf = io.StringIO()
    configure_logging(is_dev=False, stream=json_buf)
    configure_logging(is_dev=False, stream=json_buf)

    core_handlers = [
        h for h in root.handlers if isinstance(h, _FastAPICoreStreamHandler)
    ]
    assert len(core_handlers) == 1

    token = request_id_ctx.set("trace-log-1")
    try:
        logging.getLogger("svc.test").info("structured event")
    finally:
        request_id_ctx.reset(token)

    line = json_buf.getvalue().strip()
    data = json.loads(line)
    assert data["severity"] == "INFO"
    assert data["message"] == "structured event"
    assert data["request_id"] == "trace-log-1"

    dev_buf = io.StringIO()
    configure_logging(is_dev=True, level=logging.DEBUG, stream=dev_buf)
    core_handlers = [
        h for h in root.handlers if isinstance(h, _FastAPICoreStreamHandler)
    ]
    assert len(core_handlers) == 1
    assert root.level == logging.DEBUG

    token = request_id_ctx.set("trace-dev-2")
    try:
        logging.getLogger("svc.dev").debug("human line")
    finally:
        request_id_ctx.reset(token)

    output = dev_buf.getvalue()
    assert "DEBUG" in output
    assert "[trace-dev-2]" in output
    assert "human line" in output


def test_redact_secrets_bearer_query_and_custom_prefixes() -> None:
    assert DEFAULT_REDACTION_REPLACEMENT == "[REDACTED]"

    bearer_text = "Authorization: bearer eyJhbGciOiJIUzI1NiJ9.abc_123-+/= ok"
    assert redact_secrets(bearer_text) == "Authorization: bearer [REDACTED] ok"

    query_text = (
        'GET https://api.example.com/v1/items?token=secret123&page=2 '
        'and "https://api.example.com/cb?foo=1&TOKEN=otherSecret"'
    )
    assert redact_secrets(query_text) == (
        'GET https://api.example.com/v1/items?token=[REDACTED]&page=2 '
        'and "https://api.example.com/cb?foo=1&TOKEN=[REDACTED]"'
    )

    prefixed = (
        "used app_pat_liveSecret_1 and app_oat_access99 and "
        "app+v1_metaSecret and my_app_pat_not_standalone"
    )
    redacted = redact_secrets(
        prefixed,
        token_prefixes=("", "app_", "app_pat_", "app_pat_", "app_oat_", "app+v1_"),
    )
    assert "app_pat_[REDACTED]" in redacted
    assert "app_oat_[REDACTED]" in redacted
    assert "app+v1_[REDACTED]" in redacted
    assert "liveSecret_1" not in redacted
    assert "access99" not in redacted
    assert "metaSecret" not in redacted
    # Preceded by identifier character '_' so not matched as standalone token.
    assert "my_app_pat_not_standalone" in redacted


def test_redact_secrets_handles_backslash_in_replacement() -> None:
    replacement = r"\1\[MASKED]"
    text = (
        "Bearer tok_123 https://api.example.com/?token=q_456 "
        "key=app_pat_789"
    )
    result = redact_secrets(
        text,
        token_prefixes=("app_pat_",),
        replacement=replacement,
    )
    assert result == (
        f"Bearer {replacement} https://api.example.com/?token={replacement} "
        f"key=app_pat_{replacement}"
    )


def test_secret_redaction_filter_standalone_covers_msg_exc_and_stack() -> None:
    redactor = SecretRedactionFilter(token_prefixes=("app_pat_",))
    logger = logging.getLogger("test.filter")

    # Formatted args in message
    msg_record = logger.makeRecord(
        name="test.filter",
        level=logging.INFO,
        fn="file.py",
        lno=10,
        msg="header=%s pat=%s",
        args=("Bearer raw_bearer_1", "app_pat_raw_pat_1"),
        exc_info=None,
    )
    assert redactor.filter(msg_record) is True
    assert msg_record.getMessage() == "header=Bearer [REDACTED] pat=app_pat_[REDACTED]"
    assert msg_record.args == ()

    # exc_info=True inside active except block + stack_info
    try:
        raise RuntimeError("boom https://api.example.com?token=exc_secret_1")
    except RuntimeError:
        exc_true_record = logger.makeRecord(
            name="test.filter",
            level=logging.ERROR,
            fn="file.py",
            lno=20,
            msg="failed",
            args=(),
            exc_info=True,  # type: ignore[arg-type]
            sinfo="Stack frame with Bearer stack_secret_1",
        )
        assert redactor.filter(exc_true_record) is True

    assert exc_true_record.exc_text is not None
    assert "exc_secret_1" not in exc_true_record.exc_text
    assert "?token=[REDACTED]" in exc_true_record.exc_text
    assert exc_true_record.stack_info == "Stack frame with Bearer [REDACTED]"

    # Pre-populated exc_text
    preset_record = logger.makeRecord(
        name="test.filter",
        level=logging.ERROR,
        fn="file.py",
        lno=30,
        msg="clean",
        args=(),
        exc_info=None,
    )
    preset_record.exc_text = "Traceback: app_pat_preset_secret"
    assert redactor.filter(preset_record) is True
    assert preset_record.exc_text == "Traceback: app_pat_[REDACTED]"


def test_json_formatter_standalone_redaction() -> None:
    formatter = JsonLogFormatter(redact=True, token_prefixes=("app_oat_",))
    logger = logging.getLogger("test.json.redact")

    try:
        raise ValueError("upstream failed with app_oat_exc999 and Bearer tok999")
    except ValueError as err:
        record = logger.makeRecord(
            name="test.json.redact",
            level=logging.ERROR,
            fn="file.py",
            lno=40,
            msg="request to https://api.example.com/x?token=q999 failed",
            args=(),
            exc_info=(type(err), err, err.__traceback__),
        )

    payload = json.loads(formatter.format(record))
    assert payload["message"] == (
        "request to https://api.example.com/x?token=[REDACTED] failed"
    )
    assert "app_oat_exc999" not in payload["exception"]
    assert "tok999" not in payload["exception"]
    assert "app_oat_[REDACTED]" in payload["exception"]
    assert "Bearer [REDACTED]" in payload["exception"]


def test_configure_logging_redacts_tracebacks_and_stack_in_json_and_dev() -> None:
    # JSON mode (is_dev=False) enabled via token_prefixes alone
    json_buf = io.StringIO()
    configure_logging(
        is_dev=False,
        stream=json_buf,
        token_prefixes=("app_pat_",),
    )
    try:
        try:
            raise ValueError("inner Bearer inner_tok_123")
        except ValueError as inner:
            raise RuntimeError("outer app_pat_outer_456") from inner
    except RuntimeError:
        logging.getLogger("svc.json.redact").exception(
            "failed calling https://api.example.com?token=msg_tok_789"
        )

    payload = json.loads(json_buf.getvalue().strip())
    assert payload["message"] == "failed calling https://api.example.com?token=[REDACTED]"
    assert "inner_tok_123" not in payload["exception"]
    assert "outer_456" not in payload["exception"]
    assert "Bearer [REDACTED]" in payload["exception"]
    assert "app_pat_[REDACTED]" in payload["exception"]

    # Dev mode (is_dev=True) with redact_secrets=True
    dev_buf = io.StringIO()
    configure_logging(
        is_dev=True,
        stream=dev_buf,
        redact_secrets=True,
        token_prefixes=("app_pat_",),
    )
    try:
        try:
            raise ValueError("inner Bearer dev_inner_111")
        except ValueError as inner:
            raise RuntimeError("outer app_pat_dev_outer_222") from inner
    except RuntimeError:
        logging.getLogger("svc.dev.redact").error(
            "dev error Bearer dev_msg_333 &token=dev_q_444",
            exc_info=True,
            stack_info=True,
        )

    dev_output = dev_buf.getvalue()
    assert "dev_inner_111" not in dev_output
    assert "dev_outer_222" not in dev_output
    assert "dev_msg_333" not in dev_output
    assert "dev_q_444" not in dev_output
    assert "Bearer [REDACTED]" in dev_output
    assert "app_pat_[REDACTED]" in dev_output
    assert "&token=[REDACTED]" in dev_output
    assert "Stack (most recent call last):" in dev_output


def test_json_formatter_normalizes_exc_info_edge_cases() -> None:
    # Calling logger.info(..., exc_info=True) outside an except block produces
    # exc_info=(None, None, None) and must not emit "exception": "NoneType: None".
    json_buf = io.StringIO()
    configure_logging(is_dev=False, stream=json_buf, redact_secrets=True)
    logging.getLogger("svc.noexc").info("no active exception", exc_info=True)
    no_exc_payload = json.loads(json_buf.getvalue().strip())
    assert no_exc_payload["message"] == "no active exception"
    assert "exception" not in no_exc_payload

    formatter = JsonLogFormatter(redact=True, token_prefixes=("app_pat_",))
    logger = logging.getLogger("test.json.edge")

    # Standalone record with exc_info=True inside active except block
    try:
        raise ValueError("boom Bearer standalone_tok_1")
    except ValueError:
        rec_true = logger.makeRecord(
            name="test.json.edge",
            level=logging.ERROR,
            fn="file.py",
            lno=10,
            msg="failed",
            args=(),
            exc_info=True,  # type: ignore[arg-type]
        )
        payload_true = json.loads(formatter.format(rec_true))
    assert "standalone_tok_1" not in payload_true["exception"]
    assert "Bearer [REDACTED]" in payload_true["exception"]

    # Standalone record with BaseException instance as exc_info
    err_instance = RuntimeError("bad app_pat_instance_2")
    rec_inst = logger.makeRecord(
        name="test.json.edge",
        level=logging.ERROR,
        fn="file.py",
        lno=20,
        msg="failed",
        args=(),
        exc_info=err_instance,  # type: ignore[arg-type]
    )
    payload_inst = json.loads(formatter.format(rec_inst))
    assert "instance_2" not in payload_inst["exception"]
    assert "app_pat_[REDACTED]" in payload_inst["exception"]

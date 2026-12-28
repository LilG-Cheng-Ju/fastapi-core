"""Unit tests for structured logging configuration and request ID context."""

import io
import json
import logging
from collections.abc import Generator

import pytest

from fastapi_core.observability.logging import (
    JsonLogFormatter,
    _FastAPICoreStreamHandler,
    configure_logging,
    get_request_id,
    request_id_ctx,
)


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

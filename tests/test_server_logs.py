"""Tests for the protection of uvicorn's logs."""

import logging

import pytest

from decoy_sentinel import main
from decoy_sentinel.server_logs import LOGGED_PATH_MAX_LENGTH

ACCESS_FORMAT: str = '%s - "%s %s HTTP/%s" %d'


def test_access_log_hides_the_query(caplog: pytest.LogCaptureFixture) -> None:
    """Importing the app is enough to keep query strings out of the access log."""
    assert main.app is not None
    path = "/oauth/token?client_secret=hunter2"

    with caplog.at_level("INFO", logger="uvicorn.access"):
        logging.getLogger("uvicorn.access").info(
            ACCESS_FORMAT, "192.0.2.1:1234", "GET", path, "1.1", 405
        )

    assert caplog.messages == ['192.0.2.1:1234 - "GET /oauth/token HTTP/1.1" 405']


def test_websocket_log_hides_the_query(caplog: pytest.LogCaptureFixture) -> None:
    """Uvicorn logs WebSocket requests to another logger, which is covered too."""
    with caplog.at_level("INFO", logger="uvicorn.error"):
        logging.getLogger("uvicorn.error").info(
            '%s - "WebSocket %s" 403', "192.0.2.1:1234", "/oauth/token?client_secret=hunter2"
        )

    assert caplog.messages == ['192.0.2.1:1234 - "WebSocket /oauth/token" 403']


def test_long_paths_are_truncated(caplog: pytest.LogCaptureFixture) -> None:
    """A huge path cannot flood the log."""
    with caplog.at_level("INFO", logger="uvicorn.access"):
        logging.getLogger("uvicorn.access").info("%s", "/" + "a" * 5000)

    assert len(caplog.messages[0]) == LOGGED_PATH_MAX_LENGTH


def test_other_messages_are_unchanged(caplog: pytest.LogCaptureFixture) -> None:
    """Messages without a request path are left alone."""
    with caplog.at_level("INFO", logger="uvicorn.error"):
        logging.getLogger("uvicorn.error").info("Started server process [%d]", 7)
        logging.getLogger("uvicorn.error").info("Ready?")

    assert caplog.messages == ["Started server process [7]", "Ready?"]

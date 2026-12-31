"""Protection of uvicorn's logs from secrets and oversized paths."""

import logging

LOGGED_PATH_MAX_LENGTH: int = 256


def _shorten_path(argument: object) -> object:
    """Remove the query string from a request path and limit its length."""
    if not isinstance(argument, str) or not argument.startswith("/"):
        return argument
    path, _, _ = argument.partition("?")
    return path[:LOGGED_PATH_MAX_LENGTH]


def hide_query(record: logging.LogRecord) -> bool:
    """Shorten every request path in a log record, and keep the record."""
    if isinstance(record.args, tuple):
        record.args = tuple(_shorten_path(argument) for argument in record.args)
    return True


def protect_server_logs() -> None:
    """Filter uvicorn's HTTP access log and its WebSocket messages."""
    for name in ("uvicorn.access", "uvicorn.error"):
        logging.getLogger(name).addFilter(hide_query)

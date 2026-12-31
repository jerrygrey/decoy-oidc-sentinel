"""Async database engine and session setup."""

import logging
import os

from asyncpg import PostgresError  # type: ignore[import-untyped]
from sqlalchemy import URL, ExceptionContext, event, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

SQLITE_FALLBACK_URL: str = "sqlite+aiosqlite:///./db.sqlite3"

logger: logging.Logger = logging.getLogger(__name__)


def get_database_url() -> URL:
    """Read DATABASE_URL, using a local SQLite file only when that is explicitly allowed."""
    if not (raw_url := os.environ.get("DATABASE_URL")):
        if os.environ.get("ALLOW_SQLITE_FALLBACK") != "true":
            msg = "DATABASE_URL is not set; for local development, set ALLOW_SQLITE_FALLBACK=true"
            raise RuntimeError(msg)
        logger.warning("DATABASE_URL is not set; using local SQLite database")
        return make_url(SQLITE_FALLBACK_URL)

    url = make_url(raw_url)
    if url.drivername in {"postgres", "postgresql"}:
        url = url.set(drivername="postgresql+asyncpg")
    if url.drivername == "postgresql+asyncpg" and (ssl_mode := url.query.get("sslmode")):
        # asyncpg calls this parameter "ssl" and rejects the standard name
        url = url.difference_update_query(["sslmode"]).update_query_dict({"ssl": ssl_mode})
    return url


def _hide_row_values(context: ExceptionContext) -> None:
    """Remove the PostgreSQL error detail, which quotes the rejected row, from tracebacks."""
    error: BaseException | None = context.original_exception
    while error is not None:
        if isinstance(error, PostgresError):
            error.detail = None
        error = error.__cause__


def create_engine(url: URL) -> AsyncEngine:
    """Create an async engine that keeps attacker-supplied values out of logs and errors."""
    engine = create_async_engine(url, hide_parameters=True)
    event.listen(engine.sync_engine, "handle_error", _hide_row_values)
    return engine


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create a session factory whose objects stay readable after commit."""
    return async_sessionmaker(engine, expire_on_commit=False)

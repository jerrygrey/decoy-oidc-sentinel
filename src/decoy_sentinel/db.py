"""Async database engine and session setup."""

import logging
import os

from sqlalchemy import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from decoy_sentinel.models import Base

SQLITE_FALLBACK_URL = "sqlite+aiosqlite:///./db.sqlite3"

logger = logging.getLogger(__name__)


def get_database_url() -> URL:
    """Read DATABASE_URL, falling back to a local SQLite file when it is unset."""
    if not (raw_url := os.environ.get("DATABASE_URL")):
        logger.warning("DATABASE_URL is not set; using local SQLite database")
        return make_url(SQLITE_FALLBACK_URL)

    url = make_url(raw_url)
    if url.drivername in {"postgres", "postgresql"}:
        return url.set(drivername="postgresql+asyncpg")
    return url


def create_engine(url: URL) -> AsyncEngine:
    """Create an async engine that keeps attacker-supplied values out of logs and errors."""
    return create_async_engine(url, hide_parameters=True)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create a session factory whose objects stay readable after commit."""
    return async_sessionmaker(engine, expire_on_commit=False)


async def create_tables(engine: AsyncEngine) -> None:
    """Create any missing database tables."""
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

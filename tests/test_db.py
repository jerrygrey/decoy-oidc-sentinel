"""Tests for database configuration."""

import os
import traceback
from pathlib import Path

import pytest
from sqlalchemy import make_url
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession

from database_helpers import create_tables
from decoy_sentinel.db import (
    SQLITE_FALLBACK_URL,
    create_engine,
    create_session_factory,
    get_database_url,
)
from decoy_sentinel.models import Base, IntrusionEvent, ThreatType


@pytest.mark.parametrize("value", [None, ""])
def test_missing_database_url_is_rejected(
    monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    """An unset or empty DATABASE_URL is an error, so a deployment cannot lose its events."""
    monkeypatch.delenv("ALLOW_SQLITE_FALLBACK", raising=False)
    if value is None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("DATABASE_URL", value)

    with pytest.raises(RuntimeError, match="DATABASE_URL is not set"):
        get_database_url()


def test_sqlite_fallback_can_be_allowed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Local development can opt in to SQLite, which logs a warning."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("ALLOW_SQLITE_FALLBACK", "true")

    assert get_database_url() == make_url(SQLITE_FALLBACK_URL)
    assert "DATABASE_URL is not set" in caplog.text


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "postgresql+asyncpg"])
def test_postgres_urls_use_asyncpg(monkeypatch: pytest.MonkeyPatch, scheme: str) -> None:
    """Every common PostgreSQL scheme resolves to the asyncpg driver."""
    monkeypatch.setenv("DATABASE_URL", f"{scheme}://db.example:5432/sentinel")

    engine = create_engine(get_database_url())

    assert engine.url == make_url("postgresql+asyncpg://db.example:5432/sentinel")
    assert engine.dialect.driver == "asyncpg"


@pytest.mark.parametrize("scheme", ["postgresql", "postgresql+asyncpg"])
def test_sslmode_is_translated_for_asyncpg(monkeypatch: pytest.MonkeyPatch, scheme: str) -> None:
    """The standard sslmode parameter is passed on under the name asyncpg accepts."""
    monkeypatch.setenv("DATABASE_URL", f"{scheme}://db.example/sentinel?sslmode=require")

    assert get_database_url().query == {"ssl": "require"}


@pytest.mark.skipif(
    "TEST_POSTGRES_URL" not in os.environ, reason="needs a PostgreSQL server in TEST_POSTGRES_URL"
)
async def test_postgres_tracebacks_hide_attacker_input(monkeypatch: pytest.MonkeyPatch) -> None:
    """The row PostgreSQL quotes when rejecting an insert does not appear in the traceback."""
    monkeypatch.setenv("DATABASE_URL", os.environ["TEST_POSTGRES_URL"])
    engine = create_engine(get_database_url())
    path = "/" + "attacker-input"  # split so that the source line in the traceback cannot match
    event = IntrusionEvent(
        method="GET",
        path=path,
        threat_type=ThreatType.OIDC_PROBE,
        payload_sha256="",
        payload_preview="",
    )

    async with engine.connect() as connection:
        await connection.run_sync(Base.metadata.create_all)
        session = AsyncSession(connection)
        session.add(event)
        with pytest.raises(IntegrityError) as error:
            await session.flush()
        await session.close()
        await connection.rollback()
    await engine.dispose()

    report = "".join(traceback.format_exception(error.value))
    assert "NotNullViolationError" in report
    assert path not in report


async def test_database_errors_hide_attacker_input(tmp_path: Path) -> None:
    """Failed statements do not expose captured values in the error message."""
    engine = create_engine(make_url(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"))
    await create_tables(engine)
    event = IntrusionEvent(
        path="/attacker-input",
        threat_type=ThreatType.OIDC_PROBE,
    )

    async with create_session_factory(engine)() as session:
        session.add(event)
        with pytest.raises(StatementError) as error:
            await session.commit()
    await engine.dispose()

    assert "attacker-input" not in str(error.value)

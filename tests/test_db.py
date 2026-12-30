"""Tests for database configuration."""

from pathlib import Path

import pytest
from sqlalchemy import make_url
from sqlalchemy.exc import StatementError

from decoy_sentinel.db import (
    SQLITE_FALLBACK_URL,
    create_engine,
    create_session_factory,
    create_tables,
    get_database_url,
)
from decoy_sentinel.models import IntrusionEvent, ThreatType


@pytest.mark.parametrize("value", [None, ""])
def test_falls_back_to_sqlite_without_database_url(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, value: str | None
) -> None:
    """An unset or empty DATABASE_URL selects SQLite and logs a warning."""
    if value is None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("DATABASE_URL", value)

    assert get_database_url() == make_url(SQLITE_FALLBACK_URL)
    assert "DATABASE_URL is not set" in caplog.text


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "postgresql+asyncpg"])
def test_postgres_urls_use_asyncpg(monkeypatch: pytest.MonkeyPatch, scheme: str) -> None:
    """Every common PostgreSQL scheme resolves to the asyncpg driver."""
    monkeypatch.setenv("DATABASE_URL", f"{scheme}://db.example:5432/sentinel")

    engine = create_engine(get_database_url())

    assert engine.url == make_url("postgresql+asyncpg://db.example:5432/sentinel")
    assert engine.dialect.driver == "asyncpg"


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

"""Tests for database migrations."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

PYPROJECT: Path = Path(__file__).parent.parent / "pyproject.toml"


@pytest.fixture(name="database_path")
def fixture_database_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point DATABASE_URL at a temporary SQLite database."""
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    return path


def table_names(database_path: Path) -> set[str]:
    """List the tables in a SQLite database."""
    with closing(sqlite3.connect(database_path)) as connection:
        rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {name for (name,) in rows}


@pytest.mark.usefixtures("database_path")
def test_migrations_match_models() -> None:
    """Migrating to the latest revision leaves no difference from the models."""
    config = Config(toml_file=PYPROJECT)

    command.upgrade(config, "head")
    command.check(config)


def test_migrations_can_be_reverted(database_path: Path) -> None:
    """Every migration can be applied and then undone."""
    config = Config(toml_file=PYPROJECT)

    command.upgrade(config, "head")
    assert "intrusion_events" in table_names(database_path)

    command.downgrade(config, "base")
    assert "intrusion_events" not in table_names(database_path)

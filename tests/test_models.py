"""Tests for database models."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy import make_url
from sqlalchemy.exc import StatementError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from database_helpers import create_tables
from decoy_sentinel.db import create_engine, create_session_factory
from decoy_sentinel.models import IntrusionEvent, ThreatType

PAYLOAD: str = "username=admin"
PAYLOAD_SHA256: str = sha256(PAYLOAD.encode()).hexdigest()


@pytest.fixture(name="session_factory")
async def fixture_session_factory(
    tmp_path: Path,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Provide sessions backed by a temporary SQLite database."""
    engine = create_engine(make_url(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"))
    await create_tables(engine)
    yield create_session_factory(engine)
    await engine.dispose()


def make_event(threat_type: ThreatType = ThreatType.CREDENTIAL_STUFFING) -> IntrusionEvent:
    """Build an event with representative values."""
    return IntrusionEvent(
        source_ip="2001:db8::1",
        method="POST",
        path="/oauth2/token",
        user_agent="curl/8.0",
        threat_type=threat_type,
        payload_sha256=PAYLOAD_SHA256,
        payload_preview=PAYLOAD,
        tarpit_delay_ms=1500,
    )


async def save_and_reload(
    session_factory: async_sessionmaker[AsyncSession], event: IntrusionEvent
) -> IntrusionEvent:
    """Commit an event, then read it back through a separate session."""
    async with session_factory() as session:
        session.add(event)
        await session.commit()
    async with session_factory() as session:
        return await session.get_one(IntrusionEvent, event.id)


async def test_event_persists_all_fields(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Every field survives a round trip, and id and timestamp are generated."""
    before = datetime.now(UTC)
    event = make_event()
    stored = await save_and_reload(session_factory, event)
    after = datetime.now(UTC)

    assert stored is not event
    assert isinstance(stored.id, UUID)
    assert before <= stored.timestamp <= after
    assert stored.timestamp.tzinfo is UTC
    assert stored.source_ip == "2001:db8::1"
    assert stored.method == "POST"
    assert stored.path == "/oauth2/token"
    assert stored.user_agent == "curl/8.0"
    assert stored.threat_type is ThreatType.CREDENTIAL_STUFFING
    assert stored.payload_sha256 == PAYLOAD_SHA256
    assert stored.payload_preview == PAYLOAD
    assert stored.tarpit_delay_ms == 1500


@pytest.mark.parametrize("threat_type", list(ThreatType))
async def test_each_threat_type_persists(
    session_factory: async_sessionmaker[AsyncSession], threat_type: ThreatType
) -> None:
    """Every threat type round-trips as an enum member."""
    stored = await save_and_reload(session_factory, make_event(threat_type))

    assert stored.threat_type is threat_type


def test_threat_type_is_a_text_column_on_postgres() -> None:
    """New threat types need no PostgreSQL enum change."""
    dialect = create_engine(make_url("postgresql+asyncpg://")).dialect
    column_type = IntrusionEvent.__table__.c.threat_type.type

    assert column_type.compile(dialect=dialect) == "VARCHAR(32)"


async def test_optional_fields_use_defaults(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """A request without a User-Agent or tarpit delay can still be recorded."""
    event = IntrusionEvent(
        source_ip="192.0.2.1",
        method="GET",
        path="/admin",
        threat_type=ThreatType.ADMIN_ENUMERATION,
        payload_sha256=sha256(b"").hexdigest(),
        payload_preview="",
    )
    stored = await save_and_reload(session_factory, event)

    assert stored.user_agent is None
    assert stored.tarpit_delay_ms == 0


async def test_timestamp_is_converted_to_utc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Timestamps in other timezones are stored as the same instant in UTC."""
    event = make_event()
    event.timestamp = datetime(2026, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))
    stored = await save_and_reload(session_factory, event)

    assert stored.timestamp == datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
    assert stored.timestamp.tzinfo is UTC


async def test_naive_timestamp_is_rejected(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """A timestamp without a timezone cannot be stored."""
    event = make_event()
    event.timestamp = datetime(2026, 1, 1, tzinfo=UTC).replace(tzinfo=None)

    with pytest.raises(StatementError, match="Naive datetimes"):
        await save_and_reload(session_factory, event)


@pytest.mark.parametrize(("length", "expected"), [(255, 255), (256, 256), (257, 256)])
def test_payload_preview_is_truncated(length: int, expected: int) -> None:
    """Previews are capped at 256 characters."""
    event = make_event()
    event.payload_preview = "a" * length

    assert event.payload_preview == "a" * expected


@pytest.mark.parametrize(
    ("field", "max_length"),
    [("source_ip", 45), ("method", 32), ("path", 2048), ("user_agent", 2048)],
)
def test_text_fields_are_truncated(field: str, max_length: int) -> None:
    """Attacker-controlled text cannot fill the database or overflow its column."""
    event = make_event()
    setattr(event, field, "a" * (max_length + 1))

    assert getattr(event, field) == "a" * max_length


def test_control_characters_are_stripped() -> None:
    """Newlines, NUL bytes and terminal escapes are removed, while other text is kept."""
    event = make_event()
    event.source_ip = "192.0.2.1\x00"
    event.path = "/caf\u00e9\r\nfake\x1b[2J"
    event.user_agent = "bot\x7f\x9b"

    assert event.source_ip == "192.0.2.1"
    assert event.path == "/caf\u00e9fake[2J"
    assert event.user_agent == "bot"


def test_control_characters_do_not_use_up_the_length_limit() -> None:
    """Padding with control characters cannot push the rest of a value out of the record."""
    event = make_event()
    event.payload_preview = "\x00" * 256 + "evidence"

    assert event.payload_preview == "evidence"


def test_lone_surrogates_are_escaped() -> None:
    """Lone surrogates, which PostgreSQL rejects, are escaped."""
    event = make_event()
    event.user_agent = "bot\udcff"

    assert event.user_agent == "bot\\udcff"

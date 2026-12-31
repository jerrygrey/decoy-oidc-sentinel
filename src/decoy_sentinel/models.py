"""Database models."""

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import override
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Dialect, Enum, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, validates
from sqlalchemy.types import TypeDecorator

PAYLOAD_PREVIEW_MAX_LENGTH: int = 256
SOURCE_IP_MAX_LENGTH: int = 45
TEXT_MAX_LENGTHS: dict[str, int] = {
    "source_ip": SOURCE_IP_MAX_LENGTH,
    "method": 32,
    "path": 2048,
    "user_agent": 2048,
    "payload_preview": PAYLOAD_PREVIEW_MAX_LENGTH,
}
CONTROL_CHARACTERS: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class ThreatType(StrEnum):
    """Categories of hostile activity the decoy recognises."""

    OIDC_PROBE = "OIDC_PROBE"
    JWT_TAMPER = "JWT_TAMPER"
    ADMIN_ENUMERATION = "ADMIN_ENUMERATION"
    CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING"


class UtcDateTime(TypeDecorator[datetime]):  # pylint: disable=abstract-method,too-many-ancestors
    """Timezone-aware UTC datetime, including on SQLite, which drops the timezone."""

    impl = DateTime(timezone=True)
    cache_ok = True

    @override
    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Convert to UTC before storing, rejecting ambiguous naive datetimes."""
        if value is None:
            return None
        if value.tzinfo is None:
            msg = "Naive datetimes are not allowed"
            raise ValueError(msg)
        return value.astimezone(UTC)

    @override
    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Return stored values as UTC-aware datetimes."""
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


def _escape_character(match: re.Match[str]) -> str:
    """Write a control character as a visible escape sequence such as \\x1b."""
    return f"\\x{ord(match.group()):02x}"


def utc_now() -> datetime:
    """Return the current time in UTC."""
    return datetime.now(UTC)


class Base(DeclarativeBase):  # pylint: disable=too-few-public-methods
    """Base class for all database models."""


class IntrusionEvent(Base):  # pylint: disable=too-few-public-methods
    """A single hostile request captured by the decoy."""

    __tablename__ = "intrusion_events"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    timestamp: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    source_ip: Mapped[str] = mapped_column(String(SOURCE_IP_MAX_LENGTH))
    method: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    user_agent: Mapped[str | None] = mapped_column(Text)
    threat_type: Mapped[ThreatType] = mapped_column(
        Enum(ThreatType, native_enum=False, length=32, validate_strings=True)
    )
    payload_sha256: Mapped[str] = mapped_column(String(64))
    payload_preview: Mapped[str] = mapped_column(String(PAYLOAD_PREVIEW_MAX_LENGTH))
    tarpit_delay_ms: Mapped[int] = mapped_column(default=0)

    @validates(*TEXT_MAX_LENGTHS)
    def _sanitize_text(self, key: str, value: str | None) -> str | None:
        """Escape and shorten hostile text, so it can always be stored and safely displayed."""
        if value is None:
            return None
        max_length = TEXT_MAX_LENGTHS[key]
        shortened = value[:max_length]
        encodable = shortened.encode("utf-8", errors="backslashreplace").decode("utf-8")
        escaped = CONTROL_CHARACTERS.sub(_escape_character, encodable)
        return escaped[:max_length]

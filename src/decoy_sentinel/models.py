"""Database models."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import override
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Dialect, Enum, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, validates
from sqlalchemy.types import TypeDecorator

PAYLOAD_PREVIEW_MAX_LENGTH = 256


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
    source_ip: Mapped[str] = mapped_column(String(45))
    method: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    user_agent: Mapped[str | None] = mapped_column(Text)
    threat_type: Mapped[ThreatType] = mapped_column(
        Enum(ThreatType, native_enum=False, length=32, validate_strings=True)
    )
    payload_sha256: Mapped[str] = mapped_column(String(64))
    payload_preview: Mapped[str] = mapped_column(String(PAYLOAD_PREVIEW_MAX_LENGTH))
    tarpit_delay_ms: Mapped[int] = mapped_column(default=0)

    @validates("method", "path", "user_agent", "payload_preview")
    def _sanitize_text(self, key: str, value: str | None) -> str | None:
        """Escape characters PostgreSQL rejects, so hostile input cannot block its own record."""
        if value is None:
            return None
        encodable = value.encode("utf-8", errors="backslashreplace").decode("utf-8")
        sanitized = encodable.replace("\x00", "\\x00")
        if key == "payload_preview":
            return sanitized[:PAYLOAD_PREVIEW_MAX_LENGTH]
        return sanitized

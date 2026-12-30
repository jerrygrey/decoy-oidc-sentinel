"""Creation and storage of intrusion events."""

import logging
from hashlib import sha256
from uuid import uuid4

from fastapi import Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from decoy_sentinel.models import IntrusionEvent, ThreatType, utc_now
from decoy_sentinel.request_source import get_source_ip

logger = logging.getLogger(__name__)


def build_event(
    request: Request, threat_type: ThreatType, payload: bytes, preview: str
) -> IntrusionEvent:
    """Describe a request, setting the id and timestamp now so alerts can include them."""
    return IntrusionEvent(
        id=uuid4(),
        timestamp=utc_now(),
        source_ip=get_source_ip(request.scope),
        method=request.method,
        path=request.scope["path"],
        user_agent=request.headers.get("user-agent"),
        threat_type=threat_type,
        payload_sha256=sha256(payload).hexdigest(),
        payload_preview=preview,
        tarpit_delay_ms=request.state.tarpit_delay_ms,
    )


async def _store_event(
    session_factory: async_sessionmaker[AsyncSession], event: IntrusionEvent
) -> None:
    """Commit an event in its own session."""
    async with session_factory() as session:
        session.add(event)
        await session.commit()


async def persist_event(
    session_factory: async_sessionmaker[AsyncSession], event: IntrusionEvent
) -> None:
    """Store an event, logging failures without details that could contain attacker input."""
    event_id = event.id
    try:
        await _store_event(session_factory, event)
    except (SQLAlchemyError, OSError) as error:
        logger.warning("Failed to store event %s: %s", event_id, type(error).__name__)

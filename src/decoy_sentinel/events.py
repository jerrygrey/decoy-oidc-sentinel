"""Creation and storage of intrusion events."""

import asyncio
import logging
from hashlib import sha256
from uuid import uuid4

from fastapi import Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from decoy_sentinel.models import IntrusionEvent, ThreatType, utc_now
from decoy_sentinel.request_source import get_source_ip

STORE_TIMEOUT_SECONDS = 10
STORED_TEXT_MAX_LENGTH = 2048

logger = logging.getLogger(__name__)


def build_event(
    request: Request, threat_type: ThreatType, payload: bytes, preview: str, query: str
) -> IntrusionEvent:
    """Describe a request, setting the id and timestamp now so alerts can include them."""
    path = request.scope["path"]
    if query:
        path = f"{path}?{query}"
    if (user_agent := request.headers.get("user-agent")) is not None:
        user_agent = user_agent[:STORED_TEXT_MAX_LENGTH]
    return IntrusionEvent(
        id=uuid4(),
        timestamp=utc_now(),
        source_ip=get_source_ip(request.scope),
        method=request.method,
        path=path[:STORED_TEXT_MAX_LENGTH],
        user_agent=user_agent,
        threat_type=threat_type,
        payload_sha256=sha256(payload).hexdigest(),
        payload_preview=preview,
        tarpit_delay_ms=request.state.tarpit_delay_ms,
    )


async def _store_event(
    session_factory: async_sessionmaker[AsyncSession], event: IntrusionEvent
) -> None:
    """Commit an event in its own session, giving up if the database hangs."""
    async with asyncio.timeout(STORE_TIMEOUT_SECONDS), session_factory() as session:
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

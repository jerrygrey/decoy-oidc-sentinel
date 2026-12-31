"""Webhook alerts for intrusion events."""

import asyncio
import logging

import httpx

from decoy_sentinel.models import IntrusionEvent

ALERT_TIMEOUT_SECONDS: float = 3.0
ALERT_TEXT_MAX_LENGTH: int = 256
MAX_CONCURRENT_ALERTS: int = 50
MAX_PENDING_ALERTS: int = 5000

logger: logging.Logger = logging.getLogger(__name__)
logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO logs include the webhook URL


def build_alert(event: IntrusionEvent) -> dict[str, str | int | None]:
    """Convert an event to a JSON-serialisable alert with bounded text fields."""
    if (user_agent := event.user_agent) is not None:
        user_agent = user_agent[:ALERT_TEXT_MAX_LENGTH]
    return {
        "event_id": str(event.id),
        "timestamp": event.timestamp.isoformat(),
        "source_ip": event.source_ip,
        "method": event.method,
        "path": event.path[:ALERT_TEXT_MAX_LENGTH],
        "user_agent": user_agent,
        "threat_type": event.threat_type.value,
        "payload_sha256": event.payload_sha256,
        "payload_preview": event.payload_preview,
        "tarpit_delay_ms": event.tarpit_delay_ms,
    }


async def _post_alert(
    client: httpx.AsyncClient,
    slots: asyncio.Semaphore,
    url: str,
    alert: dict[str, str | int | None],
) -> None:
    """Post an alert once a slot is free."""
    async with slots:
        response = await client.post(url, json=alert, timeout=ALERT_TIMEOUT_SECONDS)
    response.raise_for_status()


async def send_alert(
    client: httpx.AsyncClient,
    slots: asyncio.Semaphore,
    url: str,
    alert: dict[str, str | int | None],
) -> None:
    """Send an alert, logging failures without the URL because it may contain a secret."""
    try:
        await _post_alert(client, slots, url, alert)
    except httpx.HTTPError as error:
        logger.warning("Failed to send alert %s: %s", alert["event_id"], type(error).__name__)

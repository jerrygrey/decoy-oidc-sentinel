"""Progressive response delays for repeat offenders."""

import asyncio
from collections import Counter, OrderedDict
from contextlib import suppress

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from decoy_sentinel.request_source import (
    IPV6_NETWORK_PREFIX,
    IPV6_SITE_PREFIX,
    get_source_ip,
    get_source_network,
)

BYPASSED_PATH: str = "/healthz"
MAX_TRACKED_SOURCES: int = 10_000
MAX_DOUBLINGS: int = 32
MAX_CONCURRENT_DELAYS: int = 500
MAX_DELAYS_PER_SOURCE: int = 20
MAX_SEPARATE_SITE_OFFENCES: int = 64


async def hold_back(receive: Receive, seconds: float) -> None:
    """Wait for the given time, or until the client disconnects or the server cancels the request.

    Uvicorn cancels held requests when it shuts down. Ignoring that lets the response be sent
    early, where the server error that uvicorn would send instead could expose the decoy.
    """
    with suppress(TimeoutError, asyncio.CancelledError):
        async with asyncio.timeout(seconds):
            while (await receive())["type"] != "http.disconnect":
                pass


class TarpitMiddleware:  # pylint: disable=too-few-public-methods
    """Delay each response to a repeat source, doubling the delay up to a cap.

    A source is an IPv4 address or an IPv6 /64, until its /48 has sent so many requests that the
    whole /48 is treated as one source. Once too many responses are being held back, in total or
    for one IPv4 address or IPv6 /48, further ones are sent immediately so that the tarpit cannot
    exhaust the server's connections and one client cannot use up every slot.
    Every connection is closed after its response, so an unfinished body cannot hold it open.

    Nothing legitimate calls a decoy, so every request except health checks is an offence. The
    delay is applied when the response starts, so evidence is captured even if the client gives up.
    """

    def __init__(self, app: ASGIApp, base_delay_ms: int, max_delay_ms: int) -> None:
        """Wrap an ASGI app with the given base delay and cap."""
        self.app = app
        self.base_delay_ms = base_delay_ms
        self.max_delay_ms = max_delay_ms
        self._offences: OrderedDict[str, int] = OrderedDict()
        self._active_delays: Counter[str] = Counter()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Count the request and hold back the start of its response."""
        if scope["type"] != "http" or scope["path"] == BYPASSED_PATH:
            await self.app(scope, receive, send)
            return

        source_ip = get_source_ip(scope)
        site = get_source_network(source_ip, IPV6_SITE_PREFIX)
        delay_ms = self._get_delay(self._register_offence(source_ip, site))
        if not self._has_free_slot(site):
            delay_ms = 0
        scope.setdefault("state", {})["tarpit_delay_ms"] = delay_ms

        async def delayed_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), (b"connection", b"close")]
                if delay_ms > 0:
                    await hold_back(receive, delay_ms / 1000)
            await send(message)

        if delay_ms == 0:
            await self.app(scope, receive, delayed_send)
            return
        self._active_delays[site] += 1
        try:
            await self.app(scope, receive, delayed_send)
        finally:
            self._active_delays[site] -= 1
            if self._active_delays[site] == 0:
                del self._active_delays[site]

    def _has_free_slot(self, site: str) -> bool:
        """Check whether another response to this site may be held back."""
        if self._active_delays[site] >= MAX_DELAYS_PER_SOURCE:
            return False
        return self._active_delays.total() < MAX_CONCURRENT_DELAYS

    def _register_offence(self, source_ip: str, site: str) -> int:
        """Count an offence and return how many the source had already committed."""
        site_offences = self._count_offence(site)
        network = get_source_network(source_ip, IPV6_NETWORK_PREFIX)
        if network == site or site_offences >= MAX_SEPARATE_SITE_OFFENCES:
            return site_offences
        return self._count_offence(network)

    def _count_offence(self, source: str) -> int:
        """Increment a counter and return its old value, forgetting the oldest one when full."""
        previous_offences = self._offences.pop(source, 0)
        self._offences[source] = previous_offences + 1
        if len(self._offences) > MAX_TRACKED_SOURCES:
            self._offences.popitem(last=False)
        return previous_offences

    def _get_delay(self, previous_offences: int) -> int:
        """Double the delay for each previous offence, up to the cap."""
        if previous_offences == 0:
            return 0
        doublings = min(previous_offences - 1, MAX_DOUBLINGS)
        return min(self.base_delay_ms * 2**doublings, self.max_delay_ms)

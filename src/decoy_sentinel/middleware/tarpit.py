"""Progressive response delays for repeat offenders."""

import asyncio
from collections import OrderedDict

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from decoy_sentinel.request_source import get_source_ip, get_source_network

BYPASSED_PATH = "/healthz"
MAX_TRACKED_SOURCES = 10_000
MAX_DOUBLINGS = 32
MAX_CONCURRENT_DELAYS = 500


class TarpitMiddleware:  # pylint: disable=too-few-public-methods
    """Delay each response to a repeat source, doubling the delay up to a cap.

    A source is an IPv4 address or an IPv6 /64. Once too many responses are being held back,
    further ones are sent immediately so that the tarpit cannot exhaust the server's connections.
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
        self._active_delays = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Count the request and hold back the start of its response."""
        if scope["type"] != "http" or scope["path"] == BYPASSED_PATH:
            await self.app(scope, receive, send)
            return

        delay_ms = self._register_offence(get_source_network(get_source_ip(scope)))
        if self._active_delays >= MAX_CONCURRENT_DELAYS:
            delay_ms = 0
        scope.setdefault("state", {})["tarpit_delay_ms"] = delay_ms

        async def delayed_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), (b"connection", b"close")]
                if delay_ms > 0:
                    await asyncio.sleep(delay_ms / 1000)
            await send(message)

        if delay_ms == 0:
            await self.app(scope, receive, delayed_send)
            return
        self._active_delays += 1
        try:
            await self.app(scope, receive, delayed_send)
        finally:
            self._active_delays -= 1

    def _register_offence(self, source: str) -> int:
        """Count an offence and return its delay, forgetting the least recent source when full."""
        previous_offences = self._offences.pop(source, 0)
        self._offences[source] = previous_offences + 1
        if len(self._offences) > MAX_TRACKED_SOURCES:
            self._offences.popitem(last=False)

        if previous_offences == 0:
            return 0
        doublings = min(previous_offences - 1, MAX_DOUBLINGS)
        return min(self.base_delay_ms * 2**doublings, self.max_delay_ms)

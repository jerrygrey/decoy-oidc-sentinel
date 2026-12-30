"""Progressive response delays for repeat offenders."""

import asyncio
from collections import OrderedDict

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from decoy_sentinel.request_source import get_source_ip

BYPASSED_PATH = "/healthz"
MAX_TRACKED_SOURCES = 10_000
MAX_DOUBLINGS = 32


class TarpitMiddleware:  # pylint: disable=too-few-public-methods
    """Delay each response to a repeat source IP, doubling the delay up to a cap.

    Nothing legitimate calls a decoy, so every request except health checks is an offence. The
    delay is applied when the response starts, so evidence is captured even if the client gives up.
    """

    def __init__(self, app: ASGIApp, base_delay_ms: int, max_delay_ms: int) -> None:
        """Wrap an ASGI app with the given base delay and cap."""
        self.app = app
        self.base_delay_ms = base_delay_ms
        self.max_delay_ms = max_delay_ms
        self._offences: OrderedDict[str, int] = OrderedDict()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Count the request and hold back the start of its response."""
        if scope["type"] != "http" or scope["path"] == BYPASSED_PATH:
            await self.app(scope, receive, send)
            return

        delay_ms = self._register_offence(get_source_ip(scope))
        scope.setdefault("state", {})["tarpit_delay_ms"] = delay_ms

        async def delayed_send(message: Message) -> None:
            if message["type"] == "http.response.start" and delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000)
            await send(message)

        await self.app(scope, receive, delayed_send)

    def _register_offence(self, source_ip: str) -> int:
        """Count an offence and return its delay, forgetting the least recent source when full."""
        previous_offences = self._offences.pop(source_ip, 0)
        self._offences[source_ip] = previous_offences + 1
        if len(self._offences) > MAX_TRACKED_SOURCES:
            self._offences.popitem(last=False)

        if previous_offences == 0:
            return 0
        doublings = min(previous_offences - 1, MAX_DOUBLINGS)
        return min(self.base_delay_ms * 2**doublings, self.max_delay_ms)

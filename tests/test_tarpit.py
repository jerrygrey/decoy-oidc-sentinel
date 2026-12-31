"""Tests for the tarpit middleware."""

import asyncio

import pytest
from starlette.types import Message, Receive, Scope, Send

from decoy_sentinel.middleware import tarpit
from decoy_sentinel.middleware.tarpit import TarpitMiddleware


@pytest.fixture(name="timeline")
def fixture_timeline(monkeypatch: pytest.MonkeyPatch) -> list[str | float]:
    """Record delays and ASGI activity in order, without really waiting."""
    timeline: list[str | float] = []

    async def fake_hold_back(_: Receive, seconds: float) -> None:
        timeline.append(seconds)

    monkeypatch.setattr(tarpit, "hold_back", fake_hold_back)
    return timeline


class Client:
    """Send requests through a tarpit that wraps a minimal app."""

    def __init__(self, timeline: list[str | float], base: int = 100, cap: int = 1000) -> None:
        """Wrap the app with the given base delay and cap."""
        self.timeline = timeline
        self.recorded_delay: int | None = None
        self.middleware = TarpitMiddleware(self.app, base_delay_ms=base, max_delay_ms=cap)

    async def app(self, scope: Scope, _: Receive, send: Send) -> None:
        """Note the delay visible to the app, then respond."""
        self.recorded_delay = scope.get("state", {}).get("tarpit_delay_ms")
        self.timeline.append("handled")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive(self) -> Message:
        """Provide an empty request body."""
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(self, message: Message) -> None:
        """Record a message that reached the client."""
        self.timeline.append(message["type"])

    async def request(
        self, source_ip: str | None = "192.0.2.1", path: str = "/", kind: str = "http"
    ) -> int | None:
        """Send one request and return the delay the app saw."""
        client = None if source_ip is None else (source_ip, 1234)
        scope: Scope = {"type": kind, "path": path, "client": client, "headers": []}
        await self.middleware(scope, self.receive, self.send)
        return self.recorded_delay


async def test_delay_doubles_up_to_the_cap(timeline: list[str | float]) -> None:
    """The first request is free, then the delay doubles until it reaches the cap."""
    client = Client(timeline)

    delays = [await client.request() for _ in range(7)]

    sleeps = [entry for entry in timeline if isinstance(entry, float)]
    assert delays == [0, 100, 200, 400, 800, 1000, 1000]
    assert sleeps == [0.1, 0.2, 0.4, 0.8, 1.0, 1.0]


async def test_delay_is_applied_after_handling(timeline: list[str | float]) -> None:
    """The request is captured first, and only the response is held back, once."""
    client = Client(timeline)
    await client.request()
    timeline.clear()

    await client.request()

    assert timeline == ["handled", 0.1, "http.response.start", "http.response.body"]


async def test_sources_escalate_independently(timeline: list[str | float]) -> None:
    """One offender does not slow down another."""
    client = Client(timeline)
    for _ in range(3):
        await client.request("192.0.2.1")

    assert await client.request("192.0.2.2") == 0
    assert await client.request("192.0.2.1") == 400


async def test_ipv6_addresses_in_one_network_share_a_counter(timeline: list[str | float]) -> None:
    """Rotating addresses within a /64 does not avoid the tarpit."""
    client = Client(timeline)

    assert await client.request("2001:db8::1") == 0
    assert await client.request("2001:db8::ffff:2") == 100
    assert await client.request("2001:db8:0:1::1") == 0


async def test_rotating_networks_in_one_site_escalates(timeline: list[str | float]) -> None:
    """Rotating /64s within a /48 is soon delayed, and does not displace other sources."""
    client = Client(timeline)
    await client.request("192.0.2.1")
    for network in range(tarpit.MAX_SEPARATE_SITE_OFFENCES):
        assert await client.request(f"2001:db8:0:{network:x}::1") == 0

    for network in range(tarpit.MAX_TRACKED_SOURCES):
        assert await client.request(f"2001:db8:0:{network + 0x1000:x}::1") == 1000

    assert await client.request("192.0.2.1") == 100
    assert await client.request("2001:db8:1::1") == 0


async def test_ipv4_mapped_addresses_escalate_independently(timeline: list[str | float]) -> None:
    """IPv4 clients of a dual-stack socket are not grouped together."""
    client = Client(timeline)

    assert await client.request("::ffff:192.0.2.1") == 0
    assert await client.request("::ffff:192.0.2.2") == 0


async def test_concurrent_delays_are_bounded(
    timeline: list[str | float], monkeypatch: pytest.MonkeyPatch
) -> None:
    """When too many responses are held back, others are sent at once until a slot is free."""
    monkeypatch.setattr(tarpit, "MAX_CONCURRENT_DELAYS", 1)
    client = Client(timeline)
    await client.request()
    release = asyncio.Event()

    async def wait_for_release(_: Receive, __: float) -> None:
        await release.wait()

    monkeypatch.setattr(tarpit, "hold_back", wait_for_release)
    held = asyncio.create_task(client.request())
    await asyncio.wait([held], timeout=0.01)

    assert not held.done()
    assert await client.request() == 0
    release.set()
    await held
    assert await client.request() == 400


async def test_one_source_cannot_use_every_slot(
    timeline: list[str | float], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A source at its own limit does not stop other sources from being delayed."""
    monkeypatch.setattr(tarpit, "MAX_DELAYS_PER_SOURCE", 1)
    client = Client(timeline)
    await client.request("192.0.2.1")
    await client.request("192.0.2.2")
    release = asyncio.Event()

    async def wait_for_release(_: Receive, __: float) -> None:
        await release.wait()

    monkeypatch.setattr(tarpit, "hold_back", wait_for_release)
    first = asyncio.create_task(client.request("192.0.2.1"))
    await asyncio.wait([first], timeout=0.01)

    assert await client.request("192.0.2.1") == 0
    second = asyncio.create_task(client.request("192.0.2.2"))
    await asyncio.wait([second], timeout=0.01)
    assert not second.done()
    release.set()
    await asyncio.gather(first, second)


async def test_disconnect_ends_the_delay() -> None:
    """A client that hangs up stops using a slot, even with unread body data."""
    messages: list[Message] = [
        {"type": "http.request", "body": b"a", "more_body": False},
        {"type": "http.disconnect"},
    ]

    async def receive() -> Message:
        return messages.pop(0)

    async with asyncio.timeout(5):
        await tarpit.hold_back(receive, 60)

    assert not messages


async def test_connected_client_waits_for_the_whole_delay() -> None:
    """The delay ends by itself while the client stays connected."""

    async def receive() -> Message:
        await asyncio.Event().wait()
        return {"type": "http.disconnect"}

    started = asyncio.get_running_loop().time()
    await tarpit.hold_back(receive, 0.05)

    assert asyncio.get_running_loop().time() - started >= 0.04


async def test_cancelled_delay_still_sends_the_response(monkeypatch: pytest.MonkeyPatch) -> None:
    """A client held during a server shutdown gets the normal response, not a server error."""
    holding = asyncio.Event()

    async def stay_connected() -> Message:
        holding.set()
        return await asyncio.Future[Message]()

    timeline: list[str | float] = []
    client = Client(timeline, base=60_000, cap=60_000)
    monkeypatch.setattr(client, "receive", stay_connected)
    await client.request()
    timeline.clear()
    held_request = asyncio.create_task(client.request())
    await holding.wait()

    held_request.cancel()

    assert await held_request == 60_000
    assert timeline == ["handled", "http.response.start", "http.response.body"]


async def test_requests_without_a_client_address_share_a_counter(
    timeline: list[str | float],
) -> None:
    """A missing peer address does not avoid the tarpit."""
    client = Client(timeline)

    assert await client.request(None) == 0
    assert await client.request(None) == 100


async def test_health_checks_are_bypassed(timeline: list[str | float]) -> None:
    """Health checks are neither counted nor delayed, even for an offender."""
    client = Client(timeline)
    for _ in range(3):
        assert await client.request(path="/healthz") is None
    assert await client.request() == 0
    assert await client.request() == 100
    timeline.clear()

    await client.request(path="/healthz")

    assert timeline == ["handled", "http.response.start", "http.response.body"]


async def test_non_http_scopes_are_ignored(timeline: list[str | float]) -> None:
    """Other ASGI scopes pass straight through."""
    client = Client(timeline)

    assert await client.request(kind="websocket") is None
    assert await client.request() == 0


@pytest.mark.parametrize(("base", "cap"), [(0, 1000), (100, 0)])
async def test_zero_disables_delays(timeline: list[str | float], base: int, cap: int) -> None:
    """A zero base delay or cap turns the tarpit off."""
    client = Client(timeline, base, cap)
    for _ in range(5):
        assert await client.request() == 0

    assert not [entry for entry in timeline if isinstance(entry, float)]


async def test_persistent_offender_stays_at_the_cap(timeline: list[str | float]) -> None:
    """Very high offence counts stay capped."""
    client = Client(timeline)
    for _ in range(2000):
        await client.request()

    assert await client.request() == 1000


async def test_tracked_sources_are_bounded(
    timeline: list[str | float], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The least recently seen source is forgotten when the table is full."""
    monkeypatch.setattr(tarpit, "MAX_TRACKED_SOURCES", 2)
    client = Client(timeline)
    await client.request("192.0.2.1")
    await client.request("192.0.2.2")
    await client.request("192.0.2.1")
    await client.request("192.0.2.3")

    assert await client.request("192.0.2.1") == 200
    assert await client.request("192.0.2.2") == 0

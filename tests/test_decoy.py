"""Integration tests for the deceptive endpoints."""

import asyncio
import json
from base64 import b64encode, urlsafe_b64decode, urlsafe_b64encode
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, MockTransport
from pydantic import HttpUrl
from sqlalchemy import make_url, select
from starlette.requests import Request
from starlette.types import Message, Receive, Scope

from database_helpers import create_tables
from decoy_sentinel import events as event_storage
from decoy_sentinel import main
from decoy_sentinel.api import decoy as decoy_routes
from decoy_sentinel.api.decoy import MAX_BODY_BYTES
from decoy_sentinel.config import Settings
from decoy_sentinel.db import create_engine
from decoy_sentinel.main import create_app
from decoy_sentinel.middleware import tarpit
from decoy_sentinel.models import IntrusionEvent, ThreatType

WEBHOOK_URL: str = "https://hooks.example/secret-token"
FAR_FUTURE: int = 4_102_444_800
ADMIN_ROUTES: list[tuple[str, str]] = [
    ("GET", "/api/v1/internal/admin/users"),
    ("POST", "/api/v1/internal/config"),
]


def make_token(header: dict[str, object], claims: dict[str, object], signature: str = "sig") -> str:
    """Build a compact JWT."""
    segments = []
    for part in (header, claims):
        encoded = urlsafe_b64encode(json.dumps(part).encode())
        segments.append(encoded.rstrip(b"=").decode())
    return ".".join([*segments, signature])


UNVERIFIED_TOKEN: str = make_token({"alg": "RS256"}, {"sub": "alice", "exp": FAR_FUTURE})
ALG_NONE_TOKEN: str = make_token({"alg": "none"}, {"sub": "admin", "exp": FAR_FUTURE}, "")
EXPIRED_TOKEN: str = make_token({"alg": "RS256"}, {"sub": "alice", "exp": 1})
SUSPICIOUS_TOKEN: str = make_token({"alg": "RS256"}, {"role": "admin", "exp": FAR_FUTURE})


@dataclass(frozen=True)
class TokenCase:
    """A bearer token and how the admin routes should treat it."""

    token: str | None
    classification: str
    threat_type: ThreatType
    description: str


BAD_SIGNATURE: str = "The access token signature is invalid"
TOKEN_CASES: list[TokenCase] = [
    TokenCase(None, "MISSING", ThreatType.ADMIN_ENUMERATION, "Authentication is required"),
    TokenCase(UNVERIFIED_TOKEN, "UNVERIFIED", ThreatType.ADMIN_ENUMERATION, BAD_SIGNATURE),
    TokenCase(ALG_NONE_TOKEN, "ALG_NONE", ThreatType.JWT_TAMPER, BAD_SIGNATURE),
    TokenCase(EXPIRED_TOKEN, "EXPIRED", ThreatType.JWT_TAMPER, "The access token expired"),
    TokenCase("a.b", "MALFORMED", ThreatType.JWT_TAMPER, "The access token is malformed"),
    TokenCase(SUSPICIOUS_TOKEN, "SUSPICIOUS_CLAIMS", ThreatType.JWT_TAMPER, BAD_SIGNATURE),
]


@dataclass
class Decoy:
    """A running decoy with its captured alerts."""

    app: FastAPI
    client: AsyncClient
    alerts: list[httpx.Request] = field(default_factory=list)
    webhook_status: int = 200
    webhook_error: httpx.HTTPError | None = None

    def receive_alert(self, request: httpx.Request) -> httpx.Response:
        """Act as the webhook server."""
        self.alerts.append(request)
        if self.webhook_error is not None:
            raise self.webhook_error
        return httpx.Response(self.webhook_status)

    async def finish_recording(self, _: httpx.Response | None = None) -> None:
        """Wait for events and alerts that outlive their response."""
        await asyncio.gather(*self.app.state.recording_tasks)

    async def events(self) -> list[IntrusionEvent]:
        """Read every stored event, oldest first."""
        await self.finish_recording()
        async with self.app.state.session_factory() as session:
            result = await session.scalars(
                select(IntrusionEvent).order_by(IntrusionEvent.timestamp)
            )
            return list(result)


@pytest.fixture(name="settings")
def fixture_settings() -> Settings:
    """Use an alert webhook and very short delays."""
    return Settings(
        tarpit_base_delay_ms=1, max_tarpit_delay_ms=4, alert_webhook_url=HttpUrl(WEBHOOK_URL)
    )


@pytest.fixture(name="database_url")
def fixture_database_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Point DATABASE_URL at a temporary SQLite database."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    return url


@pytest.fixture(name="decoy")
async def fixture_decoy(settings: Settings, database_url: str) -> AsyncIterator[Decoy]:
    """Run the decoy with a temporary database and a fake webhook server."""
    engine = create_engine(make_url(database_url))
    await create_tables(engine)
    await engine.dispose()

    app = create_app(settings)
    transport = ASGITransport(app=app, client=("192.0.2.1", 1234))
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=transport, base_url="http://test") as client,
    ):
        decoy = Decoy(app, client)
        client.event_hooks["response"].append(decoy.finish_recording)
        async with AsyncClient(transport=MockTransport(decoy.receive_alert)) as webhook_client:
            app.state.http_client = webhook_client
            yield decoy


async def test_discovery_returns_metadata(decoy: Decoy) -> None:
    """The discovery document has every field the OIDC specification requires."""
    response = await decoy.client.get(
        "/.well-known/openid-configuration", headers={"User-Agent": "scanner/1.0"}
    )

    metadata = response.json()
    assert response.status_code == 200
    assert metadata["issuer"] == "https://sso.corp.internal"
    assert metadata["token_endpoint"] == "https://sso.corp.internal/oauth/token"  # noqa: S105
    assert {
        "authorization_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    } <= metadata.keys()
    (event,) = await decoy.events()
    assert event.threat_type is ThreatType.OIDC_PROBE
    assert event.source_ip == "192.0.2.1"
    assert event.method == "GET"
    assert event.path == "/.well-known/openid-configuration"
    assert event.user_agent == "scanner/1.0"
    assert event.payload_sha256 == sha256(b"").hexdigest()


@pytest.mark.parametrize(
    ("form", "status_code", "error"),
    [
        ({}, 400, "invalid_request"),
        ({"client_id": "app"}, 400, "invalid_request"),
        ({"grant_type": "magic", "client_id": "app"}, 400, "unsupported_grant_type"),
        ({"grant_type": "client_credentials"}, 401, "invalid_client"),
        ({"grant_type": "client_credentials", "client_id": "app"}, 401, "invalid_client"),
        ({"grant_type": "password", "client_id": "app"}, 401, "invalid_client"),
        ({"grant_type": "authorization_code", "client_id": "app"}, 401, "invalid_client"),
        ({"grant_type": "refresh_token", "client_id": "app"}, 401, "invalid_client"),
    ],
)
async def test_token_errors_are_realistic(
    decoy: Decoy, form: dict[str, str], status_code: int, error: str
) -> None:
    """Token requests fail with standard OAuth errors, and what they attempted is stored."""
    response = await decoy.client.post("/oauth/token", data=form)

    assert response.status_code == status_code
    assert response.json().keys() == {"error", "error_description"}
    assert response.json()["error"] == error
    assert response.headers["cache-control"] == "no-store"
    assert ("www-authenticate" in response.headers) is (status_code == 401)
    (event,) = await decoy.events()
    assert event.threat_type is ThreatType.CREDENTIAL_STUFFING
    assert json.loads(event.payload_preview) == {
        "grant_type": form.get("grant_type"),
        "client_id": form.get("client_id"),
    }


async def test_token_never_stores_submitted_secrets(decoy: Decoy) -> None:
    """Secrets are only represented by the hash of the body."""
    body = "grant_type=password&client_id=app&client_secret=hunter2&username=bob&password=hunter3"

    await decoy.client.post("/oauth/token", content=body)

    (event,) = await decoy.events()
    assert "hunter" not in event.payload_preview
    assert event.payload_sha256 == sha256(body.encode()).hexdigest()


@pytest.mark.parametrize(
    ("authorization", "client_id"),
    [
        ("Basic " + b64encode(b"my%20app:hunter2").decode(), "my app"),
        ("Basic " + b64encode(b":hunter2").decode(), None),
        ("Basic a", None),
        ("Basic " + b64encode(b"hunter2").decode(), None),
        ("Bearer abc", None),
    ],
)
async def test_token_captures_basic_auth_client_id(
    decoy: Decoy, authorization: str, client_id: str | None
) -> None:
    """The client id is also read from HTTP Basic credentials, without the secret."""
    await decoy.client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": authorization},
    )

    (event,) = await decoy.events()
    assert json.loads(event.payload_preview)["client_id"] == client_id


async def test_token_survives_hostile_bodies(decoy: Decoy) -> None:
    """Binary, oversized, and escape-laden bodies are stored safely."""
    oversized = b"grant_type=" + b"a" * (MAX_BODY_BYTES * 2)
    for body in (b"\xff\x00\xfe", b"client_id=%00%1b[31m%0aroot&grant_type=x", oversized):
        response = await decoy.client.post("/oauth/token", content=body)
        assert response.status_code == 400

    _, escaped, truncated = await decoy.events()
    assert "\\u001b" in escaped.payload_preview
    assert "\n" not in escaped.payload_preview
    assert truncated.payload_sha256 == sha256(oversized[:MAX_BODY_BYTES]).hexdigest()


@pytest.mark.parametrize("route", ADMIN_ROUTES)
@pytest.mark.parametrize("case", TOKEN_CASES, ids=lambda case: case.classification)
async def test_admin_routes_record_and_alert(
    decoy: Decoy, route: tuple[str, str], case: TokenCase
) -> None:
    """Every kind of token is rejected, stored, and reported to the webhook."""
    method, path = route
    headers = {} if case.token is None else {"Authorization": f"Bearer {case.token}"}

    response = await decoy.client.request(method, path, headers=headers)

    assert response.status_code == 401
    assert response.json()["error_description"] == case.description
    assert response.headers["www-authenticate"].startswith('Bearer realm="internal"')
    (event,) = await decoy.events()
    assert event.threat_type is case.threat_type
    assert (event.method, event.path) == (method, path)
    assert json.loads(event.payload_preview)["jwt"] == case.classification
    expected_payload = headers.get("Authorization", "").encode()
    assert event.payload_sha256 == sha256(expected_payload).hexdigest()
    (request,) = decoy.alerts
    alert = json.loads(request.content)
    assert str(request.url) == WEBHOOK_URL
    assert request.headers["content-type"] == "application/json"
    assert alert == {
        "event_id": str(event.id),
        "timestamp": event.timestamp.isoformat(),
        "source_ip": "192.0.2.1",
        "method": method,
        "path": path,
        "user_agent": event.user_agent,
        "threat_type": case.threat_type.value,
        "payload_sha256": event.payload_sha256,
        "payload_preview": event.payload_preview,
        "tarpit_delay_ms": 0,
    }


async def test_config_captures_the_body(decoy: Decoy) -> None:
    """The attempted configuration change is stored next to the token findings."""
    body = b'{"debug": true}'

    await decoy.client.post(
        "/api/v1/internal/config",
        content=body,
        headers={"Authorization": f"Bearer {ALG_NONE_TOKEN}"},
    )

    (event,) = await decoy.events()
    assert event.payload_sha256 == sha256(body).hexdigest()
    assert json.loads(event.payload_preview) == {
        "jwt": "ALG_NONE",
        "alg": "none",
        "expired": False,
        "suspicious": ["alg", "sub"],
        "body": '{"debug": true}',
    }


async def test_body_is_omitted_when_the_preview_is_full(
    decoy: Decoy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A token summary that leaves no room for the body does not hang the request."""
    monkeypatch.setattr(decoy_routes, "PAYLOAD_PREVIEW_MAX_LENGTH", 10)

    await decoy.client.post("/api/v1/internal/config", content=b"a" * MAX_BODY_BYTES)

    (event,) = await decoy.events()
    assert json.loads(event.payload_preview)["body"] == ""


async def test_every_route_alerts(decoy: Decoy) -> None:
    """Each decoy route sends one alert that matches its stored event."""
    await decoy.client.get("/.well-known/openid-configuration")
    await decoy.client.post(
        "/oauth/token",
        data={"grant_type": "password", "client_id": "app", "client_secret": "hunter2"},
    )
    await decoy.client.get("/api/v1/internal/admin/users")
    await decoy.client.post("/api/v1/internal/config")

    events = await decoy.events()
    alerts = [json.loads(request.content) for request in decoy.alerts]
    assert [alert["event_id"] for alert in alerts] == [str(event.id) for event in events]
    assert [alert["threat_type"] for alert in alerts] == [
        "OIDC_PROBE",
        "CREDENTIAL_STUFFING",
        "ADMIN_ENUMERATION",
        "ADMIN_ENUMERATION",
    ]
    assert "hunter2" not in decoy.alerts[1].content.decode()


async def test_health_checks_do_not_alert(decoy: Decoy) -> None:
    """Health checks are neither stored nor reported."""
    await decoy.client.get("/healthz")

    assert await decoy.events() == []
    assert decoy.alerts == []


async def test_alerts_are_optional(decoy: Decoy, settings: Settings) -> None:
    """Without a webhook URL, events are only stored."""
    settings.alert_webhook_url = None

    await decoy.client.get("/api/v1/internal/admin/users")

    assert len(await decoy.events()) == 1
    assert decoy.alerts == []


async def test_alert_text_is_bounded(decoy: Decoy) -> None:
    """A huge user agent is truncated in the database, and further in the alert."""
    await decoy.client.get("/api/v1/internal/admin/users", headers={"User-Agent": "a" * 5000})

    (event,) = await decoy.events()
    assert event.user_agent == "a" * 2048
    assert json.loads(decoy.alerts[0].content)["user_agent"] == "a" * 256


@pytest.mark.parametrize("error", [None, httpx.ConnectTimeout("secret-token")])
async def test_webhook_failure_is_logged_without_the_url(
    decoy: Decoy, caplog: pytest.LogCaptureFixture, error: httpx.HTTPError | None
) -> None:
    """An unavailable webhook affects neither the response nor the stored event."""
    decoy.webhook_status = 500
    decoy.webhook_error = error

    with caplog.at_level("INFO"):
        response = await decoy.client.get("/api/v1/internal/admin/users")

    assert response.status_code == 401
    assert len(await decoy.events()) == 1
    assert "Failed to send alert" in caplog.text
    assert "secret-token" not in caplog.text


async def test_database_failure_is_hidden_and_still_alerts(
    decoy: Decoy, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    """A storage failure is logged without attacker input and does not suppress the alert."""
    (tmp_path / "test.db").unlink()

    response = await decoy.client.get(
        "/api/v1/internal/admin/users", headers={"User-Agent": "attacker-input"}
    )

    assert response.status_code == 401
    assert "Failed to store event" in caplog.text
    assert "attacker-input" not in caplog.text
    assert len(decoy.alerts) == 1


async def test_client_disconnect_keeps_the_partial_body(decoy: Decoy) -> None:
    """A client that hangs up while sending its body is still recorded."""
    messages: list[Message] = [
        {"type": "http.request", "body": b"client_id=app", "more_body": True},
        {"type": "http.disconnect"},
    ]
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/oauth/token",
        "query_string": b"",
        "headers": [],
        "client": ("192.0.2.1", 1234),
    }

    async def receive() -> Message:
        return messages.pop(0)

    async def send(_: Message) -> None:
        pass

    await decoy.app(scope, receive, send)

    (event,) = await decoy.events()
    assert json.loads(event.payload_preview)["client_id"] == "app"


async def test_huge_path_is_truncated() -> None:
    """An event cannot store an unbounded path."""
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/" + "a" * 5000,
            "headers": [],
            "state": {"tarpit_delay_ms": 0},
        }
    )

    event = event_storage.build_event(request, ThreatType.OIDC_PROBE, b"", "", "a=1")

    assert len(event.path) == 2048


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@pytest.mark.parametrize("suffix", ["", "/"])
@pytest.mark.parametrize(
    ("path", "status_code"),
    [
        ("/.well-known/openid-configuration", 200),
        ("/.well-known/jwks.json", 200),
        ("/oauth/authorize", 400),
        ("/oauth/logout", 400),
        ("/oauth/userinfo", 401),
        ("/oauth/token", 405),
        ("/oauth/introspect", 405),
        ("/oauth/revoke", 405),
        ("/api/v1/internal/admin/users", 401),
        ("/api/v1/internal/config", 401),
    ],
)
async def test_every_method_is_recorded(
    decoy: Decoy, method: str, suffix: str, path: str, status_code: int
) -> None:
    """Probing a decoy path with any method or a trailing slash leaves an event and an alert."""
    if (path, method) == ("/oauth/token", "POST"):
        status_code = 400
    if (path, method) in {("/oauth/introspect", "POST"), ("/oauth/revoke", "POST")}:
        status_code = 401

    response = await decoy.client.request(method, path + suffix)

    assert response.status_code == status_code
    assert (response.headers.get("allow") == "POST") is (status_code == 405)
    (event,) = await decoy.events()
    assert (event.method, event.path) == (method, path + suffix)
    assert len(decoy.alerts) == 1


@pytest.mark.parametrize("path", ["/.well-known/openid-configuration", "/unknown"])
async def test_connections_are_closed(decoy: Decoy, path: str) -> None:
    """Responses that never read the body also end the connection."""
    response = await decoy.client.post(path)

    assert response.headers["connection"] == "close"


async def test_stalled_body_is_recorded(decoy: Decoy, monkeypatch: pytest.MonkeyPatch) -> None:
    """A client that stops sending is answered, disconnected, and recorded."""
    monkeypatch.setattr(decoy_routes, "BODY_TIMEOUT_SECONDS", 0.05)

    async def stalled_body() -> AsyncIterator[bytes]:
        yield b"client_id=app"
        await asyncio.Event().wait()

    response = await decoy.client.post("/oauth/token", content=stalled_body())

    assert response.status_code == 400
    assert response.headers["connection"] == "close"
    (event,) = await decoy.events()
    assert json.loads(event.payload_preview)["client_id"] == "app"


async def test_recording_does_not_wait_for_the_tarpit(
    decoy: Decoy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repeat offender is stored and reported while its response is still held back."""
    await decoy.client.get("/api/v1/internal/admin/users")
    release = asyncio.Event()

    async def wait_for_release(_: Receive, __: float) -> None:
        await release.wait()

    monkeypatch.setattr(tarpit, "hold_back", wait_for_release)
    request = asyncio.create_task(decoy.client.get("/api/v1/internal/admin/users"))
    async with asyncio.timeout(5):
        while len(decoy.alerts) < 2:
            await asyncio.wait([request], timeout=0.01)

    assert len(await decoy.events()) == 2
    assert not request.done()
    release.set()
    assert (await request).status_code == 401


async def test_hung_database_does_not_block_the_alert(
    decoy: Decoy, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Storage gives up on an unresponsive database, and the alert is sent regardless."""
    monkeypatch.setattr(event_storage, "STORE_TIMEOUT_SECONDS", 0.05)

    @asynccontextmanager
    async def hung_session() -> AsyncIterator[None]:
        await asyncio.Event().wait()
        yield

    monkeypatch.setattr(decoy.app.state, "session_factory", hung_session)

    response = await decoy.client.get("/api/v1/internal/admin/users")

    assert response.status_code == 401
    assert len(decoy.alerts) == 1
    assert "TimeoutError" in caplog.text


async def test_shutdown_finishes_recording(settings: Settings, database_url: str) -> None:
    """Recording that is still running at shutdown is completed first."""
    assert database_url
    app = create_app(settings)
    finished = []

    async def record() -> None:
        await asyncio.sleep(0.01)
        finished.append(True)

    async with app.router.lifespan_context(app):
        app.state.recording_tasks.add(asyncio.create_task(record()))

    assert finished == [True]


async def test_shutdown_abandons_stuck_recording(
    settings: Settings,
    database_url: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Recording that never finishes cannot block the shutdown."""
    assert database_url
    monkeypatch.setattr(main, "SHUTDOWN_TIMEOUT_SECONDS", 0.01)
    app = create_app(settings)

    async with asyncio.timeout(5), app.router.lifespan_context(app):
        stuck = asyncio.create_task(asyncio.Event().wait())
        app.state.recording_tasks.add(stuck)

    assert stuck.cancelled()
    assert "Abandoned 1 unfinished" in caplog.text


async def test_alert_flood_is_bounded(
    decoy: Decoy, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Alerts beyond the pending limit are dropped, but their events are still stored."""
    monkeypatch.setattr(decoy_routes, "MAX_PENDING_ALERTS", 2)
    decoy.client.event_hooks["response"].clear()
    slots = asyncio.Semaphore(0)
    decoy.app.state.alert_slots = slots

    for _ in range(5):
        await decoy.client.get("/api/v1/internal/admin/users")
    assert decoy.alerts == []
    slots.release()

    assert len(await decoy.events()) == 5
    assert len(decoy.alerts) == 2
    assert caplog.text.count("Dropped alert") == 3
    assert not decoy.app.state.pending_alerts


async def test_advertised_endpoints_exist(decoy: Decoy) -> None:
    """Every endpoint in the discovery document answers and leaves an event."""
    metadata = (await decoy.client.get("/.well-known/openid-configuration")).json()
    paths = ["/.well-known/openid-configuration"]
    for name, url in metadata.items():
        if not name.endswith(("_endpoint", "_uri")):
            continue
        path = url.removeprefix(metadata["issuer"])
        response = await decoy.client.get(path)
        assert response.status_code != 404
        paths.append(path)

    assert len(paths) == 8
    assert [event.path for event in await decoy.events()] == paths


async def test_jwks_contains_a_usable_key(decoy: Decoy) -> None:
    """The published key is a complete 2048-bit RSA signing key."""
    (key,) = (await decoy.client.get("/.well-known/jwks.json")).json()["keys"]

    assert (key["kty"], key["alg"], key["use"], key["e"]) == ("RSA", "RS256", "sig", "AQAB")
    modulus = int.from_bytes(urlsafe_b64decode(key["n"] + "=="))
    assert modulus.bit_length() == 2048


@pytest.mark.parametrize("path", ["/oauth/authorize", "/oauth/logout"])
async def test_browser_routes_capture_the_client_id(decoy: Decoy, path: str) -> None:
    """The client id is read from the query or the form, and nobody is redirected."""
    query = {"client_id": "app", "redirect_uri": "https://attacker.example"}

    response = await decoy.client.get(path, params=query)
    await decoy.client.post(path, data={"client_id": "form-app"})

    assert "location" not in response.headers
    first, second = await decoy.events()
    assert first.path == f"{path}?client_id&redirect_uri"
    assert json.loads(first.payload_preview) == {"client_id": "app"}
    assert json.loads(second.payload_preview) == {"client_id": "form-app"}


async def test_userinfo_inspects_the_token(decoy: Decoy) -> None:
    """Forged tokens are tampering, and a token in the body is never stored."""
    path = "/oauth/userinfo"
    await decoy.client.get(path, headers={"Authorization": f"Bearer {ALG_NONE_TOKEN}"})
    await decoy.client.post(path, data={"access_token": "hunter2"})

    tampered, probe = await decoy.events()
    assert tampered.threat_type is ThreatType.JWT_TAMPER
    assert probe.threat_type is ThreatType.OIDC_PROBE
    assert "hunter2" not in probe.payload_preview


@pytest.mark.parametrize("path", ["/oauth/introspect", "/oauth/revoke"])
async def test_token_management_never_stores_the_token(decoy: Decoy, path: str) -> None:
    """Only the client id of an introspection or revocation request is stored."""
    await decoy.client.post(path, data={"token": "hunter2", "client_id": "app"})

    (event,) = await decoy.events()
    assert json.loads(event.payload_preview) == {"grant_type": None, "client_id": "app"}
    assert "hunter2" not in decoy.alerts[0].content.decode()


async def test_admin_query_is_recorded(decoy: Decoy) -> None:
    """An attack in the query string is stored and reported as it was sent."""
    url = "/api/v1/internal/admin/users?id=1%20OR%201=1"

    await decoy.client.get(url)

    (event,) = await decoy.events()
    assert event.path == url
    assert json.loads(decoy.alerts[0].content)["path"] == url


async def test_oauth_query_values_are_not_stored(decoy: Decoy) -> None:
    """Outside the admin routes, only parameter names are kept, because values can be secrets."""
    await decoy.client.get("/oauth/token?client_secret=hunter2&hunter3&x=")

    (event,) = await decoy.events()
    assert event.path == "/oauth/token?client_secret&x"
    assert "hunter" not in decoy.alerts[0].content.decode()


@pytest.mark.parametrize("character", ["\u00e9", "\x01", '"', "\U0001f600"])
async def test_escaping_cannot_hide_fields(decoy: Decoy, character: str) -> None:
    """Characters that JSON escaping expands leave room for the other fields."""
    await decoy.client.post(
        "/oauth/token", data={"grant_type": character * 96, "client_id": "victim-app"}
    )

    (event,) = await decoy.events()
    preview = json.loads(event.payload_preview)
    assert preview["client_id"] == "victim-app"
    assert preview["grant_type"].startswith(character)


async def test_longest_inspection_is_valid_json(decoy: Decoy) -> None:
    """Even a token with every finding, and a body that needs escaping, fits the preview."""
    header: dict[str, object] = {"alg": "\u00e9" * 50, "jku": 1, "jwk": 1, "x5c": 1, "x5u": 1}
    claims: dict[str, object] = {"iat": "x", "nbf": "x", "admin": 1, "is_admin": 1}
    for name in ("groups", "permissions", "role", "roles", "scope", "scp", "sub"):
        claims[name] = "admin"

    await decoy.client.post(
        "/api/v1/internal/config",
        content="\u00e9" * 500,
        headers={"Authorization": f"Bearer {make_token(header, claims)}"},
    )

    (event,) = await decoy.events()
    preview = json.loads(event.payload_preview)
    assert len(preview["suspicious"]) == 17
    assert preview["body"].startswith("\u00e9")


async def test_tarpit_escalates_across_endpoints(decoy: Decoy) -> None:
    """The delay grows with each request from a source and is stored on every event."""
    await decoy.client.get("/.well-known/openid-configuration")
    await decoy.client.post("/oauth/token")
    await decoy.client.get("/healthz")
    await decoy.client.get("/api/v1/internal/admin/users")
    await decoy.client.post("/api/v1/internal/config")
    await decoy.client.post("/api/v1/internal/config")

    events = await decoy.events()
    assert [event.tarpit_delay_ms for event in events] == [0, 1, 2, 4, 4]


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
async def test_api_docs_are_not_exposed(decoy: Decoy, path: str) -> None:
    """Generated documentation would reveal the decoy."""
    response = await decoy.client.get(path)

    assert response.status_code == 404


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/.env"),
        ("POST", "/wp-login.php"),
        ("PROPFIND", "/webdav"),
        ("GET", "/healthz/"),
        ("GET", "/oauth/token//"),
    ],
)
async def test_unknown_paths_record_and_alert(decoy: Decoy, method: str, path: str) -> None:
    """A path without a route gets a generic error, and is stored and reported."""
    response = await decoy.client.request(method, path)

    assert response.status_code == 404
    assert response.json() == {"error": "not_found", "error_description": "Not Found"}
    (event,) = await decoy.events()
    assert event.threat_type is ThreatType.PATH_ENUMERATION
    assert event.method == method
    assert event.path == path
    (alert,) = decoy.alerts
    assert json.loads(alert.content)["event_id"] == str(event.id)


async def test_unknown_paths_never_store_submitted_secrets(decoy: Decoy) -> None:
    """Only the hash of the body and the names of query parameters are stored."""
    await decoy.client.post("/login?token=hunter2", data={"password": "hunter2"})

    (event,) = await decoy.events()
    assert event.path == "/login?token"
    assert event.payload_sha256 == sha256(b"password=hunter2").hexdigest()
    assert "hunter2" not in event.payload_preview
    assert "hunter2" not in decoy.alerts[0].content.decode()


async def test_forged_token_on_an_unknown_path_is_tampering(decoy: Decoy) -> None:
    """A forged token is a stronger signal than the path it was sent to."""
    await decoy.client.get("/api/v2/users", headers={"Authorization": f"Bearer {ALG_NONE_TOKEN}"})

    (event,) = await decoy.events()
    assert event.threat_type is ThreatType.JWT_TAMPER


async def test_unknown_paths_share_the_tarpit(decoy: Decoy) -> None:
    """Scanning for paths escalates the delay, which is stored on each event."""
    for path in ("/.env", "/.git/config", "/backup.sql"):
        await decoy.client.get(path)

    events = await decoy.events()
    assert [event.tarpit_delay_ms for event in events] == [0, 1, 2]


@pytest.mark.parametrize("method", ["PROPFIND", "TRACE", "MADEUP"])
@pytest.mark.parametrize(
    ("path", "threat_type"),
    [
        ("/.well-known/openid-configuration", ThreatType.OIDC_PROBE),
        ("/.well-known/jwks.json", ThreatType.OIDC_PROBE),
        ("/oauth/authorize", ThreatType.OIDC_PROBE),
        ("/oauth/logout", ThreatType.OIDC_PROBE),
        ("/oauth/userinfo", ThreatType.OIDC_PROBE),
        ("/oauth/token", ThreatType.CREDENTIAL_STUFFING),
        ("/oauth/introspect", ThreatType.CREDENTIAL_STUFFING),
        ("/oauth/revoke/", ThreatType.CREDENTIAL_STUFFING),
        ("/api/v1/internal/admin/users", ThreatType.ADMIN_ENUMERATION),
        ("/api/v1/internal/config", ThreatType.ADMIN_ENUMERATION),
    ],
)
async def test_unusual_methods_record_and_alert(
    decoy: Decoy, method: str, path: str, threat_type: ThreatType
) -> None:
    """A method that a route does not support is rejected, but recorded as usual for its path."""
    response = await decoy.client.request(method, path)

    assert response.status_code == 405
    assert response.json()["error"] == "method_not_allowed"
    (event,) = await decoy.events()
    assert event.threat_type is threat_type
    assert event.method == method
    assert event.path == path
    (alert,) = decoy.alerts
    assert json.loads(alert.content)["event_id"] == str(event.id)


async def test_unusual_methods_never_store_submitted_secrets(decoy: Decoy) -> None:
    """The secrets of a token request are left out whatever its method is."""
    await decoy.client.request(
        "PROPFIND", "/oauth/token", data={"client_id": "app", "client_secret": "hunter2"}
    )

    (event,) = await decoy.events()
    assert json.loads(event.payload_preview) == {"grant_type": None, "client_id": "app"}
    assert "hunter2" not in decoy.alerts[0].content.decode()


async def test_unusual_methods_on_the_health_check_are_not_recorded(decoy: Decoy) -> None:
    """The health check is not part of the decoy, whatever the method is."""
    response = await decoy.client.request("PROPFIND", "/healthz")

    assert response.status_code == 405
    assert await decoy.events() == []

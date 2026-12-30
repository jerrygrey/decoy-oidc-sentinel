"""Integration tests for the deceptive endpoints."""

import asyncio
import json
from base64 import b64encode, urlsafe_b64encode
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
from starlette.types import Message, Scope

from decoy_sentinel import events as event_storage
from decoy_sentinel.api import decoy as decoy_routes
from decoy_sentinel.api.decoy import MAX_BODY_BYTES
from decoy_sentinel.config import Settings
from decoy_sentinel.db import create_engine, create_tables
from decoy_sentinel.main import create_app
from decoy_sentinel.models import IntrusionEvent, ThreatType

WEBHOOK_URL = "https://hooks.example/secret-token"
FAR_FUTURE = 4_102_444_800
ADMIN_ROUTES = [("GET", "/api/v1/internal/admin/users"), ("POST", "/api/v1/internal/config")]


def make_token(header: dict[str, object], claims: dict[str, object], signature: str = "sig") -> str:
    """Build a compact JWT."""
    segments = []
    for part in (header, claims):
        encoded = urlsafe_b64encode(json.dumps(part).encode())
        segments.append(encoded.rstrip(b"=").decode())
    return ".".join([*segments, signature])


UNVERIFIED_TOKEN = make_token({"alg": "RS256"}, {"sub": "alice", "exp": FAR_FUTURE})
ALG_NONE_TOKEN = make_token({"alg": "none"}, {"sub": "admin", "exp": FAR_FUTURE}, "")
EXPIRED_TOKEN = make_token({"alg": "RS256"}, {"sub": "alice", "exp": 1})
SUSPICIOUS_TOKEN = make_token({"alg": "RS256"}, {"role": "admin", "exp": FAR_FUTURE})


@dataclass(frozen=True)
class TokenCase:
    """A bearer token and how the admin routes should treat it."""

    token: str | None
    classification: str
    threat_type: ThreatType
    description: str


BAD_SIGNATURE = "The access token signature is invalid"
TOKEN_CASES = [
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
        tarpit_base_delay_ms=1, tarpit_max_delay_ms=4, alert_webhook_url=HttpUrl(WEBHOOK_URL)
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

    event = event_storage.build_event(request, ThreatType.OIDC_PROBE, b"", "")

    assert len(event.path) == 2048


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@pytest.mark.parametrize("suffix", ["", "/"])
@pytest.mark.parametrize(
    ("path", "status_code"),
    [
        ("/.well-known/openid-configuration", 200),
        ("/oauth/token", 405),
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

    async def held_sleep(_: float) -> None:
        await release.wait()

    monkeypatch.setattr(asyncio, "sleep", held_sleep)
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

"""Deceptive OIDC and admin endpoints that record whoever calls them."""

import asyncio
import json
import logging
from base64 import b64decode
from collections.abc import Coroutine
from contextlib import suppress
from urllib.parse import parse_qs, unquote_plus

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from decoy_sentinel.alerts import MAX_PENDING_ALERTS, build_alert, send_alert
from decoy_sentinel.events import build_event, persist_event
from decoy_sentinel.models import (
    PAYLOAD_PREVIEW_MAX_LENGTH,
    IntrusionEvent,
    ThreatType,
    utc_now,
)
from decoy_sentinel.security.jwt_inspector import (
    JwtClassification,
    JwtInspection,
    inspect_authorization,
)

ISSUER: str = "https://sso.corp.internal"
MAX_BODY_BYTES: int = 16_384
BODY_TIMEOUT_SECONDS: int = 10
MAX_FIELD_LENGTH: int = 96
MAX_ALGORITHM_LENGTH: int = 16
GRANT_TYPES: list[str] = ["authorization_code", "client_credentials", "password", "refresh_token"]
METHODS: list[str] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
NO_STORE_HEADERS: dict[str, str] = {"Cache-Control": "no-store", "Pragma": "no-cache"}

DISCOVERY_METADATA: dict[str, str | list[str]] = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/oauth/authorize",
    "token_endpoint": f"{ISSUER}/oauth/token",
    "userinfo_endpoint": f"{ISSUER}/oauth/userinfo",
    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
    "introspection_endpoint": f"{ISSUER}/oauth/introspect",
    "revocation_endpoint": f"{ISSUER}/oauth/revoke",
    "end_session_endpoint": f"{ISSUER}/oauth/logout",
    "scopes_supported": ["openid", "profile", "email", "groups", "offline_access"],
    "response_types_supported": ["code"],
    "response_modes_supported": ["query", "form_post"],
    "grant_types_supported": GRANT_TYPES,
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    "code_challenge_methods_supported": ["S256"],
    "claims_supported": ["sub", "iss", "aud", "exp", "iat", "email", "name", "groups"],
}

# A public key whose private half was discarded.
JWKS: dict[str, list[dict[str, str]]] = {
    "keys": [
        {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "sso-signing-1",
            "e": "AQAB",
            "n": (
                "m0swn-pDMpFRLifGbx63zH-uALTZEIAErP5maUIPs4sImbGKhLNEEHOY21zDCeUl-_WIyC8sNvUo"
                "gEvwnVpmyvJ_LXJV-ECyX7IM5x1vh-oNn4Qf53sACXJlDCq98rLPL_ISnvRLgZEc3StLIfvu3jnp"
                "OabXAJuavsdI2LQiZ7NaHFlTij0WybS_OEOuqqH3SkwxvBT8LoO3je3t-Ck78L7DA48XoM4AmS0e"
                "cQTMnw68YEqeuqPX7ECyJw_h0fTM6eYMqMUcB4KojgIWUgK3rtv8tnmbCmHGvRlUxYYsD8gM1B8R"
                "CKLvVrpUSpbuuFowlcA2dIxpy-VGpHyc-geRaQ"
            ),
        }
    ]
}

INVALID_TOKEN_DESCRIPTIONS: dict[JwtClassification, str] = {
    JwtClassification.MALFORMED: "The access token is malformed",
    JwtClassification.EXPIRED: "The access token expired",
}

logger: logging.Logger = logging.getLogger(__name__)
router: APIRouter = APIRouter()


async def _receive_body(request: Request, body: bytearray) -> None:
    """Append chunks to the body until it ends or reaches the size limit."""
    async for chunk in request.stream():
        body += chunk
        if len(body) >= MAX_BODY_BYTES:
            break


async def _read_body(request: Request) -> bytes:
    """Read a bounded amount of the body, keeping what arrived if the client leaves or stalls."""
    body = bytearray()
    with suppress(ClientDisconnect, TimeoutError):
        async with asyncio.timeout(BODY_TIMEOUT_SECONDS):
            await _receive_body(request, body)
    return bytes(body[:MAX_BODY_BYTES])


def _start_recording(
    request: Request, recording: Coroutine[None, None, None]
) -> asyncio.Task[None]:
    """Run a coroutine independently of the response, keeping a reference until it finishes."""
    recording_tasks: set[asyncio.Task[None]] = request.app.state.recording_tasks
    task = asyncio.create_task(recording)
    recording_tasks.add(task)
    task.add_done_callback(recording_tasks.discard)
    return task


def _start_alert(request: Request, event: IntrusionEvent, webhook_url: str) -> None:
    """Start sending an alert, unless a flood has already queued too many."""
    state = request.app.state
    pending_alerts: set[asyncio.Task[None]] = state.pending_alerts
    if len(pending_alerts) >= MAX_PENDING_ALERTS:
        logger.warning("Dropped alert %s: too many are pending", event.id)
        return
    alert = build_alert(event)
    sending = send_alert(state.http_client, state.alert_slots, webhook_url, alert)
    task = _start_recording(request, sending)
    pending_alerts.add(task)
    task.add_done_callback(pending_alerts.discard)


def _record_event(request: Request, event: IntrusionEvent) -> None:
    """Start storing the event, and alerting if a webhook is set, before the tarpit delay."""
    state = request.app.state
    if (webhook_url := state.settings.alert_webhook_url) is not None:
        _start_alert(request, event, str(webhook_url))
    _start_recording(request, persist_event(state.session_factory, event))


def _get_query(request: Request) -> str:
    """Return the raw query string."""
    query: bytes = request.scope["query_string"]
    return query.decode("latin-1")


def _get_query_names(request: Request) -> str:
    """List the query parameter names without their values, which may be secrets."""
    names = []
    for parameter in _get_query(request).split("&"):
        name, separator, _ = parameter.partition("=")
        if separator:
            names.append(name)
    return "&".join(names)


def _truncate_escaped(text: str, max_length: int) -> str:
    """Shorten text until its JSON-escaped form, without quotes, fits the length."""
    max_length = max(max_length, 0)
    truncated = text[:max_length]
    while len(json.dumps(truncated)) - 2 > max_length:
        truncated = truncated[:-1]
    return truncated


def _get_field(form: dict[str, list[str]], name: str) -> str | None:
    """Return the first value of a form field."""
    if (values := form.get(name)) is None:
        return None
    return values[0]


def _describe_fields(fields: dict[str, str | None]) -> str:
    """Summarise submitted fields as JSON that fits the preview."""
    captured: dict[str, str | None] = {}
    for name, value in fields.items():
        if value is None:
            captured[name] = None
        else:
            captured[name] = _truncate_escaped(value, MAX_FIELD_LENGTH)
    return json.dumps(captured)


def _get_basic_client_id(authorization: str | None) -> str | None:
    """Extract the client id from an HTTP Basic Authorization header."""
    scheme, _, encoded = (authorization or "").partition(" ")
    if scheme.casefold() != "basic":
        return None
    try:
        credentials = b64decode(encoded).decode("utf-8", errors="replace")
    except ValueError:
        return None
    client_id, separator, _ = credentials.partition(":")
    if not separator:
        return None  # the whole value may be a secret
    return unquote_plus(client_id) or None


def _oauth_error(status_code: int, error: str, description: str) -> JSONResponse:
    """Build an OAuth 2.0 token endpoint error response."""
    headers = dict(NO_STORE_HEADERS)
    if status_code == 401:  # noqa: PLR2004 - HTTP status
        headers["WWW-Authenticate"] = 'Basic realm="oauth"'
    if status_code == 405:  # noqa: PLR2004 - HTTP status
        headers["Allow"] = "POST"
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers=headers,
    )


def _token_response(method: str, grant_type: str | None) -> JSONResponse:
    """Reject a token request the way a real authorization server would."""
    if method != "POST":
        return _oauth_error(405, "invalid_request", "The request method must be POST")
    if grant_type is None:
        return _oauth_error(400, "invalid_request", "Missing required parameter: grant_type")
    if grant_type not in GRANT_TYPES:
        return _oauth_error(400, "unsupported_grant_type", "The grant type is not supported")
    return _oauth_error(401, "invalid_client", "Client authentication failed")


def _bearer_error(classification: JwtClassification) -> JSONResponse:
    """Reject a bearer token the way a real resource server would."""
    if classification is JwtClassification.MISSING:
        error = "unauthorized"
        description = "Authentication is required"
        challenge = 'Bearer realm="internal"'
    else:
        error = "invalid_token"
        description = INVALID_TOKEN_DESCRIPTIONS.get(
            classification, "The access token signature is invalid"
        )
        challenge = f'Bearer realm="internal", error="{error}", error_description="{description}"'
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=401,
        headers={**NO_STORE_HEADERS, "WWW-Authenticate": challenge},
    )


def _describe_inspection(inspection: JwtInspection, body: bytes) -> str:
    """Summarise a token inspection, shortening the body so that the JSON fits the preview."""
    if (algorithm := inspection.algorithm) is not None:
        algorithm = _truncate_escaped(algorithm, MAX_ALGORITHM_LENGTH)
    summary = {
        "jwt": inspection.classification,
        "alg": algorithm,
        "expired": inspection.is_expired,
        "suspicious": inspection.suspicious_fields,
    }
    if body:
        summary["body"] = ""
        available_length = PAYLOAD_PREVIEW_MAX_LENGTH - len(json.dumps(summary))
        text = body.decode("utf-8", errors="replace")
        summary["body"] = _truncate_escaped(text, available_length)
    return json.dumps(summary)


def _get_threat_type(classification: JwtClassification, default: ThreatType) -> ThreatType:
    """Treat any token with a detected problem as tampering."""
    if classification in {JwtClassification.MISSING, JwtClassification.UNVERIFIED}:
        return default
    return ThreatType.JWT_TAMPER


async def _handle_admin_request(request: Request) -> JSONResponse:
    """Inspect the bearer token, then record the attempt."""
    body = await _read_body(request)
    authorization = request.headers.get("authorization")
    inspection = inspect_authorization(authorization, utc_now())
    threat_type = _get_threat_type(inspection.classification, ThreatType.ADMIN_ENUMERATION)
    payload = body or (authorization or "").encode("latin-1")
    preview = _describe_inspection(inspection, body)
    event = build_event(request, threat_type, payload, preview, _get_query(request))
    _record_event(request, event)
    return _bearer_error(inspection.classification)


@router.api_route("/.well-known/openid-configuration", methods=METHODS)
@router.api_route("/.well-known/openid-configuration/", methods=METHODS)
async def openid_configuration(request: Request) -> JSONResponse:
    """Serve discovery metadata for a fictitious internal identity provider."""
    event = build_event(request, ThreatType.OIDC_PROBE, b"", "", _get_query_names(request))
    _record_event(request, event)
    return JSONResponse(DISCOVERY_METADATA)


@router.api_route("/.well-known/jwks.json", methods=METHODS)
@router.api_route("/.well-known/jwks.json/", methods=METHODS)
async def jwks(request: Request) -> JSONResponse:
    """Serve a signing key that has never signed anything."""
    body = await _read_body(request)
    event = build_event(request, ThreatType.OIDC_PROBE, body, "", _get_query_names(request))
    _record_event(request, event)
    return JSONResponse(JWKS)


async def _handle_browser_request(request: Request, error: str, description: str) -> JSONResponse:
    """Capture the client id of a request that a browser would make, then reject it."""
    body = await _read_body(request)
    query_fields = parse_qs(_get_query(request))
    form = parse_qs(body.decode("utf-8", errors="replace"))
    client_id = _get_field(query_fields, "client_id") or _get_field(form, "client_id")
    preview = _describe_fields({"client_id": client_id})
    event = build_event(request, ThreatType.OIDC_PROBE, body, preview, _get_query_names(request))
    _record_event(request, event)
    return _oauth_error(400, error, description)


@router.api_route("/oauth/authorize", methods=METHODS)
@router.api_route("/oauth/authorize/", methods=METHODS)
async def authorize(request: Request) -> JSONResponse:
    """Reject every client, and never redirect, because the target would be attacker-chosen."""
    return await _handle_browser_request(
        request, "unauthorized_client", "The client is not registered"
    )


@router.api_route("/oauth/logout", methods=METHODS)
@router.api_route("/oauth/logout/", methods=METHODS)
async def logout(request: Request) -> JSONResponse:
    """Pretend that there is no session to end."""
    return await _handle_browser_request(request, "invalid_request", "No active session was found")


async def _record_bearer_request(request: Request, default: ThreatType) -> JwtClassification:
    """Inspect the bearer token, leaving out the body because it may contain secrets."""
    body = await _read_body(request)
    authorization = request.headers.get("authorization")
    inspection = inspect_authorization(authorization, utc_now())
    threat_type = _get_threat_type(inspection.classification, default)
    payload = body or (authorization or "").encode("latin-1")
    preview = _describe_inspection(inspection, b"")
    event = build_event(request, threat_type, payload, preview, _get_query_names(request))
    _record_event(request, event)
    return inspection.classification


async def record_unknown_path(request: Request) -> None:
    """Record a request that matches no route, such as a scanner looking for exposed files."""
    await _record_bearer_request(request, ThreatType.PATH_ENUMERATION)


@router.api_route("/oauth/userinfo", methods=METHODS)
@router.api_route("/oauth/userinfo/", methods=METHODS)
async def userinfo(request: Request) -> JSONResponse:
    """Reject every bearer token."""
    classification = await _record_bearer_request(request, ThreatType.OIDC_PROBE)
    return _bearer_error(classification)


async def _record_client_request(request: Request) -> str | None:
    """Capture the attempted client and grant type, but never the submitted secrets."""
    body = await _read_body(request)
    form = parse_qs(body.decode("utf-8", errors="replace"))
    grant_type = _get_field(form, "grant_type")
    if (client_id := _get_field(form, "client_id")) is None:
        client_id = _get_basic_client_id(request.headers.get("authorization"))
    preview = _describe_fields({"grant_type": grant_type, "client_id": client_id})
    event = build_event(
        request, ThreatType.CREDENTIAL_STUFFING, body, preview, _get_query_names(request)
    )
    _record_event(request, event)
    return grant_type


@router.api_route("/oauth/token", methods=METHODS)
@router.api_route("/oauth/token/", methods=METHODS)
async def token(request: Request) -> JSONResponse:
    """Reject every attempt to obtain a token."""
    grant_type = await _record_client_request(request)
    return _token_response(request.method, grant_type)


@router.api_route("/oauth/introspect", methods=METHODS)
@router.api_route("/oauth/introspect/", methods=METHODS)
@router.api_route("/oauth/revoke", methods=METHODS)
@router.api_route("/oauth/revoke/", methods=METHODS)
async def manage_token(request: Request) -> JSONResponse:
    """Reject the client before looking at the token it submitted."""
    await _record_client_request(request)
    if request.method != "POST":
        return _oauth_error(405, "invalid_request", "The request method must be POST")
    return _oauth_error(401, "invalid_client", "Client authentication failed")


@router.api_route("/api/v1/internal/admin/users", methods=METHODS)
@router.api_route("/api/v1/internal/admin/users/", methods=METHODS)
async def list_admin_users(request: Request) -> JSONResponse:
    """Pretend to guard a user directory."""
    return await _handle_admin_request(request)


@router.api_route("/api/v1/internal/config", methods=METHODS)
@router.api_route("/api/v1/internal/config/", methods=METHODS)
async def update_config(request: Request) -> JSONResponse:
    """Pretend to guard a configuration endpoint."""
    return await _handle_admin_request(request)

"""Deceptive OIDC and admin endpoints that record whoever calls them."""

import asyncio
import json
from base64 import b64decode
from collections.abc import Coroutine
from contextlib import suppress
from urllib.parse import parse_qs, unquote_plus

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from decoy_sentinel.alerts import build_alert, send_alert
from decoy_sentinel.events import build_event, persist_event
from decoy_sentinel.models import IntrusionEvent, ThreatType, utc_now
from decoy_sentinel.security.jwt_inspector import (
    JwtClassification,
    JwtInspection,
    inspect_authorization,
)

ISSUER = "https://sso.corp.internal"
MAX_BODY_BYTES = 65_536
BODY_TIMEOUT_SECONDS = 10
MAX_FIELD_LENGTH = 96
GRANT_TYPES = ["authorization_code", "client_credentials", "password", "refresh_token"]
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}

DISCOVERY_METADATA = {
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

INVALID_TOKEN_DESCRIPTIONS = {
    JwtClassification.MALFORMED: "The access token is malformed",
    JwtClassification.EXPIRED: "The access token expired",
}

router = APIRouter()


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


def _start_recording(request: Request, recording: Coroutine[None, None, None]) -> None:
    """Run a coroutine independently of the response, keeping a reference until it finishes."""
    recording_tasks: set[asyncio.Task[None]] = request.app.state.recording_tasks
    task = asyncio.create_task(recording)
    recording_tasks.add(task)
    task.add_done_callback(recording_tasks.discard)


def _record_event(request: Request, event: IntrusionEvent) -> None:
    """Start storing the event, and alerting if a webhook is set, before the tarpit delay."""
    state = request.app.state
    if (webhook_url := state.settings.alert_webhook_url) is not None:
        alert = build_alert(event)
        _start_recording(request, send_alert(state.http_client, str(webhook_url), alert))
    _start_recording(request, persist_event(state.session_factory, event))


def _get_basic_client_id(authorization: str | None) -> str | None:
    """Extract the client id from an HTTP Basic Authorization header."""
    scheme, _, encoded = (authorization or "").partition(" ")
    if scheme.casefold() != "basic":
        return None
    try:
        credentials = b64decode(encoded).decode("utf-8", errors="replace")
    except ValueError:
        return None
    client_id, _, _ = credentials.partition(":")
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


def _admin_response(classification: JwtClassification) -> JSONResponse:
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
    """Summarise a token inspection, with the body last because previews are truncated."""
    if (algorithm := inspection.algorithm) is not None:
        algorithm = algorithm[:16]
    summary = {
        "jwt": inspection.classification,
        "alg": algorithm,
        "expired": inspection.is_expired,
        "suspicious": inspection.suspicious_fields,
    }
    if body:
        summary["body"] = body.decode("utf-8", errors="replace")
    return json.dumps(summary)


def _get_threat_type(classification: JwtClassification) -> ThreatType:
    """Treat any token with a detected problem as tampering."""
    if classification in {JwtClassification.MISSING, JwtClassification.UNVERIFIED}:
        return ThreatType.ADMIN_ENUMERATION
    return ThreatType.JWT_TAMPER


async def _handle_admin_request(request: Request) -> JSONResponse:
    """Inspect the bearer token, then record the attempt."""
    body = await _read_body(request)
    authorization = request.headers.get("authorization")
    inspection = inspect_authorization(authorization, utc_now())
    threat_type = _get_threat_type(inspection.classification)
    payload = body or (authorization or "").encode("latin-1")
    event = build_event(request, threat_type, payload, _describe_inspection(inspection, body))
    _record_event(request, event)
    return _admin_response(inspection.classification)


@router.api_route("/.well-known/openid-configuration", methods=METHODS)
@router.api_route("/.well-known/openid-configuration/", methods=METHODS)
async def openid_configuration(request: Request) -> JSONResponse:
    """Serve discovery metadata for a fictitious internal identity provider."""
    event = build_event(request, ThreatType.OIDC_PROBE, b"", "")
    _record_event(request, event)
    return JSONResponse(DISCOVERY_METADATA)


@router.api_route("/oauth/token", methods=METHODS)
@router.api_route("/oauth/token/", methods=METHODS)
async def token(request: Request) -> JSONResponse:
    """Capture the attempted client and grant type, but never the submitted secrets."""
    body = await _read_body(request)
    form = parse_qs(body.decode("utf-8", errors="replace"))
    grant_type = form.get("grant_type", [None])[0]
    if (client_id := form.get("client_id", [None])[0]) is None:
        client_id = _get_basic_client_id(request.headers.get("authorization"))

    captured = {
        "grant_type": grant_type and grant_type[:MAX_FIELD_LENGTH],
        "client_id": client_id and client_id[:MAX_FIELD_LENGTH],
    }
    event = build_event(request, ThreatType.CREDENTIAL_STUFFING, body, json.dumps(captured))
    _record_event(request, event)
    return _token_response(request.method, grant_type)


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

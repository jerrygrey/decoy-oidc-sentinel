"""Tests for bearer token inspection."""

import json
import math
from base64 import urlsafe_b64encode
from datetime import UTC, datetime

import pytest

from decoy_sentinel.security.jwt_inspector import (
    JwtClassification,
    JwtInspection,
    inspect_authorization,
)

NOW: datetime = datetime(2026, 1, 1, tzinfo=UTC)
NOW_SECONDS: int = int(NOW.timestamp())
VALID_HEADER: dict[str, object] = {"alg": "RS256", "typ": "JWT"}
VALID_CLAIMS: dict[str, object] = {
    "sub": "alice",
    "iat": NOW_SECONDS - 60,
    "exp": NOW_SECONDS + 3600,
}


def encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_token(
    header: dict[str, object], claims: dict[str, object], signature: str = "c2lnbmF0dXJl"
) -> str:
    """Build a compact JWT."""
    return (
        f"{encode(json.dumps(header).encode())}.{encode(json.dumps(claims).encode())}.{signature}"
    )


def inspect(token: str) -> JwtInspection:
    """Inspect a token sent with the Bearer scheme."""
    return inspect_authorization(f"Bearer {token}", NOW)


@pytest.mark.parametrize("authorization", [None, "", "Basic YWRtaW46YWRtaW4=", "Bearertoken"])
def test_absent_bearer_token_is_missing(authorization: str | None) -> None:
    """Requests without a bearer token are classified as missing one."""
    assert inspect_authorization(authorization, NOW) == JwtInspection(JwtClassification.MISSING)


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
def test_ordinary_token_is_unverified(scheme: str) -> None:
    """A plausible token is never reported as valid, whatever the scheme's case."""
    token = make_token(VALID_HEADER, VALID_CLAIMS)

    inspection = inspect_authorization(f"{scheme} {token}", NOW)

    assert inspection == JwtInspection(JwtClassification.UNVERIFIED, "RS256")


@pytest.mark.parametrize("algorithm", ["none", "None", "NONE", "nOnE", " none "])
@pytest.mark.parametrize("signature", ["", "c2lnbmF0dXJl"])
def test_alg_none_is_detected(algorithm: str, signature: str) -> None:
    """Unsigned tokens are detected in any case, with or without a signature."""
    inspection = inspect(make_token({"alg": algorithm}, VALID_CLAIMS, signature))

    assert inspection.classification is JwtClassification.ALG_NONE
    assert inspection.algorithm == algorithm
    assert inspection.suspicious_fields == ("alg",)


def test_alg_none_keeps_other_findings() -> None:
    """An unsigned token still reports its expiry and suspicious claims."""
    claims = {"exp": NOW_SECONDS - 1, "role": "admin"}

    inspection = inspect(make_token({"alg": "none"}, claims, ""))

    assert inspection == JwtInspection(
        JwtClassification.ALG_NONE, "none", is_expired=True, suspicious_fields=("alg", "role")
    )


@pytest.mark.parametrize(
    ("offset", "expected"),
    [
        (-3600, JwtClassification.EXPIRED),
        (0, JwtClassification.EXPIRED),
        (1, JwtClassification.UNVERIFIED),
    ],
)
def test_expiry_boundary(offset: int, expected: JwtClassification) -> None:
    """A token expires at the exact second named by its exp claim."""
    claims = {**VALID_CLAIMS, "exp": NOW_SECONDS + offset}

    inspection = inspect(make_token(VALID_HEADER, claims))

    assert inspection.classification is expected
    assert inspection.is_expired is (expected is JwtClassification.EXPIRED)


HEADER_SEGMENT: str = encode(b'{"alg":"RS256"}')
CLAIMS_SEGMENT: str = encode(b'{"exp":1}')


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("", id="empty"),
        pytest.param("opaque", id="one-segment"),
        pytest.param(f"{HEADER_SEGMENT}.{CLAIMS_SEGMENT}", id="two-segments"),
        pytest.param(f"{HEADER_SEGMENT}.{CLAIMS_SEGMENT}.a.b.c", id="five-segments"),
        pytest.param("..", id="empty-segments"),
        pytest.param(f"{HEADER_SEGMENT}.{CLAIMS_SEGMENT}.", id="stripped-signature"),
        pytest.param(f"{HEADER_SEGMENT}.{CLAIMS_SEGMENT}.!!", id="invalid-signature"),
        pytest.param(f"!!!!.{CLAIMS_SEGMENT}.sig", id="not-base64"),
        pytest.param(f"é.{CLAIMS_SEGMENT}.sig", id="not-ascii"),
        pytest.param(f"a.{CLAIMS_SEGMENT}.sig", id="impossible-base64-length"),
        pytest.param(f"{encode(b'not json')}.{CLAIMS_SEGMENT}.sig", id="header-not-json"),
        pytest.param(f"{HEADER_SEGMENT}.{encode(b'not json')}.sig", id="claims-not-json"),
        pytest.param(f"{HEADER_SEGMENT}.{encode(b'[]')}.sig", id="claims-not-object"),
        pytest.param(f"{HEADER_SEGMENT}.{encode(bytes([0xFF, 0xFE, 0xFD]))}.sig", id="not-utf8"),
        pytest.param(f"{HEADER_SEGMENT}.{encode(b'[' * 200_000)}.sig", id="deeply-nested"),
        pytest.param(
            f"{HEADER_SEGMENT}.{encode(b'{"exp":' + b'9' * 5000 + b'}')}.sig", id="huge-integer"
        ),
    ],
)
def test_malformed_tokens(token: str) -> None:
    """Structurally invalid tokens are classified instead of raising."""
    assert inspect(token).classification is JwtClassification.MALFORMED


@pytest.mark.parametrize("name", ["jku", "jwk", "x5c", "x5u"])
def test_key_injection_headers_are_suspicious(name: str) -> None:
    """Headers that supply their own verification key are flagged."""
    header = {**VALID_HEADER, name: "https://attacker.example/keys"}

    inspection = inspect(make_token(header, VALID_CLAIMS))

    assert inspection.classification is JwtClassification.SUSPICIOUS_CLAIMS
    assert inspection.suspicious_fields == (name,)


@pytest.mark.parametrize(
    ("header", "algorithm"), [({"alg": "HS256"}, "HS256"), ({"alg": 1}, None), ({}, None)]
)
def test_unexpected_algorithm_is_suspicious(
    header: dict[str, object], algorithm: str | None
) -> None:
    """Algorithm confusion and missing or non-text algorithms are flagged."""
    inspection = inspect(make_token(header, VALID_CLAIMS))

    assert inspection == JwtInspection(
        JwtClassification.SUSPICIOUS_CLAIMS, algorithm, suspicious_fields=("alg",)
    )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("admin", True),
        ("is_admin", 1),
        ("role", "Administrator"),
        ("roles", ["user", "superuser"]),
        ("groups", [1, "root"]),
        ("scope", "openid admin:write"),
        ("scp", ["admin"]),
        ("permissions", ["admin"]),
        ("sub", "admin"),
        ("iat", NOW_SECONDS + 3600),
        ("iat", "yesterday"),
        ("nbf", NOW_SECONDS + 3600),
        ("exp", "never"),
        ("exp", True),
        ("exp", None),
        ("exp", -1),
        ("exp", math.inf),
        ("exp", math.nan),
        ("exp", 10**400),
    ],
)
def test_suspicious_claims(name: str, value: object) -> None:
    """Privilege claims and impossible dates are flagged by name."""
    inspection = inspect(make_token(VALID_HEADER, {**VALID_CLAIMS, name: value}))

    assert inspection.classification is JwtClassification.SUSPICIOUS_CLAIMS
    assert inspection.suspicious_fields == (name,)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("admin", False),
        ("roles", ["user"]),
        ("role", {"name": "user"}),
        ("iat", NOW_SECONDS + 30),
        ("nbf", NOW_SECONDS),
    ],
)
def test_harmless_claims_are_not_suspicious(name: str, value: object) -> None:
    """Ordinary roles and small clock differences are not flagged."""
    inspection = inspect(make_token(VALID_HEADER, {**VALID_CLAIMS, name: value}))

    assert inspection.classification is JwtClassification.UNVERIFIED


def test_missing_expiry_is_suspicious() -> None:
    """A token that never expires is flagged."""
    inspection = inspect(make_token(VALID_HEADER, {"sub": "alice"}))

    assert inspection.suspicious_fields == ("exp",)

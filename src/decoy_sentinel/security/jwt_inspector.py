"""Classification of bearer tokens without trusting or verifying them."""

import json
import re
from base64 import urlsafe_b64decode
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

EXPECTED_ALGORITHM: str = "RS256"
SEGMENT_COUNT: int = 3
SEGMENT_PATTERN: re.Pattern[str] = re.compile(r"[A-Za-z0-9_-]+")
CLOCK_SKEW_SECONDS: int = 60
MAX_NUMERIC_DATE: int = 253_402_300_799  # 9999-12-31T23:59:59Z

KEY_INJECTION_HEADERS: tuple[str, ...] = ("jku", "jwk", "x5c", "x5u")
ADMIN_FLAG_CLAIMS: tuple[str, ...] = ("admin", "is_admin")
PRIVILEGE_CLAIMS: tuple[str, ...] = (
    "groups",
    "permissions",
    "role",
    "roles",
    "scope",
    "scp",
    "sub",
)
PRIVILEGED_WORDS: tuple[str, ...] = ("admin", "root", "superuser")


class JwtClassification(StrEnum):
    """The most significant observation about a bearer token."""

    MISSING = "MISSING"
    MALFORMED = "MALFORMED"
    ALG_NONE = "ALG_NONE"
    EXPIRED = "EXPIRED"
    SUSPICIOUS_CLAIMS = "SUSPICIOUS_CLAIMS"
    UNVERIFIED = "UNVERIFIED"


@dataclass(frozen=True)
class JwtInspection:
    """What an untrusted token claims about itself."""

    classification: JwtClassification
    algorithm: str | None = None
    is_expired: bool = False
    suspicious_fields: tuple[str, ...] = ()


def _decode_segment(segment: str) -> dict[str, object]:
    """Decode a base64url JSON object, raising ValueError when it is not one."""
    if not SEGMENT_PATTERN.fullmatch(segment):
        msg = "Segment is not base64url"
        raise ValueError(msg)
    padding = "=" * (-len(segment) % 4)
    raw = urlsafe_b64decode(segment + padding)
    try:
        decoded = json.loads(raw)
    except RecursionError as error:
        msg = "Segment is nested too deeply"
        raise ValueError(msg) from error
    if not isinstance(decoded, dict):
        msg = "Segment is not a JSON object"
        raise ValueError(msg)  # noqa: TRY004 - callers treat every malformed segment alike
    return decoded


def _numeric_date(value: object) -> float | None:
    """Return a plausible NumericDate, or None for any other value."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if not 0 <= value <= MAX_NUMERIC_DATE:
        return None
    return float(value)


def _claims_privilege(value: object) -> bool:
    """Check whether a string or list of strings names a privileged role."""
    candidates = value if isinstance(value, list) else [value]
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        text = candidate.casefold()
        if any(word in text for word in PRIVILEGED_WORDS):
            return True
    return False


def _find_suspicious_fields(
    header: dict[str, object], claims: dict[str, object], now: float
) -> tuple[str, ...]:
    """Name the header and claim fields a legitimate token would not contain."""
    suspicious = [name for name in KEY_INJECTION_HEADERS if name in header]
    if header.get("alg") != EXPECTED_ALGORITHM:
        suspicious.append("alg")
    if _numeric_date(claims.get("exp")) is None:
        suspicious.append("exp")
    for name in ("iat", "nbf"):
        if name not in claims:
            continue
        date = _numeric_date(claims[name])
        if date is None or date > now + CLOCK_SKEW_SECONDS:
            suspicious.append(name)
    for name in ADMIN_FLAG_CLAIMS:
        if claims.get(name):
            suspicious.append(name)
    for name in PRIVILEGE_CLAIMS:
        if _claims_privilege(claims.get(name)):
            suspicious.append(name)
    return tuple(suspicious)


def _inspect_token(token: str, now: float) -> JwtInspection:
    """Classify a compact JWT."""
    segments = token.split(".")
    if len(segments) != SEGMENT_COUNT:
        return JwtInspection(JwtClassification.MALFORMED)
    try:
        header, claims = _decode_segment(segments[0]), _decode_segment(segments[1])
    except ValueError:
        return JwtInspection(JwtClassification.MALFORMED)

    raw_algorithm = header.get("alg")
    algorithm = raw_algorithm if isinstance(raw_algorithm, str) else None
    is_unsigned = algorithm is not None and algorithm.strip().casefold() == "none"
    expires_at = _numeric_date(claims.get("exp"))
    is_expired = expires_at is not None and expires_at <= now
    suspicious_fields = _find_suspicious_fields(header, claims, now)

    if is_unsigned:
        classification = JwtClassification.ALG_NONE
    elif not SEGMENT_PATTERN.fullmatch(segments[2]):
        classification = JwtClassification.MALFORMED
    elif is_expired:
        classification = JwtClassification.EXPIRED
    elif suspicious_fields:
        classification = JwtClassification.SUSPICIOUS_CLAIMS
    else:
        classification = JwtClassification.UNVERIFIED
    return JwtInspection(classification, algorithm, is_expired, suspicious_fields)


def inspect_authorization(authorization: str | None, now: datetime) -> JwtInspection:
    """Classify the bearer token in an Authorization header without verifying its signature."""
    scheme, _, token = (authorization or "").strip().partition(" ")
    if scheme.casefold() != "bearer":
        return JwtInspection(JwtClassification.MISSING)
    return _inspect_token(token.strip(), now.timestamp())

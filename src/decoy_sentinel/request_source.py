"""Identification of the client behind a request."""

from starlette.types import Scope

SOURCE_IP_MAX_LENGTH = 45


def get_source_ip(scope: Scope) -> str:
    """Return the peer address, ignoring spoofable forwarding headers."""
    if (client := scope.get("client")) is None:
        return "unknown"
    host: str = client[0]
    return host[:SOURCE_IP_MAX_LENGTH]

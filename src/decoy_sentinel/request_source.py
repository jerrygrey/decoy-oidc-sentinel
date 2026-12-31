"""Identification of the client behind a request."""

from ipaddress import IPv6Address, IPv6Network, ip_address

from starlette.types import Scope

from decoy_sentinel.models import SOURCE_IP_MAX_LENGTH

IPV6_NETWORK_PREFIX: int = 64
IPV6_SITE_PREFIX: int = 48


def get_source_ip(scope: Scope) -> str:
    """Return the peer address, ignoring spoofable forwarding headers."""
    if (client := scope.get("client")) is None:
        return "unknown"
    host: str = client[0]
    return host[:SOURCE_IP_MAX_LENGTH]


def get_source_network(source_ip: str, ipv6_prefix: int) -> str:
    """Reduce an IPv6 address to its network, within which one client can use any address."""
    try:
        address = ip_address(source_ip)
    except ValueError:
        return source_ip
    if not isinstance(address, IPv6Address) or address.ipv4_mapped is not None:
        return source_ip
    return str(IPv6Network((int(address), ipv6_prefix), strict=False))

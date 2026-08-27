from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


# ============================================================
# NETWORK DESTINATION SECURITY
# ============================================================

class UnsafeNetworkTarget(ValueError):
    """
    Raised when a URL or hostname resolves to a destination
    that FraudLens must not connect to.
    """


def _is_public_ip(address: str) -> bool:
    """
    Return True only for globally routable IP addresses.

    Private, loopback, link-local, multicast, unspecified,
    reserved, and otherwise non-global addresses are rejected.
    """

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False

    return ip.is_global


def _normalize_hostname(hostname: str | None) -> str:
    """
    Safely normalize a hostname for security checks.
    """

    if not isinstance(hostname, str):
        return ""

    return hostname.strip().lower().rstrip(".")


def validate_hostname(hostname: str | None) -> str:
    """
    Validate that a hostname is safe for FraudLens to contact.

    Literal IP addresses must be globally routable.

    Domain names are resolved before connection and every
    resolved address must be globally routable.

    The function fails closed: resolution failures or unsafe
    addresses are rejected.
    """

    host = _normalize_hostname(hostname)

    if not host:
        raise UnsafeNetworkTarget(
            "Network target has no hostname."
        )

    # --------------------------------------------------------
    # LITERAL IP ADDRESS
    # --------------------------------------------------------

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _is_public_ip(host):
            raise UnsafeNetworkTarget(
                "Network target is not publicly routable."
            )

        return host

    # --------------------------------------------------------
    # LOCALHOST
    # --------------------------------------------------------

    if host == "localhost":
        raise UnsafeNetworkTarget(
            "Localhost targets are not allowed."
        )

    # --------------------------------------------------------
    # DNS RESOLUTION
    # --------------------------------------------------------
    #
    # Resolve all addresses associated with the hostname.
    #
    # Every result must be publicly routable. Allowing one
    # public address alongside one private address would leave
    # room for unsafe connection behavior.
    # --------------------------------------------------------

    try:
        addresses = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise UnsafeNetworkTarget(
            f"Unable to safely resolve network target: {exc}"
        ) from exc

    if not addresses:
        raise UnsafeNetworkTarget(
            "Network target did not resolve to an address."
        )

    resolved_ips: set[str] = set()

    for _, _, _, _, sockaddr in addresses:
        address = sockaddr[0]

        if not isinstance(address, str):
            raise UnsafeNetworkTarget(
                "Network target resolved to an invalid address."
            )

        resolved_ips.add(address)

    if not resolved_ips:
        raise UnsafeNetworkTarget(
            "Network target did not resolve to an address."
        )

    for address in resolved_ips:
        if not _is_public_ip(address):
            raise UnsafeNetworkTarget(
                "Network target resolves to a non-public address."
            )

    return host


def validate_url(url: str) -> str:
    """
    Validate that a URL uses HTTP or HTTPS and points to a
    publicly routable network destination.

    Returns the normalized hostname when the destination is safe.
    """

    if not isinstance(url, str):
        raise UnsafeNetworkTarget(
            "Network target URL must be a string."
        )

    value = url.strip()

    if not value:
        raise UnsafeNetworkTarget(
            "Network target URL is empty."
        )

    try:
        parsed = urlparse(value)
    except ValueError as exc:
        raise UnsafeNetworkTarget(
            f"Network target URL is invalid: {exc}"
        ) from exc

    scheme = parsed.scheme.lower()

    if scheme not in (
        "http",
        "https",
    ):
        raise UnsafeNetworkTarget(
            "Only HTTP and HTTPS targets are allowed."
        )

    try:
        hostname = parsed.hostname
    except ValueError as exc:
        raise UnsafeNetworkTarget(
            f"Network target hostname is invalid: {exc}"
        ) from exc

    return validate_hostname(hostname)

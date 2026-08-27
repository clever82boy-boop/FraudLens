from __future__ import annotations

import ipaddress
import socket
import time
from typing import Iterable

import httpcore
from httpcore._backends.sync import SyncStream

from app.security.network import UnsafeNetworkTarget


class ValidatedNetworkBackend(httpcore.NetworkBackend):
    """
    Security-aware HTTP network backend.

    Resolves hostnames once, validates every resolved address,
    and connects directly to a validated public IP address.

    httpcore continues to handle HTTP and TLS, including TLS SNI.
    """

    def connect_tcp(
        self,
        origin: httpcore.Origin,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[
            tuple[int, int, int | bytes]
        ] | None = None,
    ) -> httpcore.NetworkStream:
        host = origin.host.decode("ascii") if isinstance(
            origin.host,
            bytes,
        ) else origin.host

        port = origin.port

        if not isinstance(host, str) or not host:
            raise UnsafeNetworkTarget(
                "Network connection has no valid hostname."
            )

        # ----------------------------------------------------
        # LITERAL IP
        # ----------------------------------------------------

        try:
            ipaddress.ip_address(host)
        except ValueError:
            addresses = self._resolve_hostname(
                host,
                port,
            )
        else:
            if not self._is_public_ip(host):
                raise UnsafeNetworkTarget(
                    "Network target is not publicly routable."
                )

            addresses = [host]

        # ----------------------------------------------------
        # CONNECT ONLY TO VALIDATED IP ADDRESSES
        # ----------------------------------------------------

        last_error: OSError | None = None

        for address in addresses:
            try:
                return self._connect_to_ip(
                    address=address,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )

            except OSError as exc:
                last_error = exc

        if last_error is not None:
            raise last_error

        raise UnsafeNetworkTarget(
            "Network target could not be connected safely."
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[
            tuple[int, int, int | bytes]
        ] | None = None,
    ) -> httpcore.NetworkStream:
        raise UnsafeNetworkTarget(
            "Unix socket connections are not allowed."
        )

    def sleep(
        self,
        seconds: float,
    ) -> None:
        time.sleep(seconds)

    # ========================================================
    # DNS RESOLUTION
    # ========================================================

    @classmethod
    def _resolve_hostname(
        cls,
        hostname: str,
        port: int,
    ) -> list[str]:

        try:
            results = socket.getaddrinfo(
                hostname,
                port,
                type=socket.SOCK_STREAM,
            )

        except OSError as exc:
            raise UnsafeNetworkTarget(
                f"Unable to safely resolve network target: {exc}"
            ) from exc

        if not results:
            raise UnsafeNetworkTarget(
                "Network target did not resolve to an address."
            )

        addresses: list[str] = []
        seen: set[str] = set()

        for _, _, _, _, sockaddr in results:
            address = sockaddr[0]

            if not isinstance(address, str):
                raise UnsafeNetworkTarget(
                    "Network target resolved to an invalid address."
                )

            if not cls._is_public_ip(address):
                raise UnsafeNetworkTarget(
                    "Network target resolves to a non-public address."
                )

            if address not in seen:
                seen.add(address)
                addresses.append(address)

        if not addresses:
            raise UnsafeNetworkTarget(
                "Network target did not resolve to a public address."
            )

        return addresses

    # ========================================================
    # IP VALIDATION
    # ========================================================

    @staticmethod
    def _is_public_ip(
        address: str,
    ) -> bool:

        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False

        return ip.is_global

    # ========================================================
    # DIRECT IP CONNECTION
    # ========================================================

    @staticmethod
    def _connect_to_ip(
        address: str,
        port: int,
        timeout: float | None,
        local_address: str | None,
        socket_options: Iterable[
            tuple[int, int, int | bytes]
        ] | None,
    ) -> httpcore.NetworkStream:

        ip = ipaddress.ip_address(address)

        family = (
            socket.AF_INET6
            if ip.version == 6
            else socket.AF_INET
        )

        sock = socket.socket(
            family,
            socket.SOCK_STREAM,
        )

        try:
            if timeout is not None:
                sock.settimeout(timeout)

            if socket_options:
                for level, option, value in socket_options:
                    sock.setsockopt(
                        level,
                        option,
                        value,
                    )

            if local_address:
                sock.bind(
                    (local_address, 0)
                )

            if family == socket.AF_INET6:
                destination = (
                    address,
                    port,
                    0,
                    0,
                )
            else:
                destination = (
                    address,
                    port,
                )

            sock.connect(destination)

            # Use httpcore's own socket stream implementation.
            return SyncStream(sock)

        except Exception:
            sock.close()
            raise

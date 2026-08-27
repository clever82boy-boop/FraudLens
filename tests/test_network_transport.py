from __future__ import annotations

import socket

import httpcore
import pytest

from app.security.network import UnsafeNetworkTarget
from app.security.transport import ValidatedNetworkBackend


def test_backend_rejects_private_dns_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(*args, **kwargs):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 80),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    backend = ValidatedNetworkBackend()

    origin = httpcore.Origin(
        b"http",
        b"example.test",
        80,
    )

    with pytest.raises(UnsafeNetworkTarget):
        backend.connect_tcp(origin)


def test_backend_rejects_mixed_public_private_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(*args, **kwargs):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 80),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("10.0.0.1", 80),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    backend = ValidatedNetworkBackend()

    origin = httpcore.Origin(
        b"http",
        b"example.test",
        80,
    )

    with pytest.raises(UnsafeNetworkTarget):
        backend.connect_tcp(origin)


def test_backend_connects_to_validated_ip_without_second_dns_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns_calls = []

    def fake_getaddrinfo(*args, **kwargs):
        dns_calls.append(args[0])

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 80),
            ),
        ]

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            self.destination = None

        def settimeout(self, value):
            pass

        def setsockopt(self, *args):
            pass

        def connect(self, destination):
            self.destination = destination

        def close(self):
            pass

        def send(self, data):
            return len(data)

        def recv(self, size):
            return b""

        def getsockname(self):
            return ("0.0.0.0", 0)

        def getpeername(self):
            return self.destination

    fake_socket = FakeSocket()

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    monkeypatch.setattr(
        socket,
        "socket",
        lambda *args, **kwargs: fake_socket,
    )

    backend = ValidatedNetworkBackend()

    origin = httpcore.Origin(
        b"http",
        b"example.test",
        80,
    )

    stream = backend.connect_tcp(origin)

    assert stream is not None
    assert dns_calls == ["example.test"]
    assert fake_socket.destination == (
        "8.8.8.8",
        80,
    )

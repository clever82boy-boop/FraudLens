from __future__ import annotations

import socket

import httpx

from app.analyzers.website import analyze_website


def test_website_request_does_not_bypass_validated_dns(
    monkeypatch,
):
    calls = 0

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):
        nonlocal calls
        calls += 1

        if calls == 1:
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("8.8.8.8", 0),
                ),
            ]

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            raise AssertionError(
                "Unsafe DNS result must never reach the HTTP request"
            )

    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: FakeClient(),
    )

    result = analyze_website(
        "https://example.test"
    )

    assert result["reachable"] is False
    assert result["errors"]

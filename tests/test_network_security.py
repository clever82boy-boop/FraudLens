from __future__ import annotations

import socket

import pytest

from app.security.network import (
    UnsafeNetworkTarget,
    validate_hostname,
    validate_url,
)


# ============================================================
# LITERAL IP ADDRESS TESTS
# ============================================================

@pytest.mark.parametrize(
    "hostname",
    [
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
    ],
)
def test_non_public_literal_ips_are_rejected(
    hostname: str,
) -> None:

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            hostname
        )


def test_public_literal_ip_is_allowed() -> None:

    result = validate_hostname(
        "8.8.8.8"
    )

    assert result == "8.8.8.8"


# ============================================================
# LOCALHOST TESTS
# ============================================================

@pytest.mark.parametrize(
    "hostname",
    [
        "localhost",
        "LOCALHOST",
        " localhost ",
    ],
)
def test_localhost_is_rejected(
    hostname: str,
) -> None:

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            hostname
        )


# ============================================================
# DNS RESOLUTION TESTS
# ============================================================

def test_hostname_resolving_to_private_ip_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            "example.test"
        )


def test_hostname_with_mixed_public_and_private_ips_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("10.0.0.1", 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            "example.test"
        )


def test_hostname_with_only_public_ips_is_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 0),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2001:4860:4860::8888", 0, 0, 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    result = validate_hostname(
        "example.test"
    )

    assert result == "example.test"


def test_dns_failure_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):

        raise socket.gaierror(
            "DNS failure"
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            "example.test"
        )


# ============================================================
# URL VALIDATION TESTS
# ============================================================

@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "",
        "   ",
    ],
)
def test_unsupported_urls_are_rejected(
    url: str,
) -> None:

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_url(
            url
        )


def test_private_ip_url_is_rejected() -> None:

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_url(
            "http://127.0.0.1/"
        )


def test_public_ip_url_is_allowed() -> None:

    result = validate_url(
        "https://8.8.8.8/"
    )

    assert result == "8.8.8.8"


# ============================================================
# DNS REBINDING / RESOLUTION CONSISTENCY TESTS
# ============================================================

def test_hostname_resolution_is_performed_once_per_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):
        calls.append(args[0])

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    result = validate_hostname(
        "example.test"
    )

    assert result == "example.test"
    assert calls == ["example.test"]


def test_changing_dns_results_are_not_treated_as_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):
        nonlocal call_count

        call_count += 1

        if call_count == 1:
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

    # The validation itself must succeed using the first
    # resolution result. The security boundary must not
    # subsequently trust an independent unsafe resolution.
    result = validate_hostname(
        "example.test"
    )

    assert result == "example.test"
    assert call_count == 1


def test_all_resolved_addresses_must_remain_public(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fake_getaddrinfo(
        *args,
        **kwargs,
    ):

        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 0),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("::1", 0, 0, 0),
            ),
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    with pytest.raises(
        UnsafeNetworkTarget
    ):
        validate_hostname(
            "example.test"
        )

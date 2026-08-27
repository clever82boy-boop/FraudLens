from __future__ import annotations

import httpx

from app.analyzers.rdap import get_rdap_data


def test_rdap_does_not_follow_redirects_to_private_targets(
    monkeypatch,
):
    class FakeResponse:
        status_code = 302
        headers = {
            "location": "http://127.0.0.1:8000/admin",
        }

        def raise_for_status(self):
            return None

        def json(self):
            return {}

    called_urls = []

    def fake_get(url, **kwargs):
        called_urls.append(url)
        return FakeResponse()

    monkeypatch.setattr(
        httpx,
        "get",
        fake_get,
    )

    result = get_rdap_data(
        "example.com"
    )

    assert called_urls == [
        "https://rdap.org/domain/example.com"
    ]

    assert result["found"] is False
    assert result["error"]


def test_rdap_does_not_follow_redirects(
    monkeypatch,
):
    captured = {}

    class FakeResponse:
        status_code = 200
        headers = {}

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "events": [],
                "status": [],
                "nameservers": [],
                "entities": [],
            }

    def fake_get(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return FakeResponse()

    monkeypatch.setattr(
        httpx,
        "get",
        fake_get,
    )

    result = get_rdap_data(
        "example.com"
    )

    assert result["found"] is True

    assert captured["url"] == (
        "https://rdap.org/domain/example.com"
    )

    assert (
        captured["kwargs"]["follow_redirects"]
        is False
    )

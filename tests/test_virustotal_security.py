from __future__ import annotations

import httpx

from app.reputation.virustotal import VirusTotalProvider


def test_virustotal_client_does_not_follow_redirects(
    monkeypatch,
):
    captured = {}

    class FakeResponse:
        status_code = 404

        def json(self):
            return {}

    class FakeClient:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, **kwargs):
            captured["url"] = url
            captured["get_kwargs"] = kwargs
            return FakeResponse()

    monkeypatch.setattr(
        httpx,
        "Client",
        FakeClient,
    )

    provider = VirusTotalProvider(
        api_key="test-key",
    )

    data, error = provider._get(
        "/files/"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )

    assert data is None
    assert error == (
        "VirusTotal API returned HTTP 404."
    )

    assert captured["kwargs"][
        "follow_redirects"
    ] is False

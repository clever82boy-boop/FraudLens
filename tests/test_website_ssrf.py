from __future__ import annotations

import httpx

from app.analyzers.website import analyze_website


def test_website_analyzer_blocks_unsafe_initial_target(monkeypatch):
    called = False

    def fake_get(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("HTTP request should not be attempted")

    monkeypatch.setattr(httpx.Client, "get", fake_get)

    result = analyze_website("http://127.0.0.1:8000")

    assert result["reachable"] is False
    assert called is False
    assert result["errors"]


def test_website_analyzer_blocks_redirect_to_private_target(monkeypatch):
    class FakeResponse:
        status_code = 302
        headers = {
            "location": "http://127.0.0.1:8000/admin",
            "content-type": "text/html",
        }
        history = []
        url = "https://attacker.example"

        @property
        def text(self):
            return ""

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            assert url == "https://attacker.example"
            return FakeResponse()

    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: FakeClient(),
    )

    result = analyze_website("https://attacker.example")

    assert result["reachable"] is False
    assert result["errors"]


def test_website_analyzer_allows_safe_redirect(monkeypatch):
    class FakeResponse:
        def __init__(
            self,
            url,
            status_code,
            headers,
            text="",
        ):
            self.url = url
            self.status_code = status_code
            self.headers = headers
            self._text = text

        @property
        def text(self):
            return self._text

        @property
        def is_redirect(self):
            return self.status_code in {
                301,
                302,
                303,
                307,
                308,
            }

    responses = [
        FakeResponse(
            "https://example.com",
            301,
            {
                "location": "https://www.example.com",
                "content-type": "text/html",
            },
        ),
        FakeResponse(
            "https://www.example.com",
            200,
            {
                "content-type": "text/html",
            },
            "<html><title>Example</title></html>",
        ),
    ]

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            if url == "https://example.com":
                return responses[0]

            if url == "https://www.example.com":
                return responses[1]

            raise AssertionError(
                f"Unexpected request URL: {url}"
            )

    monkeypatch.setattr(
        "app.analyzers.website.validate_url",
        lambda url: url,
    )

    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: FakeClient(),
    )

    result = analyze_website(
        "https://example.com"
    )

    assert result["reachable"] is True
    assert result["status_code"] == 200
    assert result["final_url"] == (
        "https://www.example.com"
    )
    assert result["redirect_count"] == 1

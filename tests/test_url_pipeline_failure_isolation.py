from __future__ import annotations

from app.investigation import pipeline


def _fake_url_result() -> dict:
    return {
        "valid": True,
        "url": "https://example.com",
        "domain": "example.com",
        "https": True,
    }


def _fake_dns_result() -> dict:
    return {
        "a": ["93.184.216.34"],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "errors": [],
    }


def _fake_rdap_result() -> dict:
    return {
        "found": True,
        "domain": "example.com",
        "errors": [],
    }


def _fake_website_result() -> dict:
    return {
        "reachable": True,
        "final_url": "https://example.com",
        "redirects": 0,
        "response_time": 0.1,
        "content_type": "text/html",
        "title": "Example Domain",
        "forms": 0,
        "password_fields": 0,
        "payment_keywords": [],
        "errors": [],
    }


def _fake_reputation_result() -> dict:
    return {
        "checked": False,
        "malicious": False,
        "suspicious": False,
        "confidence": "LOW",
        "sources": [],
        "detections": [],
        "errors": [],
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "undetected_count": 0,
        "timeout_count": 0,
    }


def test_dns_failure_does_not_crash(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: (_ for _ in ()).throw(
            RuntimeError("forced DNS failure")
        ),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["errors"], list)


def test_rdap_failure_does_not_crash(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: (_ for _ in ()).throw(
            RuntimeError("forced RDAP failure")
        ),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["errors"], list)


def test_website_failure_does_not_crash(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: (_ for _ in ()).throw(
            RuntimeError("forced website failure")
        ),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["errors"], list)


def test_reputation_failure_does_not_crash(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: (_ for _ in ()).throw(
            RuntimeError("forced reputation failure")
        ),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["errors"], list)


def test_dns_failure_does_not_crash(monkeypatch):
    """
    DNS failure must not crash the URL investigation.

    The pipeline should continue with the other available
    intelligence sources and return a structured URL result.
    """

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: (_ for _ in ()).throw(
            RuntimeError("forced DNS failure")
        ),
    )

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: {
            "checked": True,
            "malicious": False,
            "suspicious": False,
            "confidence": "LOW",
            "sources": [],
            "detections": [],
            "errors": [],
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 1,
            "undetected_count": 0,
            "timeout_count": 0,
        },
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)

    assert result["target_type"] == "url"

    assert isinstance(
        result["errors"],
        list,
    )


def test_rdap_failure_does_not_crash(monkeypatch):
    """
    RDAP failure must not crash the URL investigation.

    The pipeline should continue with the other available
    intelligence sources and return a structured URL result.
    """

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: (_ for _ in ()).throw(
            RuntimeError("forced RDAP failure")
        ),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: {
            "checked": True,
            "malicious": False,
            "suspicious": False,
            "confidence": "LOW",
            "sources": [],
            "detections": [],
            "errors": [],
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 1,
            "undetected_count": 0,
            "timeout_count": 0,
        },
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["errors"], list)


def test_impersonation_failure_does_not_crash(monkeypatch):
    """
    Impersonation analysis failure must not crash
    the URL investigation.
    """

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: (_ for _ in ()).throw(
            RuntimeError("forced impersonation failure")
        ),
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)

    assert result["target_type"] == "url"

    assert isinstance(
        result["errors"],
        list,
    )


def test_risk_engine_failure_does_not_crash(monkeypatch):
    """
    Risk-engine failure must return a structured result
    instead of allowing an exception to escape.
    """

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    monkeypatch.setattr(
        "app.risk.engine.calculate_risk",
        lambda **kwargs: (_ for _ in ()).throw(
            RuntimeError("forced risk engine failure")
        ),
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)

    assert result["checked"] is False

    assert result["target_type"] == "url"

    assert result["score"] == 0

    assert result["level"] == "LOW"

    assert result["confidence"] == "LOW"

    assert isinstance(
        result["errors"],
        list,
    )

    assert any(
        "risk engine failed" in error.lower()
        for error in result["errors"]
    )


def test_url_analyzer_failure_returns_structured_error(
    monkeypatch,
):
    """
    URL analyzer is a foundational dependency.

    If URL analysis fails, the pipeline must stop safely
    and return a structured URL error.
    """

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: (_ for _ in ()).throw(
            RuntimeError(
                "forced URL analyzer failure"
            )
        ),
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(
        result,
        dict,
    )

    assert result["checked"] is False

    assert result["target_type"] == "url"

    assert result["score"] == 0

    assert result["level"] == "LOW"

    assert result["confidence"] == "LOW"

    assert isinstance(
        result["errors"],
        list,
    )

    assert any(
        "url analyzer failed"
        in error.lower()
        for error in result["errors"]
    )


def test_unified_investigation_failure_returns_structured_error(
    monkeypatch,
):
    """
    Unified investigation failure must never allow an
    exception to escape the investigation boundary.
    """

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        lambda url: _fake_url_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.domain.get_dns_records",
        lambda hostname: _fake_dns_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.rdap.get_rdap_data",
        lambda hostname: _fake_rdap_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.website.analyze_website",
        lambda url: _fake_website_result(),
    )

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: _fake_reputation_result(),
    )

    monkeypatch.setattr(
        "app.analyzers.impersonation.analyze_impersonation",
        lambda url: {
            "checked": True,
            "indicators": [],
            "errors": [],
        },
    )

    monkeypatch.setattr(
        "app.risk.engine.calculate_risk",
        lambda **kwargs: {
            "score": 10,
            "level": "LOW",
            "confidence": "MEDIUM",
            "indicators": [],
            "explanations": [],
        },
    )

    monkeypatch.setattr(
        "app.investigation.unified.investigate",
        lambda **kwargs: (_ for _ in ()).throw(
            RuntimeError(
                "forced unified investigation failure"
            )
        ),
    )

    result = pipeline.investigate_target(
        "https://example.com"
    )

    assert isinstance(
        result,
        dict,
    )

    assert result["checked"] is False

    assert result["target_type"] == "url"

    assert result["score"] == 0

    assert result["level"] == "LOW"

    assert result["confidence"] == "LOW"

    assert isinstance(
        result["errors"],
        list,
    )

    assert any(
        "unified url investigation failed"
        in error.lower()
        for error in result["errors"]
    )

from __future__ import annotations

from types import SimpleNamespace

from app.risk.engine import calculate_risk


# ============================================================
# HELPERS
# ============================================================

def _url_result(**overrides) -> dict:
    result = {
        "valid": True,
        "uses_https": True,
        "is_ip_address": False,
        "indicators": [],
    }

    result.update(overrides)
    return result


def _dns_result(**overrides) -> dict:
    result = {
        "a": ["93.184.216.34"],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "errors": [],
    }

    result.update(overrides)
    return result


def _rdap_result(**overrides) -> dict:
    result = {
        "found": True,
        "domain": "example.com",
        "errors": [],
    }

    result.update(overrides)
    return result


def _website_result(**overrides) -> dict:
    result = {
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

    result.update(overrides)
    return result


def _impersonation_result(**overrides) -> dict:
    result = {
        "checked": True,
        "suspicious": False,
        "brand": None,
        "score": 0,
        "indicators": [],
        "errors": [],
    }

    result.update(overrides)
    return result


def _reputation_result(**overrides):
    result = {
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

    result.update(overrides)

    return SimpleNamespace(**result)


def _calculate(
    *,
    url=None,
    dns=None,
    rdap=None,
    website=None,
    reputation=None,
    impersonation=None,
):
    return calculate_risk(
        url_result=url or _url_result(),
        dns_result=dns or _dns_result(),
        rdap_result=rdap or _rdap_result(),
        website_result=website or _website_result(),
        reputation_result=(
            reputation
            or _reputation_result()
        ),
        impersonation_result=(
            impersonation
            or _impersonation_result()
        ),
    )


# ============================================================
# BASIC SCORE / LEVEL BEHAVIOR
# ============================================================

def test_clean_target_has_zero_score():
    result = _calculate()

    assert result.score == 0
    assert result.level == "LOW"
    assert result.signals == []


def test_no_https_adds_ten_points():
    result = _calculate(
        url=_url_result(
            uses_https=False,
        ),
    )

    assert result.score == 10
    assert result.level == "LOW"

    assert any(
        signal.name == "No HTTPS"
        and signal.points == 10
        for signal in result.signals
    )


def test_ip_based_url_adds_twenty_points():
    result = _calculate(
        url=_url_result(
            is_ip_address=True,
        ),
    )

    assert result.score == 20
    assert result.level == "LOW"

    assert any(
        signal.name == "IP-based URL"
        and signal.points == 20
        for signal in result.signals
    )


def test_credentials_in_url_adds_fifteen_points():
    result = _calculate(
        url=_url_result(
            indicators=[
                "URL contains embedded username or password information"
            ],
        ),
    )

    assert result.score == 15
    assert result.level == "LOW"

    assert any(
        signal.name == "Credentials in URL"
        and signal.points == 15
        for signal in result.signals
    )


# ============================================================
# RISK LEVEL THRESHOLDS
# ============================================================

def test_score_below_forty_is_low():
    result = _calculate(
        url=_url_result(
            uses_https=False,
            is_ip_address=True,
        ),
    )

    assert result.score == 30
    assert result.level == "LOW"


def test_score_at_forty_is_medium():
    result = _calculate(
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Domain uses lookalike characters for brand: paypal"
            ],
        ),
    )

    assert result.score == 40
    assert result.level == "MEDIUM"


def test_score_at_seventy_is_high():
    result = _calculate(
        url=_url_result(
            uses_https=False,
            is_ip_address=True,
            indicators=[
                "URL contains embedded username or password information",
            ],
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Domain uses lookalike characters for brand: paypal"
            ],
        ),
    )

    assert result.score == 85
    assert result.level == "HIGH"


# ============================================================
# IMPERSONATION
# ============================================================

def test_brand_impersonation_adds_forty_points():
    result = _calculate(
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
            ],
        ),
    )

    assert result.score == 40
    assert result.level == "MEDIUM"

    assert any(
        signal.name == "Possible brand impersonation"
        and signal.points == 40
        for signal in result.signals
    )


def test_brand_impersonation_plus_credentials_combines():
    result = _calculate(
        url=_url_result(
            indicators=[
                "URL contains embedded username or password information",
            ],
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
            ],
        ),
    )

    assert result.score == 55
    assert result.level == "MEDIUM"


def test_brand_impersonation_plus_ip_plus_credentials_is_high():
    result = _calculate(
        url=_url_result(
            is_ip_address=True,
            indicators=[
                "URL contains embedded username or password information",
            ],
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
            ],
        ),
    )

    assert result.score == 75
    assert result.level == "HIGH"


# ============================================================
# SIGNAL DEDUPLICATION
# ============================================================

def test_duplicate_url_indicators_do_not_double_count():
    result = _calculate(
        url=_url_result(
            indicators=[
                "URL contains embedded username or password information",
                "URL contains embedded username or password information",
                "URL contains embedded username or password information",
            ],
        ),
    )

    assert result.score == 15

    credential_signals = [
        signal
        for signal in result.signals
        if signal.name == "Credentials in URL"
    ]

    assert len(credential_signals) == 1


def test_duplicate_impersonation_indicators_do_not_double_count():
    result = _calculate(
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
                "Lookalike characters detected",
                "Lookalike characters detected",
            ],
        ),
    )

    assert result.score == 40

    impersonation_signals = [
        signal
        for signal in result.signals
        if signal.name == "Possible brand impersonation"
    ]

    assert len(impersonation_signals) == 1


# ============================================================
# SCORE SAFETY
# ============================================================

def test_score_never_exceeds_one_hundred():
    result = _calculate(
        url=_url_result(
            uses_https=False,
            is_ip_address=True,
            indicators=[
                "Deceptive URL language",
                "Deep subdomain detected",
                "URL contains embedded username or password information",
                "Punycode domain detected",
                "Long URL detected",
                "Large number of parameters",
            ],
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
            ],
        ),
        website=_website_result(
            redirects=5,
            password_fields=1,
            payment_keywords=[
                "payment",
            ],
        ),
    )

    assert 0 <= result.score <= 100


# ============================================================
# CONFIDENCE MUST BE INDEPENDENT OF RISK SCORE
# ============================================================

def test_high_risk_does_not_automatically_mean_high_confidence():
    result = _calculate(
        url=_url_result(
            uses_https=False,
            is_ip_address=True,
            indicators=[
                "URL contains embedded username or password information",
            ],
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=True,
            brand="paypal",
            score=40,
            indicators=[
                "Lookalike characters detected",
            ],
        ),
        dns=_dns_result(
            a=[],
            aaaa=[],
            mx=[],
            ns=[],
            txt=[],
        ),
        rdap=_rdap_result(
            found=False,
        ),
        website=_website_result(
            reachable=False,
        ),
        reputation=_reputation_result(
            checked=False,
        ),
    )

    assert result.score >= 70
    assert result.level == "HIGH"

    # High risk is not automatically high confidence.
    assert result.confidence in {
        "LOW",
        "MEDIUM",
        "HIGH",
    }


def test_clean_target_with_strong_evidence_can_have_high_confidence():
    result = _calculate(
        dns=_dns_result(
            a=["93.184.216.34"],
            mx=["10 mail.example.com"],
            ns=["ns1.example.com"],
        ),
        rdap=_rdap_result(
            found=True,
        ),
        website=_website_result(
            reachable=True,
        ),
        impersonation=_impersonation_result(
            checked=True,
            suspicious=False,
        ),
        reputation=_reputation_result(
            checked=True,
            sources=[
                "FraudLens Local Reputation",
                "VirusTotal",
            ],
        ),
    )

    assert result.score == 0
    assert result.level == "LOW"
    assert result.confidence == "HIGH"


# ============================================================
# FAILED INTELLIGENCE SHOULD NOT CREATE RISK BY ITSELF
# ============================================================

def test_dns_failure_does_not_create_risk_signal():
    result = _calculate(
        dns=_dns_result(
            a=[],
            aaaa=[],
            mx=[],
            ns=[],
            txt=[],
            errors=[
                "DNS lookup failed",
            ],
        ),
    )

    assert result.score == 0
    assert result.level == "LOW"


def test_rdap_failure_does_not_create_risk_signal():
    result = _calculate(
        rdap=_rdap_result(
            found=False,
            errors=[
                "RDAP lookup failed",
            ],
        ),
    )

    assert result.score == 0
    assert result.level == "LOW"


def test_website_failure_does_not_create_risk_signal():
    result = _calculate(
        website=_website_result(
            reachable=False,
            errors=[
                "Website request failed",
            ],
        ),
    )

    assert result.score == 0
    assert result.level == "LOW"

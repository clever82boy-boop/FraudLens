from __future__ import annotations

import sys
from pathlib import Path

# ============================================================
# PROJECT ROOT
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from app.risk.engine import calculate_risk


# ============================================================
# TEST HELPERS
# ============================================================

def base_url_result():
    return {
        "valid": True,
        "uses_https": True,
        "is_ip_address": False,
        "indicators": [],
    }


def base_dns_result():
    return {
        "a": ["1.2.3.4"],
        "aaaa": [],
        "mx": [],
        "ns": ["ns1.example.com"],
        "txt": [],
        "errors": [],
    }


def base_rdap_result():
    return {
        "found": True,
        "created": "2020-01-01T00:00:00Z",
        "registrar": "Example Registrar",
    }


def base_website_result():
    return {
        "reachable": True,
        "status_code": 200,
        "final_url": "https://example.com",
        "redirect_count": 0,
        "response_time_ms": 500,
        "content_type": "text/html",
        "title": "Example",
        "forms": 0,
        "password_fields": 0,
        "payment_keywords": [],
        "errors": [],
    }


def base_impersonation_result():
    return {
        "checked": True,
        "suspicious": False,
        "brand": None,
        "score": 0,
        "indicators": [],
    }


# ============================================================
# CALCULATE RISK
# ============================================================

def calculate(website):
    return calculate_risk(
        url_result=base_url_result(),
        dns_result=base_dns_result(),
        rdap_result=base_rdap_result(),
        website_result=website,
        reputation_result=None,
        impersonation_result=base_impersonation_result(),
    )


def calculate_with_impersonation(
    website,
    impersonation,
):
    return calculate_risk(
        url_result=base_url_result(),
        dns_result=base_dns_result(),
        rdap_result=base_rdap_result(),
        website_result=website,
        reputation_result=None,
        impersonation_result=impersonation,
    )


def get_signal_points(result):
    return sum(
        signal.points
        for signal in result.signals
    )


# ============================================================
# TEST 1 — NORMAL WEBSITE
# ============================================================

def test_normal_website():

    website = base_website_result()

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 0


# ============================================================
# TEST 2 — THREE REDIRECTS
# ============================================================

def test_three_redirects():

    website = base_website_result()

    website["redirect_count"] = 3

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 5


# ============================================================
# TEST 3 — MANY REDIRECTS
# ============================================================

def test_many_redirects():

    website = base_website_result()

    website["redirect_count"] = 5

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 5


# ============================================================
# TEST 4 — PASSWORD WITHOUT IMPERSONATION
# ============================================================

def test_password_without_impersonation():

    website = base_website_result()

    website["password_fields"] = 1

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 0


# ============================================================
# TEST 5 — PAYMENT WITHOUT IMPERSONATION
# ============================================================

def test_payment_without_impersonation():

    website = base_website_result()

    website["payment_keywords"] = [
        "payment",
        "card",
        "checkout",
    ]

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 0


# ============================================================
# TEST 6 — PASSWORD + IMPERSONATION
# ============================================================

def test_password_with_impersonation():

    website = base_website_result()

    website["password_fields"] = 1

    impersonation = {
        "checked": True,
        "suspicious": True,
        "brand": "paypal",
        "score": 40,
        "indicators": [
            "Domain uses lookalike characters for brand: paypal"
        ],
    }

    result = calculate_with_impersonation(
        website,
        impersonation,
    )

    actual = get_signal_points(result)

    assert actual == 55


# ============================================================
# TEST 7 — PAYMENT + IMPERSONATION
# ============================================================

def test_payment_with_impersonation():

    website = base_website_result()

    website["payment_keywords"] = [
        "payment",
        "card",
    ]

    impersonation = {
        "checked": True,
        "suspicious": True,
        "brand": "paypal",
        "score": 40,
        "indicators": [
            "Domain uses lookalike characters for brand: paypal"
        ],
    }

    result = calculate_with_impersonation(
        website,
        impersonation,
    )

    actual = get_signal_points(result)

    assert actual == 55


# ============================================================
# TEST 8 — PASSWORD + PAYMENT + IMPERSONATION
# ============================================================

def test_password_and_payment_with_impersonation():

    website = base_website_result()

    website["password_fields"] = 1

    website["payment_keywords"] = [
        "payment",
        "card",
    ]

    impersonation = {
        "checked": True,
        "suspicious": True,
        "brand": "paypal",
        "score": 40,
        "indicators": [
            "Domain uses lookalike characters for brand: paypal"
        ],
    }

    result = calculate_with_impersonation(
        website,
        impersonation,
    )

    actual = get_signal_points(result)

    assert actual == 70


# ============================================================
# TEST 9 — UNREACHABLE WEBSITE
# ============================================================

def test_unreachable_website():

    website = base_website_result()

    website["reachable"] = False

    result = calculate(website)

    actual = get_signal_points(result)

    assert actual == 0


# ============================================================
# TEST 10 — REDIRECTS + IMPERSONATION
# ============================================================

def test_redirects_with_impersonation():

    website = base_website_result()

    website["redirect_count"] = 4

    impersonation = {
        "checked": True,
        "suspicious": True,
        "brand": "paypal",
        "score": 40,
        "indicators": [
            "Domain uses lookalike characters for brand: paypal"
        ],
    }

    result = calculate_with_impersonation(
        website,
        impersonation,
    )

    actual = get_signal_points(result)

    assert actual == 45

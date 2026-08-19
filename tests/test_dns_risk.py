from __future__ import annotations

import sys
from pathlib import Path


# =========================================
# PYTHON PATH
# =========================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from app.risk.engine import calculate_risk


# =========================================
# BASE TEST DATA
# =========================================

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


# =========================================
# RISK CALCULATION
# =========================================

def calculate(dns_result):
    return calculate_risk(
        url_result=base_url_result(),
        dns_result=dns_result,
        rdap_result=base_rdap_result(),
        website_result=base_website_result(),
        reputation_result=None,
        impersonation_result=base_impersonation_result(),
    )


def get_signal_points(result):
    return sum(
        signal.points
        for signal in result.signals
    )


# =========================================
# TEST 1
# =========================================

def test_normal_dns():

    dns = base_dns_result()

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 2
# =========================================

def test_nxdomain():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "Domain does not exist: example.invalid"
    ]

    result = calculate(dns)

    expected = 15
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 3
# =========================================

def test_dns_timeout():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "DNS query timed out"
    ]

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 4
# =========================================

def test_dns_server_error():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "DNS resolver returned SERVFAIL"
    ]

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 5
# =========================================

def test_dns_connection_error():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "DNS connection failed"
    ]

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 6
# =========================================

def test_a_record_only():

    dns = base_dns_result()

    dns["a"] = [
        "8.8.8.8"
    ]

    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 7
# =========================================

def test_mx_record():

    dns = base_dns_result()

    dns["a"] = []

    dns["mx"] = [
        "10 mail.example.com."
    ]

    dns["ns"] = []

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 8
# =========================================

def test_nameservers():

    dns = base_dns_result()

    dns["a"] = []

    dns["mx"] = []

    dns["ns"] = [
        "ns1.example.com.",
        "ns2.example.com.",
    ]

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 9
# =========================================

def test_nxdomain_with_records():

    dns = base_dns_result()

    dns["a"] = [
        "1.2.3.4"
    ]

    dns["errors"] = [
        "Domain does not exist: example.com"
    ]

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 10
# =========================================

def test_empty_dns_without_error():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []
    dns["errors"] = []

    result = calculate(dns)

    expected = 0
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 11
# =========================================

def test_nxdomain_case_insensitive():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "DOMAIN DOES NOT EXIST"
    ]

    result = calculate(dns)

    expected = 15
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# TEST 12
# =========================================

def test_dns_timeout_with_nxdomain():

    dns = base_dns_result()

    dns["a"] = []
    dns["aaaa"] = []
    dns["mx"] = []
    dns["ns"] = []
    dns["txt"] = []

    dns["errors"] = [
        "DNS query timed out",
        "Domain does not exist"
    ]

    result = calculate(dns)

    expected = 15
    actual = get_signal_points(result)

    assert actual == expected


# =========================================
# STANDALONE TEST RUNNER
# =========================================

def main():

    tests = [
        ("Normal DNS records", test_normal_dns, 0),
        ("Confirmed nonexistent domain", test_nxdomain, 15),
        ("DNS timeout", test_dns_timeout, 0),
        ("DNS SERVFAIL", test_dns_server_error, 0),
        ("DNS connection failure", test_dns_connection_error, 0),
        ("A record only", test_a_record_only, 0),
        ("MX record present", test_mx_record, 0),
        ("Name servers present", test_nameservers, 0),
        ("NXDOMAIN error with DNS records", test_nxdomain_with_records, 0),
        ("No DNS records without error", test_empty_dns_without_error, 0),
        ("NXDOMAIN case insensitive", test_nxdomain_case_insensitive, 15),
        ("NXDOMAIN plus timeout", test_dns_timeout_with_nxdomain, 15),
    ]

    passed = 0
    failed = 0

    print("=" * 60)
    print("FraudLens DNS Risk Tests")
    print("=" * 60)

    for name, test, expected in tests:

        try:

            test()

            print(
                f"PASS | {name} | "
                f"Expected: +{expected}"
            )

            passed += 1

        except AssertionError:

            failed += 1

            print(
                f"FAIL | {name} | "
                f"Expected: +{expected}"
            )

            try:
                if name == "Normal DNS records":
                    dns = base_dns_result()
                elif name == "Confirmed nonexistent domain":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "Domain does not exist: example.invalid"
                    ]
                elif name == "DNS timeout":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "DNS query timed out"
                    ]
                elif name == "DNS SERVFAIL":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "DNS resolver returned SERVFAIL"
                    ]
                elif name == "DNS connection failure":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "DNS connection failed"
                    ]
                elif name == "A record only":
                    dns = base_dns_result()
                    dns["a"] = ["8.8.8.8"]
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                elif name == "MX record present":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["mx"] = [
                        "10 mail.example.com."
                    ]
                    dns["ns"] = []
                elif name == "Name servers present":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["mx"] = []
                    dns["ns"] = [
                        "ns1.example.com.",
                        "ns2.example.com.",
                    ]
                elif name == "NXDOMAIN error with DNS records":
                    dns = base_dns_result()
                    dns["a"] = ["1.2.3.4"]
                    dns["errors"] = [
                        "Domain does not exist: example.com"
                    ]
                elif name == "No DNS records without error":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = []
                elif name == "NXDOMAIN case insensitive":
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "DOMAIN DOES NOT EXIST"
                    ]
                else:
                    dns = base_dns_result()
                    dns["a"] = []
                    dns["aaaa"] = []
                    dns["mx"] = []
                    dns["ns"] = []
                    dns["txt"] = []
                    dns["errors"] = [
                        "DNS query timed out",
                        "Domain does not exist"
                    ]

                result = calculate(dns)

                print("  Signals:")

                for signal in result.signals:

                    print(
                        f"    - {signal.name}: "
                        f"+{signal.points}"
                    )

                    print(
                        f"      {signal.explanation}"
                    )

            except Exception as exc:

                print(
                    f"  Unable to inspect signals: "
                    f"{type(exc).__name__}: {exc}"
                )

        except Exception as exc:

            failed += 1

            print(
                f"FAIL | {name} | "
                f"Exception: "
                f"{type(exc).__name__}: {exc}"
            )

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)

    if failed > 0:
        raise SystemExit(1)


# =========================================
# ENTRY POINT
# =========================================

if __name__ == "__main__":
    main()

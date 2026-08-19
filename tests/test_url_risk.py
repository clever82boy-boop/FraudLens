from app.risk.engine import calculate_risk


def empty_dns():
    return {
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "errors": [],
    }


def empty_rdap():
    return {
        "found": False,
        "created": None,
        "registrar": None,
        "error": None,
    }


def empty_website():
    return {
        "reachable": False,
        "status_code": None,
        "final_url": None,
        "redirect_count": 0,
        "password_fields": 0,
        "payment_keywords": [],
        "errors": [],
    }


def empty_impersonation():
    return {
        "checked": False,
        "suspicious": False,
        "brand": None,
        "score": 0,
        "indicators": [],
    }


def no_reputation():
    return None


def run_test(
    name,
    url_result,
    expected_points,
):
    result = calculate_risk(
        url_result=url_result,
        dns_result=empty_dns(),
        rdap_result=empty_rdap(),
        website_result=empty_website(),
        reputation_result=no_reputation(),
        impersonation_result=empty_impersonation(),
    )

    passed = result.score == expected_points

    status = "PASS" if passed else "FAIL"

    print(
        f"{status} | "
        f"{name} | "
        f"Expected: +{expected_points} | "
        f"Actual: +{result.score}"
    )

    if not passed:
        print("  Signals:")

        for signal in result.signals:
            print(
                f"    - {signal.name}: "
                f"+{signal.points}"
            )

    return passed


def main():

    print("=" * 60)
    print("FraudLens URL Risk Engine Tests")
    print("=" * 60)

    tests = [

        (
            "HTTPS normal domain",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [],
            },
            0,
        ),

        (
            "HTTP normal domain",
            {
                "valid": True,
                "uses_https": False,
                "is_ip_address": False,
                "indicators": [],
            },
            10,
        ),

        (
            "IP address",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": True,
                "indicators": [],
            },
            20,
        ),

        (
            "HTTP IP address",
            {
                "valid": True,
                "uses_https": False,
                "is_ip_address": True,
                "indicators": [],
            },
            30,
        ),

        (
            "Punycode domain",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [
                    "Punycode domain detected"
                ],
            },
            10,
        ),

        (
            "Deep subdomain",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [
                    "Deep subdomain structure detected"
                ],
            },
            5,
        ),

        (
            "Embedded credentials",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [
                    "Embedded username or password detected"
                ],
            },
            15,
        ),

        (
            "Long URL",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [
                    "Unusually long URL detected"
                ],
            },
            5,
        ),

        (
            "Many URL parameters",
            {
                "valid": True,
                "uses_https": True,
                "is_ip_address": False,
                "indicators": [
                    "Large number of parameters detected"
                ],
            },
            5,
        ),

    ]

    passed = 0
    failed = 0

    for name, url_result, expected in tests:

        if run_test(
            name,
            url_result,
            expected,
        ):
            passed += 1
        else:
            failed += 1

    print("=" * 60)
    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )
    print("=" * 60)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

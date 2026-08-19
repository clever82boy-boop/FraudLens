from app.risk.engine import calculate_risk


def empty_url():
    return {
        "valid": True,
        "uses_https": True,
        "is_ip_address": False,
        "indicators": [],
    }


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


def no_reputation():
    return None


def run_test(
    name,
    impersonation_result,
    expected_points,
):
    result = calculate_risk(
        url_result=empty_url(),
        dns_result=empty_dns(),
        rdap_result=empty_rdap(),
        website_result=empty_website(),
        reputation_result=no_reputation(),
        impersonation_result=impersonation_result,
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
    print("FraudLens Impersonation Risk Tests")
    print("=" * 60)

    tests = [

        (
            "No impersonation",
            {
                "checked": True,
                "suspicious": False,
                "brand": None,
                "score": 0,
                "indicators": [],
            },
            0,
        ),

        (
            "Strong brand lookalike",
            {
                "checked": True,
                "suspicious": True,
                "brand": "paypal",
                "score": 40,
                "indicators": [
                    "Domain uses lookalike characters for brand: paypal"
                ],
            },
            40,
        ),

        (
            "Brand in suspicious subdomain",
            {
                "checked": True,
                "suspicious": True,
                "brand": "paypal",
                "score": 35,
                "indicators": [
                    "Brand appears in a subdomain"
                ],
            },
            35,
        ),

        (
            "Brand plus suspicious action terms",
            {
                "checked": True,
                "suspicious": True,
                "brand": "paypal",
                "score": 30,
                "indicators": [
                    "Brand combined with suspicious action terms"
                ],
            },
            30,
        ),

        (
            "Brand in URL user-information",
            {
                "checked": True,
                "suspicious": True,
                "brand": "paypal",
                "score": 35,
                "indicators": [
                    "Brand appears in user-information"
                ],
            },
            35,
        ),

        (
            "Generic impersonation fallback",
            {
                "checked": True,
                "suspicious": True,
                "brand": "paypal",
                "score": 20,
                "indicators": [
                    "Suspicious brand characteristics detected"
                ],
            },
            20,
        ),

    ]

    passed = 0
    failed = 0

    for (
        name,
        impersonation_result,
        expected,
    ) in tests:

        if run_test(
            name,
            impersonation_result,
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

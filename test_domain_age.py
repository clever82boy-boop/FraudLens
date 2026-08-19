from datetime import datetime, timedelta, timezone

from app.risk.engine import calculate_risk


def check_domain_age(label, age_days, expected_points):
    created = (
        datetime.now(timezone.utc)
        - timedelta(days=age_days)
    ).isoformat()

    result = calculate_risk(
        url_result={
            "valid": True,
            "uses_https": True,
            "is_ip_address": False,
            "indicators": [],
        },

        dns_result={
            "a": ["203.0.113.10"],
            "aaaa": [],
            "mx": [],
            "ns": [],
            "txt": [],
            "errors": [],
        },

        rdap_result={
            "found": True,
            "created": created,
            "registrar": "Test Registrar",
        },

        website_result={
            "reachable": True,
            "password_fields": 0,
            "payment_keywords": [],
            "redirect_count": 0,
        },

        reputation_result=None,

        impersonation_result={
            "checked": True,
            "suspicious": False,
            "score": 0,
            "brand": None,
            "indicators": [],
        },
    )

    age_signals = [
        signal
        for signal in result.signals
        if "domain" in signal.name.lower()
    ]

    actual_points = (
        age_signals[0].points
        if age_signals
        else 0
    )

    status = (
        "PASS"
        if actual_points == expected_points
        else "FAIL"
    )

    print(
        f"{status} | "
        f"{label} | "
        f"Expected: +{expected_points} | "
        f"Actual: +{actual_points} | "
        f"Score: {result.score}"
    )


def main():
    print("=" * 60)
    print("FraudLens Domain Age Tests")
    print("=" * 60)

    check_domain_age(
        "Very new domain - 15 days",
        15,
        20,
    )

    check_domain_age(
        "Recently registered - 60 days",
        60,
        12,
    )

    check_domain_age(
        "Young domain - 200 days",
        200,
        5,
    )

    check_domain_age(
        "Established domain - 2 years",
        730,
        0,
    )

    print("=" * 60)


if __name__ == "__main__":
    main()

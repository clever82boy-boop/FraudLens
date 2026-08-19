from app.risk.engine import calculate_risk


# ============================================================
# HELPERS
# ============================================================

class ReputationResult:
    def __init__(
        self,
        *,
        checked=True,
        malicious=False,
        suspicious=False,
        confidence="HIGH",
        sources=None,
        malicious_count=0,
        suspicious_count=0,
        harmless_count=0,
        undetected_count=0,
        detections=None,
    ):
        self.checked = checked
        self.malicious = malicious
        self.suspicious = suspicious
        self.confidence = confidence
        self.sources = sources or ["VirusTotal"]
        self.malicious_count = malicious_count
        self.suspicious_count = suspicious_count
        self.harmless_count = harmless_count
        self.undetected_count = undetected_count
        self.detections = detections or []


def base_url(
    *,
    https=True,
    ip=False,
    indicators=None,
):
    return {
        "valid": True,
        "uses_https": https,
        "is_ip_address": ip,
        "indicators": indicators or [],
    }


def base_dns(
    *,
    a=True,
    mx=False,
    ns=False,
    errors=None,
):
    return {
        "a": ["1.2.3.4"] if a else [],
        "aaaa": [],
        "mx": ["mail.example.com"] if mx else [],
        "ns": ["ns1.example.com"] if ns else [],
        "txt": [],
        "errors": errors or [],
    }


def base_rdap(
    *,
    found=True,
    age_days=None,
):
    if not found:
        return {
            "found": False,
            "created": None,
        }

    if age_days is None:
        age_days = 1000

    from datetime import datetime, timedelta, timezone

    created = (
        datetime.now(timezone.utc)
        - timedelta(days=age_days)
    ).isoformat()

    return {
        "found": True,
        "created": created,
    }


def base_website(
    *,
    reachable=True,
    password_fields=0,
    payment_keywords=None,
    redirects=0,
):
    return {
        "reachable": reachable,
        "password_fields": password_fields,
        "payment_keywords": payment_keywords or [],
        "redirect_count": redirects,
    }


def no_impersonation():
    return {
        "checked": True,
        "suspicious": False,
        "score": 0,
        "brand": None,
        "indicators": [],
    }


def strong_impersonation():
    return {
        "checked": True,
        "suspicious": True,
        "score": 40,
        "brand": "paypal",
        "indicators": [
            "Domain uses lookalike characters for brand: paypal"
        ],
    }


def brand_subdomain_impersonation():
    return {
        "checked": True,
        "suspicious": True,
        "score": 35,
        "brand": "paypal",
        "indicators": [
            "Brand appears in a subdomain"
        ],
    }


def reputation_none():
    return ReputationResult(
        checked=True,
        malicious=False,
        suspicious=False,
        confidence="HIGH",
        malicious_count=0,
        suspicious_count=0,
    )


def reputation_single_malicious():
    return ReputationResult(
        checked=True,
        malicious=True,
        suspicious=False,
        confidence="LOW",
        malicious_count=1,
        suspicious_count=0,
        detections=["Provider: malicious"],
    )


def reputation_two_malicious():
    return ReputationResult(
        checked=True,
        malicious=True,
        suspicious=False,
        confidence="MEDIUM",
        malicious_count=2,
        suspicious_count=0,
        detections=[
            "Provider A: malicious",
            "Provider B: malicious",
        ],
    )


def reputation_five_malicious():
    return ReputationResult(
        checked=True,
        malicious=True,
        suspicious=False,
        confidence="HIGH",
        malicious_count=5,
        suspicious_count=0,
        detections=[
            "Provider A: malicious",
            "Provider B: malicious",
            "Provider C: malicious",
            "Provider D: malicious",
            "Provider E: malicious",
        ],
    )


# ============================================================
# TEST RUNNER
# ============================================================

passed = 0
failed = 0


def run_test(
    name,
    expected_final_score,
    *,
    expected_raw_score=None,
    url=None,
    dns=None,
    rdap=None,
    website=None,
    reputation=None,
    impersonation=None,
):
    global passed, failed

    result = calculate_risk(
        url_result=url or base_url(),
        dns_result=dns or base_dns(),
        rdap_result=rdap or base_rdap(),
        website_result=website or base_website(),
        reputation_result=reputation or reputation_none(),
        impersonation_result=(
            impersonation
            or no_impersonation()
        ),
    )

    actual_final_score = result.score

    raw_score = sum(
        signal.points
        for signal in result.signals
    )

    final_ok = (
        actual_final_score
        == expected_final_score
    )

    raw_ok = True

    if expected_raw_score is not None:
        raw_ok = (
            raw_score
            == expected_raw_score
        )

    if final_ok and raw_ok:
        print(
            f"PASS | {name} | "
            f"Expected final: +{expected_final_score} | "
            f"Actual final: +{actual_final_score}"
        )

        if expected_raw_score is not None:
            print(
                f"      Raw evidence: "
                f"expected +{expected_raw_score} | "
                f"actual +{raw_score}"
            )

        passed += 1

    else:
        print(
            f"FAIL | {name} | "
            f"Expected final: +{expected_final_score} | "
            f"Actual final: +{actual_final_score}"
        )

        if expected_raw_score is not None:
            print(
                f"      Raw evidence: "
                f"expected +{expected_raw_score} | "
                f"actual +{raw_score}"
            )

        print(
            f"      Final score: "
            f"{result.score}/100"
        )

        print(
            f"      Risk level: "
            f"{result.level}"
        )

        print(
            f"      Confidence: "
            f"{result.confidence}"
        )

        print("      Signals:")

        for signal in result.signals:
            print(
                f"        - "
                f"{signal.name}: "
                f"+{signal.points}"
            )

            print(
                f"          "
                f"{signal.explanation}"
            )

        failed += 1


# ============================================================
# 1. ESTABLISHED LEGITIMATE HTTPS SITE
# ============================================================

run_test(
    "Established legitimate HTTPS site",
    0,
    url=base_url(
        https=True
    ),
    rdap=base_rdap(
        age_days=5000
    ),
)


# ============================================================
# 2. ESTABLISHED EXAMPLE DOMAIN
# ============================================================

run_test(
    "Established example domain",
    0,
    url=base_url(
        https=True
    ),
    rdap=base_rdap(
        age_days=11000
    ),
)


# ============================================================
# 3. ESTABLISHED HTTP DOMAIN
# ============================================================

run_test(
    "Established HTTP domain",
    10,
    url=base_url(
        https=False
    ),
    rdap=base_rdap(
        age_days=5000
    ),
)


# ============================================================
# 4. HTTP IP ADDRESS
# ============================================================

run_test(
    "HTTP IP address",
    30,
    url=base_url(
        https=False,
        ip=True,
    ),
    rdap=base_rdap(
        found=False
    ),
)


# ============================================================
# 5. VERY NEW DOMAIN
# ============================================================

run_test(
    "Very new domain",
    20,
    url=base_url(
        https=True
    ),
    rdap=base_rdap(
        age_days=15
    ),
)


# ============================================================
# 6. VERY NEW HTTP DOMAIN
# ============================================================

run_test(
    "Very new HTTP domain",
    30,
    url=base_url(
        https=False
    ),
    rdap=base_rdap(
        age_days=15
    ),
)


# ============================================================
# 7. PAYPAL LOOKALIKE + REPUTATION CONSENSUS
# ============================================================

run_test(
    "PayPal lookalike with reputation consensus",
    90,
    expected_raw_score=90,
    url=base_url(
        https=True
    ),
    rdap=base_rdap(
        age_days=5000
    ),
    reputation=reputation_five_malicious(),
    impersonation=strong_impersonation(),
)


# ============================================================
# 8. SINGLE MALICIOUS REPUTATION DETECTION
# ============================================================

run_test(
    "Single malicious reputation detection",
    0,
    expected_raw_score=0,
    reputation=reputation_single_malicious(),
)


# ============================================================
# 9. TWO MALICIOUS REPUTATION DETECTIONS
# ============================================================

run_test(
    "Two malicious reputation detections",
    25,
    expected_raw_score=25,
    reputation=reputation_two_malicious(),
)


# ============================================================
# 10. STRONG BRAND IMPERSONATION
# ============================================================

run_test(
    "Strong brand impersonation",
    40,
    expected_raw_score=40,
    impersonation=strong_impersonation(),
)


# ============================================================
# 11. PHISHING LOGIN PAGE
# ============================================================

run_test(
    "Phishing login page",
    55,
    expected_raw_score=55,
    website=base_website(
        password_fields=1
    ),
    impersonation=strong_impersonation(),
)


# ============================================================
# 12. PHISHING PAYMENT PAGE
# ============================================================

run_test(
    "Phishing payment page",
    55,
    expected_raw_score=55,
    website=base_website(
        payment_keywords=[
            "payment"
        ]
    ),
    impersonation=strong_impersonation(),
)


# ============================================================
# 13. COMBINED HIGH-RISK PHISHING SCENARIO
# ============================================================
#
# IMPORTANT:
#
# The individual signals legitimately total 155.
#
# FraudLens caps the FINAL risk score at 100.
#
# Therefore:
#
# Raw evidence = 155
# Final score  = 100
#
# We test both independently.
# ============================================================

run_test(
    "Combined high-risk phishing scenario",
    100,
    expected_raw_score=155,

    url=base_url(
        https=False
    ),

    dns=base_dns(
        a=True
    ),

    rdap=base_rdap(
        age_days=14
    ),

    website=base_website(
        reachable=True,
        password_fields=1,
        payment_keywords=[
            "payment"
        ],
        redirects=3,
    ),

    reputation=reputation_five_malicious(),

    impersonation=strong_impersonation(),
)


# ============================================================
# 14. DNS FAILURE WITHOUT FRAUD EVIDENCE
# ============================================================

run_test(
    "DNS failure without fraud evidence",
    0,
    dns=base_dns(
        a=False,
        errors=[
            "DNS timeout"
        ],
    ),
)


# ============================================================
# 15. MULTIPLE REDIRECTS ON NORMAL SITE
# ============================================================

run_test(
    "Multiple redirects on normal site",
    5,
    expected_raw_score=5,
    website=base_website(
        redirects=3
    ),
)


# ============================================================
# 16. YOUNG DOMAIN WITH SINGLE DETECTION
# ============================================================

run_test(
    "Young domain with single detection",
    5,
    expected_raw_score=5,
    rdap=base_rdap(
        age_days=200
    ),
    reputation=reputation_single_malicious(),
)


# ============================================================
# FINAL RESULT
# ============================================================

print(
    "============================================================"
)

print(
    f"RESULT: {passed} passed, "
    f"{failed} failed"
)

print(
    "============================================================"
)

if failed > 0:
    raise SystemExit(1)

from app.risk.engine import calculate_risk


# =========================================
# BASE TEST DATA
# =========================================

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


def empty_impersonation():
    return {
        "checked": False,
        "suspicious": False,
        "brand": None,
        "score": 0,
        "indicators": [],
    }


# =========================================
# FAKE REPUTATION PROVIDER
# =========================================

class FakeReputation:

    def __init__(
        self,
        *,
        checked=True,
        malicious=False,
        suspicious=False,
        confidence="LOW",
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
        self.malicious_count = malicious_count
        self.suspicious_count = suspicious_count
        self.harmless_count = harmless_count
        self.undetected_count = undetected_count
        self.detections = detections or []


# =========================================
# TEST RUNNER
# =========================================

def run_test(
    name,
    reputation_result,
    expected_points,
):

    result = calculate_risk(
        url_result=empty_url(),
        dns_result=empty_dns(),
        rdap_result=empty_rdap(),
        website_result=empty_website(),
        reputation_result=reputation_result,
        impersonation_result=empty_impersonation(),
    )

    passed = (
        result.score == expected_points
    )

    status = (
        "PASS"
        if passed
        else "FAIL"
    )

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

            print(
                f"      {signal.explanation}"
            )

    return passed


# =========================================
# MAIN TEST SUITE
# =========================================

def main():

    print("=" * 60)

    print(
        "FraudLens Reputation Risk Tests"
    )

    print("=" * 60)

    tests = [

        # =====================================
        # 1. CLEAN REPUTATION
        # =====================================

        (
            "No reputation detections",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=False,
                confidence="HIGH",
                malicious_count=0,
                suspicious_count=0,
                detections=[],
            ),

            0,
        ),

        # =====================================
        # 2. SINGLE MALICIOUS ENGINE
        #
        # IMPORTANT:
        # One engine is NOT enough to increase
        # the risk score.
        # =====================================

        (
            "Single malicious detection",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="LOW",
                malicious_count=1,
                suspicious_count=0,
                detections=[
                    "Fortra: phishing"
                ],
            ),

            0,
        ),

        # =====================================
        # 3. TWO MALICIOUS ENGINES
        # =====================================

        (
            "Two malicious detections",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="MEDIUM",
                malicious_count=2,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious",
                    "EngineB: phishing",
                ],
            ),

            25,
        ),

        # =====================================
        # 4. FIVE MALICIOUS ENGINES
        # =====================================

        (
            "Five malicious detections",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                malicious_count=5,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious",
                    "EngineB: malicious",
                    "EngineC: phishing",
                    "EngineD: malicious",
                    "EngineE: phishing",
                ],
            ),

            50,
        ),

        # =====================================
        # 5. ELEVEN MALICIOUS ENGINES
        # =====================================

        (
            "Eleven malicious detections",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                malicious_count=11,
                suspicious_count=1,
                detections=[
                    "Engine01: malicious",
                    "Engine02: malicious",
                    "Engine03: phishing",
                    "Engine04: malicious",
                    "Engine05: phishing",
                    "Engine06: malicious",
                    "Engine07: phishing",
                    "Engine08: malicious",
                    "Engine09: malicious",
                    "Engine10: phishing",
                    "Engine11: malicious",
                ],
            ),

            50,
        ),

        # =====================================
        # 6. ONE SUSPICIOUS ENGINE
        # =====================================

        (
            "Single suspicious detection",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="LOW",
                malicious_count=0,
                suspicious_count=1,
                detections=[
                    "EngineA: suspicious"
                ],
            ),

            5,
        ),

        # =====================================
        # 7. TWO SUSPICIOUS ENGINES
        # =====================================

        (
            "Two suspicious detections",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="MEDIUM",
                malicious_count=0,
                suspicious_count=2,
                detections=[
                    "EngineA: suspicious",
                    "EngineB: suspicious",
                ],
            ),

            5,
        ),

        # =====================================
        # 8. THREE SUSPICIOUS ENGINES
        # =====================================

        (
            "Three suspicious detections",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="MEDIUM",
                malicious_count=0,
                suspicious_count=3,
                detections=[
                    "EngineA: suspicious",
                    "EngineB: suspicious",
                    "EngineC: suspicious",
                ],
            ),

            15,
        ),

        # =====================================
        # 9. MALICIOUS BOOLEAN WITHOUT COUNT
        # =====================================

        (
            "Malicious result without count",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="LOW",
                malicious_count=0,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious"
                ],
            ),

            0,
        ),

        # =====================================
        # 10. HIGH CONFIDENCE WITHOUT COUNT
        # =====================================

        (
            "High-confidence malicious without count",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                malicious_count=0,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious"
                ],
            ),

            40,
        ),

        # =====================================
        # 11. MEDIUM CONFIDENCE WITHOUT COUNT
        # =====================================

        (
            "Medium-confidence malicious without count",

            FakeReputation(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="MEDIUM",
                malicious_count=0,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious"
                ],
            ),

            25,
        ),

        # =====================================
        # 12. SUSPICIOUS BOOLEAN WITHOUT COUNT
        # =====================================

        (
            "Suspicious result without count",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="HIGH",
                malicious_count=0,
                suspicious_count=0,
                detections=[
                    "EngineA: suspicious"
                ],
            ),

            0,
        ),

        # =====================================
        # 13. MULTIPLE DETECTIONS FALLBACK
        # =====================================

        (
            "Multiple detections fallback",

            FakeReputation(
                checked=True,
                malicious=False,
                suspicious=False,
                confidence="HIGH",
                malicious_count=0,
                suspicious_count=0,
                detections=[
                    "EngineA: malicious",
                    "EngineB: phishing",
                    "EngineC: malicious",
                ],
            ),

            15,
        ),

        # =====================================
        # 14. REPUTATION UNAVAILABLE
        # =====================================

        (
            "Reputation unavailable",

            FakeReputation(
                checked=False,
                malicious=False,
                suspicious=False,
                confidence="LOW",
                malicious_count=0,
                suspicious_count=0,
                detections=[],
            ),

            0,
        ),
    ]

    passed = 0
    failed = 0

    for (
        name,
        reputation_result,
        expected_points,
    ) in tests:

        if run_test(
            name,
            reputation_result,
            expected_points,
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

    return failed == 0


# =========================================
# DIRECT EXECUTION
# =========================================

if __name__ == "__main__":

    success = main()

    raise SystemExit(
        0 if success else 1
    )

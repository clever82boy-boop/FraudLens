from __future__ import annotations

import sys
from pathlib import Path

# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.reporting.investigation_report import (
    build_report,
    generate_report,
)


# ============================================================
# TEST HELPER
# ============================================================

def print_result(
    name: str,
    passed: bool,
) -> None:

    status = "PASS" if passed else "FAIL"

    print(
        f"{status} | {name}"
    )


# ============================================================
# LOW RISK REPORT
# ============================================================

def test_low_risk_report() -> None:

    investigation = {
        "checked": True,
        "target_type": "url",
        "score": 10,
        "level": "LOW",
        "confidence": "HIGH",
        "indicators": [],
        "explanations": [],
        "errors": [],
    }

    report = build_report(
        investigation,
        "https://example.com",
    )

    passed = (
        report["checked"] is True
        and report["target_type"] == "URL"
        and report["score"] == 10
        and report["level"] == "LOW RISK"
        and report["confidence"] == "HIGH"
        and report["indicators"] == []
        and report["errors"] == []
    )

    print_result(
        "Low-risk report",
        passed,
    )

    assert passed


# ============================================================
# HIGH RISK REPORT
# ============================================================

def test_high_risk_report() -> None:

    investigation = {
        "checked": True,
        "target_type": "url",
        "score": 95,
        "level": "HIGH",
        "confidence": "HIGH",
        "indicators": [
            "Possible brand impersonation",
            "Malicious reputation detection",
        ],
        "explanations": [
            "The domain resembles a known brand.",
            "Multiple reputation engines reported malicious activity.",
        ],
        "errors": [],
    }

    report = build_report(
        investigation,
        "https://example.com",
    )

    passed = (
        report["score"] == 95
        and report["level"] == "HIGH RISK"
        and len(report["indicators"]) == 2
        and len(report["explanations"]) == 2
    )

    print_result(
        "High-risk report",
        passed,
    )

    assert passed


# ============================================================
# DOCUMENT REPORT
# ============================================================

def test_document_report() -> None:

    investigation = {
        "checked": True,
        "target_type": "document",
        "score": 75,
        "level": "HIGH",
        "confidence": "HIGH",
        "indicators": [
            "Explicit fake-document language",
            "Editing-software metadata",
        ],
        "explanations": [
            "The document contains suspicious language.",
        ],
        "errors": [],
    }

    report = build_report(
        investigation,
        "fake.docx",
    )

    passed = (
        report["target_type"] == "DOCUMENT"
        and report["score"] == 75
        and report["level"] == "HIGH RISK"
        and "Explicit fake-document language"
        in report["indicators"]
    )

    print_result(
        "Document report",
        passed,
    )

    assert passed


# ============================================================
# INVALID DOCUMENT REPORT
# ============================================================

def test_invalid_document_report() -> None:

    investigation = {
        "checked": True,
        "target_type": "document",
        "score": 0,
        "level": "LOW",
        "confidence": "LOW",
        "indicators": [],
        "explanations": [],
        "errors": [
            "The document failed validation."
        ],
    }

    report = build_report(
        investigation,
        "invalid.pdf",
    )

    passed = (
        report["score"] == 0
        and report["level"] == "LOW RISK"
        and report["confidence"] == "LOW"
        and len(report["errors"]) == 1
    )

    print_result(
        "Invalid document report",
        passed,
    )

    assert passed


# ============================================================
# SCORE CLAMPING
# ============================================================

def test_score_clamping() -> None:

    high = build_report(
        {
            "checked": True,
            "target_type": "url",
            "score": 999,
            "level": "HIGH",
            "confidence": "HIGH",
        }
    )

    low = build_report(
        {
            "checked": True,
            "target_type": "url",
            "score": -50,
            "level": "LOW",
            "confidence": "LOW",
        }
    )

    passed = (
        high["score"] == 100
        and low["score"] == 0
    )

    print_result(
        "Score safely clamped",
        passed,
    )

    assert passed


# ============================================================
# DUPLICATE INDICATORS
# ============================================================

def test_duplicate_indicators_removed() -> None:

    report = build_report(
        {
            "checked": True,
            "target_type": "url",
            "score": 40,
            "level": "MEDIUM",
            "confidence": "HIGH",
            "indicators": [
                "Brand impersonation",
                "Brand impersonation",
                "Brand impersonation",
            ],
            "explanations": [
                "Same explanation",
                "Same explanation",
            ],
        }
    )

    passed = (
        report["indicators"]
        == ["Brand impersonation"]
        and report["explanations"]
        == ["Same explanation"]
    )

    print_result(
        "Duplicate evidence removed",
        passed,
    )

    assert passed


# ============================================================
# EMPTY INVESTIGATION
# ============================================================

def test_empty_investigation_safe() -> None:

    report = build_report(
        {},
        "",
    )

    passed = (
        report["checked"] is False
        and report["score"] == 0
        and report["level"] == "LOW RISK"
        and report["confidence"] == "LOW"
    )

    print_result(
        "Empty investigation handled safely",
        passed,
    )

    assert passed


# ============================================================
# TEXT REPORT
# ============================================================

def test_text_report_contains_core_fields() -> None:

    investigation = {
        "checked": True,
        "target_type": "url",
        "score": 55,
        "level": "MEDIUM",
        "confidence": "HIGH",
        "indicators": [
            "Phishing login page",
        ],
        "explanations": [
            "Credential collection detected.",
        ],
        "errors": [],
    }

    text = generate_report(
        investigation,
        "https://example.com",
    )

    passed = (
        "FraudLens Investigation" in text
        and "https://example.com" in text
        and "MEDIUM RISK" in text
        and "55/100" in text
        and "Phishing login page" in text
        and "Credential collection detected."
        in text
        and "Confidence: HIGH" in text
    )

    print_result(
        "Text report contains core fields",
        passed,
    )

    assert passed


# ============================================================
# TEST RUNNER
# ============================================================

def run_tests() -> None:

    print("=" * 60)
    print(
        "FraudLens Investigation Report Tests"
    )
    print("=" * 60)

    tests = [
        test_low_risk_report,
        test_high_risk_report,
        test_document_report,
        test_invalid_document_report,
        test_score_clamping,
        test_duplicate_indicators_removed,
        test_empty_investigation_safe,
        test_text_report_contains_core_fields,
    ]

    passed = 0
    failed = 0

    for test in tests:

        try:

            test()

        except AssertionError:

            failed += 1

        except Exception as exc:

            failed += 1

            print(
                f"FAIL | {test.__name__}: {exc}"
            )

        else:

            passed += 1

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)

    if failed:
        raise SystemExit(1)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    run_tests()

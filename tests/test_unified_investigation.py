from __future__ import annotations

import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.investigation.unified import (
    investigate,
)


# ============================================================
# TEST HELPERS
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
# URL RESULT
# ============================================================

def test_url_result() -> None:

    url_result = {
        "score": 40,
        "level": "MEDIUM",
        "confidence": "HIGH",
        "indicators": [
            "HTTP connection",
            "Recently registered domain",
        ],
        "explanations": [
            "The target does not use HTTPS.",
            "The domain is relatively new.",
        ],
    }

    result = investigate(
        target_type="url",
        analysis=url_result,
    )

    assert (
        result["checked"] is True
        and result["target_type"] == "url"
        and result["score"] == 40
        and result["level"] == "MEDIUM"
        and result["confidence"] == "HIGH"
        and len(result["indicators"]) == 2
        and len(result["explanations"]) == 2
    )

    print_result(
        "URL investigation unified",
        True,
    )


# ============================================================
# DOCUMENT RESULT
# ============================================================

def test_document_result() -> None:

    document_result = {
        "checked": True,
        "valid": True,
        "file_name": "invoice.pdf",
        "file_type": "PDF",
        "score": 55,
        "level": "MEDIUM",
        "confidence": "HIGH",
        "indicators": [
            "Suspicious receipt characteristics",
        ],
        "explanations": [
            "The document contains suspicious receipt characteristics.",
        ],
        "errors": [],
        "metadata": {
            "page_count": 1,
        },
        "text": "Payment receipt",
    }

    result = investigate(
        target_type="document",
        analysis=document_result,
    )

    assert (
        result["checked"] is True
        and result["target_type"] == "document"
        and result["score"] == 55
        and result["level"] == "MEDIUM"
        and result["confidence"] == "HIGH"
        and result["file_name"] == "invoice.pdf"
        and result["file_type"] == "PDF"
        and len(result["indicators"]) == 1
    )

    print_result(
        "Document investigation unified",
        True,
    )


# ============================================================
# LOW RISK
# ============================================================

def test_low_risk() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": 0,
            "level": "LOW",
            "confidence": "LOW",
            "indicators": [],
            "explanations": [],
        },
    )

    assert (
        result["checked"] is True
        and result["score"] == 0
        and result["level"] == "LOW"
    )

    print_result(
        "Low-risk result",
        True,
    )


# ============================================================
# HIGH RISK
# ============================================================

def test_high_risk() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": 100,
            "level": "HIGH",
            "confidence": "HIGH",
            "indicators": [
                "Brand impersonation",
                "Reputation consensus",
            ],
            "explanations": [
                "Strong brand impersonation detected.",
                "Multiple reputation engines detected the target.",
            ],
        },
    )

    assert (
        result["checked"] is True
        and result["score"] == 100
        and result["level"] == "HIGH"
        and result["confidence"] == "HIGH"
        and len(result["indicators"]) == 2
    )

    print_result(
        "High-risk result",
        True,
    )


# ============================================================
# INVALID TARGET TYPE
# ============================================================

def test_invalid_target_type() -> None:

    result = investigate(
        target_type="unknown",
        analysis={},
    )

    assert (
        result["checked"] is False
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "Invalid target type rejected",
        True,
    )


# ============================================================
# MISSING ANALYSIS
# ============================================================

def test_missing_analysis() -> None:

    result = investigate(
        target_type="url",
        analysis=None,
    )

    assert (
        result["checked"] is False
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "Missing analysis rejected",
        True,
    )


# ============================================================
# SCORE CLAMPING
# ============================================================

def test_score_clamping() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": 500,
            "level": "HIGH",
            "confidence": "HIGH",
            "indicators": [],
            "explanations": [],
        },
    )

    assert (
        result["checked"] is True
        and result["score"] == 100
    )

    print_result(
        "Score safely clamped",
        True,
    )


# ============================================================
# UNIFIED RESULT STRUCTURE
# ============================================================

def test_unified_structure() -> None:

    result = investigate(
        target_type="document",
        analysis={
            "checked": True,
            "valid": True,
            "file_name": "test.pdf",
            "file_type": "PDF",
            "score": 20,
            "level": "LOW",
            "confidence": "MEDIUM",
            "indicators": [],
            "explanations": [],
            "errors": [],
            "metadata": {},
            "text": "",
        },
    )

    required_fields = {
        "checked",
        "target_type",
        "score",
        "level",
        "confidence",
        "indicators",
        "explanations",
        "errors",
    }

    assert required_fields.issubset(
        result.keys()
    )

    print_result(
        "Unified result structure",
        True,
    )


# ============================================================
# TEST RUNNER
# ============================================================

def run_tests() -> None:

    print("=" * 60)
    print(
        "FraudLens Unified Investigation Tests"
    )
    print("=" * 60)

    passed = 0
    failed = 0

    tests = [
        test_url_result,
        test_document_result,
        test_low_risk,
        test_high_risk,
        test_invalid_target_type,
        test_missing_analysis,
        test_score_clamping,
        test_unified_structure,
    ]

    for test in tests:

        try:

            test()

            passed += 1

        except Exception as exc:

            failed += 1

            print(
                f"FAIL | {test.__name__} "
                f"raised {type(exc).__name__}: {exc}"
            )

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    run_tests()

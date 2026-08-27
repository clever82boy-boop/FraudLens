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
# HOSTILE OBJECT HARDENING
# ============================================================

class ExplodingString:
    def __str__(self):
        raise RuntimeError("forced __str__ failure")


class ExplodingIterator:
    def __iter__(self):
        raise RuntimeError("forced iterator failure")


class ExplodingMapping:
    def get(self, *args, **kwargs):
        raise RuntimeError("forced mapping failure")


def test_exploding_string_target_type_does_not_crash() -> None:

    result = investigate(
        target_type=ExplodingString(),
        analysis={},
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["errors"]


def test_exploding_analysis_mapping_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis=ExplodingMapping(),
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "url"
    assert result["errors"]


def test_exploding_indicator_iterator_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": 20,
            "indicators": ExplodingIterator(),
            "explanations": ExplodingIterator(),
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "url"
    assert isinstance(result["indicators"], list)
    assert isinstance(result["explanations"], list)


def test_exploding_malware_nested_verdict_does_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "UNKNOWN",
            "verdict": ExplodingMapping(),
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert result["status"] == "UNKNOWN"


def test_exploding_malware_hash_mapping_does_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "CLEAN",
            "hashes": ExplodingMapping(),
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert isinstance(result["hashes"], dict)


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

        # Adversarial / hardening
        test_analysis_list_does_not_crash,
        test_analysis_string_does_not_crash,
        test_analysis_integer_does_not_crash,
        test_invalid_score_does_not_crash,
        test_invalid_indicators_do_not_crash,
        test_malformed_document_result_does_not_crash,
        test_malware_invalid_entropy_does_not_crash,
        test_malware_invalid_numeric_fields_do_not_crash,
        test_malware_invalid_status_is_unknown,
        test_malware_invalid_verdict_does_not_crash,
        test_malware_malformed_collections_do_not_crash,
        test_malware_hash_fields_are_safely_normalized,

        # Hostile object hardening
        test_exploding_string_target_type_does_not_crash,
        test_exploding_analysis_mapping_does_not_crash,
        test_exploding_indicator_iterator_does_not_crash,
        test_exploding_malware_nested_verdict_does_not_crash,
        test_exploding_malware_hash_mapping_does_not_crash,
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

# ============================================================
# ADVERSARIAL / HARDENING TESTS
# ============================================================

def test_analysis_list_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis=[],
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "url"
    assert result["errors"]


def test_analysis_string_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis="malicious",
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "url"
    assert result["errors"]


def test_analysis_integer_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis=12345,
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "url"
    assert result["errors"]


def test_invalid_score_does_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": "not-a-number",
            "level": "HIGH",
            "confidence": "HIGH",
            "indicators": [],
            "explanations": [],
        },
    )

    assert isinstance(result, dict)
    assert result["checked"] is True
    assert result["score"] == 0
    assert result["level"] == "HIGH"


def test_invalid_indicators_do_not_crash() -> None:

    result = investigate(
        target_type="url",
        analysis={
            "score": 20,
            "indicators": 12345,
            "explanations": object(),
        },
    )

    assert isinstance(result, dict)
    assert result["checked"] is True
    assert isinstance(result["indicators"], list)
    assert isinstance(result["explanations"], list)


def test_malformed_document_result_does_not_crash() -> None:

    result = investigate(
        target_type="document",
        analysis={
            "checked": True,
            "valid": True,
            "score": "garbage",
            "level": "INVALID",
            "confidence": "INVALID",
            "indicators": None,
            "explanations": 123,
            "errors": object(),
            "file_name": 12345,
            "file_type": None,
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "document"
    assert result["score"] == 0
    assert result["level"] == "LOW"
    assert result["confidence"] == "LOW"
    assert isinstance(result["indicators"], list)
    assert isinstance(result["explanations"], list)
    assert isinstance(result["errors"], list)


def test_malware_invalid_entropy_does_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "SUSPICIOUS",
            "entropy": "not-a-float",
            "score": 25,
            "confidence": "MEDIUM",
            "indicators": [],
            "static_indicators": [],
            "suspicious_strings": [],
            "urls": [],
            "domains": [],
            "ipv4_addresses": [],
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert result["entropy"] == 0.0


def test_malware_invalid_numeric_fields_do_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "SUSPICIOUS",
            "score": "bad",
            "size": "bad",
            "malicious_count": "bad",
            "suspicious_count": None,
            "harmless_count": object(),
            "undetected_count": "bad",
            "timeout_count": "bad",
            "static_score": "bad",
            "entropy": "bad",
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert result["score"] == 0
    assert result["size"] == 0
    assert result["malicious_count"] == 0
    assert result["suspicious_count"] == 0
    assert result["harmless_count"] == 0
    assert result["undetected_count"] == 0
    assert result["timeout_count"] == 0
    assert result["static_score"] == 0
    assert result["entropy"] == 0.0


def test_malware_invalid_status_is_unknown() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "TOTALLY_INVALID",
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert result["status"] == "UNKNOWN"


def test_malware_invalid_verdict_does_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "UNKNOWN",
            "verdict": "not-a-dictionary",
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert result["status"] == "UNKNOWN"


def test_malware_malformed_collections_do_not_crash() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "SUSPICIOUS",
            "indicators": 123,
            "static_indicators": object(),
            "suspicious_strings": None,
            "urls": 456,
            "domains": {},
            "ipv4_addresses": "not-a-list",
            "errors": 789,
            "detections": object(),
            "sources": None,
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"

    assert isinstance(result["indicators"], list)
    assert isinstance(result["static_indicators"], list)
    assert isinstance(result["suspicious_strings"], list)
    assert isinstance(result["urls"], list)
    assert isinstance(result["domains"], list)
    assert isinstance(result["ipv4_addresses"], list)
    assert isinstance(result["errors"], list)
    assert isinstance(result["detections"], list)
    assert isinstance(result["sources"], list)


def test_malware_hash_fields_are_safely_normalized() -> None:

    result = investigate(
        target_type="malware",
        analysis={
            "checked": True,
            "status": "CLEAN",
            "md5": 12345,
            "sha1": None,
            "sha256": object(),
            "hashes": {
                "md5": 67890,
                "sha1": None,
                "sha256": object(),
            },
        },
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"

    assert isinstance(result["md5"], str)
    assert isinstance(result["sha1"], str)
    assert isinstance(result["sha256"], str)

    assert isinstance(result["hashes"], dict)
    assert isinstance(result["hashes"]["md5"], str)
    assert isinstance(result["hashes"]["sha1"], str)
    assert isinstance(result["hashes"]["sha256"], str)

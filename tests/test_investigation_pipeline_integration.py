from __future__ import annotations

import sys
import tempfile
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.investigation.pipeline import (
    investigate_target,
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
# URL INTEGRATION
# ============================================================

def test_url_target() -> None:

    result = investigate_target(
        "https://example.com"
    )

    assert (
        result["checked"] is True
        and result["target_type"] == "url"
        and "score" in result
        and "level" in result
        and "confidence" in result
        and isinstance(
            result["indicators"],
            list,
        )
        and isinstance(
            result["explanations"],
            list,
        )
        and isinstance(
            result["errors"],
            list,
        )
    )

    print_result(
        "URL target integration",
        True,
    )


# ============================================================
# DOCUMENT INTEGRATION
# ============================================================

def test_document_target() -> None:

    from docx import Document

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "test.docx"
        )

        document = Document()

        document.add_paragraph(
            "FraudLens integration test."
        )

        document.save(
            file_path
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        result["checked"] is True
        and result["target_type"] == "document"
        and result.get(
            "file_name"
        ) == "test.docx"
        and result.get(
            "file_type"
        ) == "Microsoft Word Document"
        and "score" in result
        and "level" in result
        and "confidence" in result
        and isinstance(
            result["indicators"],
            list,
        )
        and isinstance(
            result["errors"],
            list,
        )
    )

    print_result(
        "DOCX target integration",
        True,
    )


# ============================================================
# MISSING DOCUMENT
# ============================================================

def test_missing_document() -> None:

    result = investigate_target(
        "/tmp/fraudlens_missing_file_987654.pdf"
    )

    assert (
        result["checked"] is False
        and result["target_type"] == "document"
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "Missing document integration",
        True,
    )


# ============================================================
# UNSUPPORTED TARGET
# ============================================================

def test_unsupported_target() -> None:

    result = investigate_target(
        "/tmp/test.txt"
    )

    assert (
        result["checked"] is False
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "Unsupported target integration",
        True,
    )


# ============================================================
# EMPTY TARGET
# ============================================================

def test_empty_target() -> None:

    result = investigate_target(
        ""
    )

    assert (
        result["checked"] is False
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "Empty target integration",
        True,
    )


# ============================================================
# NONE TARGET
# ============================================================

def test_none_target() -> None:

    result = investigate_target(
        None
    )

    assert (
        result["checked"] is False
        and result["score"] == 0
        and result["level"] == "LOW"
        and len(result["errors"]) > 0
    )

    print_result(
        "None target integration",
        True,
    )


# ============================================================
# RESULT SAFETY
# ============================================================

def test_result_safety() -> None:

    result = investigate_target(
        "https://example.com"
    )

    assert (
        isinstance(
            result,
            dict,
        )
        and 0 <= result["score"] <= 100
        and result["level"]
        in {
            "LOW",
            "MEDIUM",
            "HIGH",
        }
        and result["confidence"]
        in {
            "LOW",
            "MEDIUM",
            "HIGH",
        }
    )

    print_result(
        "Unified result safety",
        True,
    )


# ============================================================
# MANUAL TEST RUNNER
# ============================================================

def run_tests() -> None:

    print("=" * 60)

    print(
        "FraudLens Investigation Pipeline "
        "Integration Tests"
    )

    print("=" * 60)

    tests = [
        test_url_target,
        test_document_target,
        test_missing_document,
        test_unsupported_target,
        test_empty_target,
        test_none_target,
        test_result_safety,
    ]

    passed = 0
    failed = 0

    for test in tests:

        try:

            test()

            passed += 1

        except AssertionError:

            failed += 1

            print(
                f"FAIL | {test.__name__} "
                f"| Assertion failed"
            )

        except Exception as exc:

            failed += 1

            print(
                f"FAIL | {test.__name__} "
                f"raised "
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


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    run_tests()

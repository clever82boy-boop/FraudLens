from __future__ import annotations

import sys
import tempfile
from pathlib import Path

# ============================================================
# MALWARE INTEGRATION
# ============================================================

def test_malware_target_integration() -> None:
    """
    A file with a malware/executable extension must
    enter the malware investigation pipeline.
    """

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "test.exe"
        )

        file_path.write_bytes(
            b"MZ"
            + b"\x00" * 100
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        result["checked"] is True
        and result["target_type"] == "malware"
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


def test_malware_extension_signature_mismatch() -> None:
    """
    An executable extension containing a PDF signature
    must be routed to malware analysis and expose the
    extension/signature mismatch.
    """

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "fake.exe"
        )

        file_path.write_bytes(
            b"%PDF-1.7 FraudLens test"
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        result["checked"] is True
        and result["target_type"] == "malware"
        and any(
            "extension" in indicator.lower()
            and "signature" in indicator.lower()
            for indicator in result["indicators"]
        )
    )

def test_document_extension_executable_signature_mismatch() -> None:
    """
    A document extension containing an executable signature
    must be routed to malware analysis and expose the
    extension/signature mismatch.
    """

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "fake.pdf"
        )

        file_path.write_bytes(
            b"MZ"
            + b"\x00" * 100
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        result["checked"] is True
        and result["target_type"] == "malware"
        and any(
            "document extension" in indicator.lower()
            and "executable" in indicator.lower()
            and "signature" in indicator.lower()
            for indicator in result["indicators"]
        )
    )


def test_unsupported_text_file_does_not_enter_malware_pipeline() -> None:
    """
    Suspicious content inside an unsupported .txt file
    must not cause malware routing.
    """

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "suspicious.txt"
        )

        file_path.write_text(
            "powershell cmd.exe "
            "https://example.com",
            encoding="utf-8",
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        result["checked"] is False
        and result["target_type"] is None
        and len(result["errors"]) > 0
    )


def test_minimal_pe_signature_does_not_crash() -> None:
    """
    A minimal MZ file is not necessarily a valid PE,
    but the static malware pipeline must handle it
    without crashing.
    """

    with tempfile.TemporaryDirectory() as directory:

        file_path = (
            Path(directory)
            / "minimal.exe"
        )

        file_path.write_bytes(
            b"MZ"
            + b"\x00" * 100
        )

        result = investigate_target(
            str(file_path)
        )

    assert (
        isinstance(result, dict)
        and result["target_type"] == "malware"
        and "score" in result
        and "level" in result
        and "confidence" in result
        and isinstance(
            result["errors"],
            list,
        )
    )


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

from __future__ import annotations

import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.investigation.pipeline import (
    detect_target_type,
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
# URL DETECTION
# ============================================================

def test_https_url() -> None:

    result = detect_target_type(
        "https://example.com"
    )

    assert result == "url"

    print_result(
        "HTTPS URL detected",
        True,
    )


def test_http_url() -> None:

    result = detect_target_type(
        "http://example.com"
    )

    assert result == "url"

    print_result(
        "HTTP URL detected",
        True,
    )


def test_domain() -> None:

    result = detect_target_type(
        "example.com"
    )

    assert result == "url"

    print_result(
        "Domain detected as URL target",
        True,
    )


# ============================================================
# DOCUMENT DETECTION
# ============================================================

def test_pdf() -> None:

    result = detect_target_type(
        "/tmp/invoice.pdf"
    )

    assert result == "document"

    print_result(
        "PDF detected as document",
        True,
    )


def test_docx() -> None:

    result = detect_target_type(
        "/tmp/report.docx"
    )

    assert result == "document"

    print_result(
        "DOCX detected as document",
        True,
    )


def test_png() -> None:

    result = detect_target_type(
        "/tmp/image.png"
    )

    assert result == "document"

    print_result(
        "PNG detected as document",
        True,
    )


def test_jpeg() -> None:

    result = detect_target_type(
        "/tmp/photo.jpeg"
    )

    assert result == "document"

    print_result(
        "JPEG detected as document",
        True,
    )


# ============================================================
# WHITESPACE
# ============================================================

def test_whitespace_url() -> None:

    result = detect_target_type(
        "  https://example.com  "
    )

    assert result == "url"

    print_result(
        "Whitespace around URL handled",
        True,
    )


# ============================================================
# UNSUPPORTED TARGET
# ============================================================

def test_unsupported_file() -> None:

    result = detect_target_type(
        "/tmp/test.txt"
    )

    assert result is None

    print_result(
        "Unsupported file rejected",
        True,
    )


# ============================================================
# EMPTY TARGET
# ============================================================

def test_empty_target() -> None:

    result = detect_target_type(
        ""
    )

    assert result is None

    print_result(
        "Empty target rejected",
        True,
    )


# ============================================================
# NONE TARGET
# ============================================================

def test_none_target() -> None:

    result = detect_target_type(
        None
    )

    assert result is None

    print_result(
        "None target rejected",
        True,
    )


# ============================================================
# CASE HANDLING
# ============================================================

def test_uppercase_extension() -> None:

    result = detect_target_type(
        "/tmp/document.PDF"
    )

    assert result == "document"

    print_result(
        "Uppercase document extension handled",
        True,
    )


# ============================================================
# TEST RUNNER
# ============================================================

def run_tests() -> None:

    print("=" * 60)

    print(
        "FraudLens Investigation Pipeline Tests"
    )

    print("=" * 60)

    tests = [
        test_https_url,
        test_http_url,
        test_domain,
        test_pdf,
        test_docx,
        test_png,
        test_jpeg,
        test_whitespace_url,
        test_unsupported_file,
        test_empty_target,
        test_none_target,
        test_uppercase_extension,
    ]

    passed = 0
    failed = 0

    for test in tests:

        try:

            test()

            passed += 1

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


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    run_tests()

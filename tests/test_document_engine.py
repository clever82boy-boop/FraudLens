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


from docx import Document
from PIL import Image
from pypdf import PdfWriter

from app.risk.document_engine import (
    analyze_document_file,
)


# ============================================================
# TEST HELPERS
# ============================================================

def print_result(
    name: str,
    passed: bool,
) -> None:

    status = (
        "PASS"
        if passed
        else "FAIL"
    )

    print(
        f"{status} | {name}"
    )


def create_pdf(
    path: Path,
) -> None:

    writer = PdfWriter()

    writer.add_blank_page(
        width=612,
        height=792,
    )

    with open(
        path,
        "wb",
    ) as file:

        writer.write(file)


def create_png(
    path: Path,
) -> None:

    image = Image.new(
        "RGB",
        (100, 100),
        "white",
    )

    image.save(
        path,
        format="PNG",
    )


def create_docx(
    path: Path,
    text: str,
) -> None:

    document = Document()

    document.add_paragraph(
        text
    )

    document.save(
        path
    )


# ============================================================
# TEST 1 — NORMAL PDF
# ============================================================

def check_normal_pdf(
    directory: Path,
) -> bool:

    path = directory / "normal.pdf"

    create_pdf(path)

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is True
        and result.file_type == "PDF"
        and result.score == 0
        and result.level == "LOW"
    )

    print_result(
        "Normal PDF integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 2 — NORMAL PNG
# ============================================================

def check_normal_png(
    directory: Path,
) -> bool:

    path = directory / "normal.png"

    create_png(path)

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is True
        and result.file_type == "PNG"
        and result.score == 0
        and result.level == "LOW"
    )

    print_result(
        "Normal PNG integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 3 — NORMAL DOCX
# ============================================================

def check_normal_docx(
    directory: Path,
) -> bool:

    path = directory / "normal.docx"

    create_docx(
        path,
        "FraudLens normal document test.",
    )

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is True
        and result.file_type == "DOCX"
        and result.score == 0
        and "FraudLens normal document test."
        in result.text
    )

    print_result(
        "Normal DOCX integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 4 — MISSING FILE
# ============================================================

def check_missing_file() -> bool:

    path = Path(
        "/tmp/fraudlens_missing_document_engine_test.pdf"
    )

    if path.exists():
        path.unlink()

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is False
        and result.valid is False
        and result.score == 0
        and len(result.errors) > 0
    )

    print_result(
        "Missing document integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# PYTEST WRAPPER FOR MISSING FILE
# ============================================================

def test_missing_file() -> None:

    assert check_missing_file() is True


# ============================================================
# TEST 5 — INVALID DOCUMENT
# ============================================================

def check_invalid_document(
    directory: Path,
) -> bool:

    path = directory / "invalid.pdf"

    path.write_bytes(
        b"This is not a real PDF."
    )

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is False
        and result.score == 0
        and len(result.errors) > 0
    )

    print_result(
        "Invalid document integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 6 — FAKE DOCUMENT
# ============================================================

def check_fake_document(
    directory: Path,
) -> bool:

    path = directory / "fake.docx"

    create_docx(
        path,
        "This is a fake document.",
    )

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is True
        and result.score >= 30
        and result.level in {
            "LOW",
            "MEDIUM",
            "HIGH",
        }
        and len(result.indicators) > 0
    )

    print_result(
        "Fake document integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 7 — SAMPLE DOCUMENT
# ============================================================

def check_sample_document(
    directory: Path,
) -> bool:

    path = directory / "sample.docx"

    create_docx(
        path,
        "SAMPLE DOCUMENT",
    )

    result = analyze_document_file(
        path
    )

    passed = (
        result.checked is True
        and result.valid is True
        and result.score >= 30
        and len(result.indicators) > 0
    )

    print_result(
        "Sample document integration",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# TEST 8 — RESULT STRUCTURE
# ============================================================

def check_result_structure(
    directory: Path,
) -> bool:

    path = directory / "structure.pdf"

    create_pdf(path)

    result = analyze_document_file(
        path
    )

    passed = (
        hasattr(result, "checked")
        and hasattr(result, "valid")
        and hasattr(result, "file_name")
        and hasattr(result, "file_type")
        and hasattr(result, "score")
        and hasattr(result, "level")
        and hasattr(result, "confidence")
        and hasattr(result, "indicators")
        and hasattr(result, "explanations")
        and hasattr(result, "errors")
        and hasattr(result, "metadata")
        and hasattr(result, "text")
    )

    print_result(
        "Unified result structure",
        passed,
    )

    if not passed:
        print(result)

    return passed


# ============================================================
# MAIN
# ============================================================

def main() -> None:

    print("=" * 60)
    print(
        "FraudLens Document Engine Integration Tests"
    )
    print("=" * 60)

    passed = 0
    failed = 0

    with tempfile.TemporaryDirectory() as temp_dir:

        directory = Path(
            temp_dir
        )

        tests = [
            (
                "Normal PDF integration",
                lambda: check_normal_pdf(
                    directory
                ),
            ),
            (
                "Normal PNG integration",
                lambda: check_normal_png(
                    directory
                ),
            ),
            (
                "Normal DOCX integration",
                lambda: check_normal_docx(
                    directory
                ),
            ),
            (
                "Missing document integration",
                check_missing_file,
            ),
            (
                "Invalid document integration",
                lambda: check_invalid_document(
                    directory
                ),
            ),
            (
                "Fake document integration",
                lambda: check_fake_document(
                    directory
                ),
            ),
            (
                "Sample document integration",
                lambda: check_sample_document(
                    directory
                ),
            ),
            (
                "Unified result structure",
                lambda: check_result_structure(
                    directory
                ),
            ),
        ]

        for _, test in tests:

            try:

                if test():
                    passed += 1
                else:
                    failed += 1

            except Exception as exc:

                failed += 1

                print(
                    f"FAIL | Test crashed: {exc}"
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
    main()

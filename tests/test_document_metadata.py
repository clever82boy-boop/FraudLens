from __future__ import annotations

import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.analyzers.document import analyze_document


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
# MISSING FILE
# ============================================================

def test_missing_file() -> None:

    result = analyze_document(
        "/tmp/fraudlens_missing_document_12345.pdf"
    )

    assert (
        result["checked"] is False
        and result["valid"] is False
        and len(result["errors"]) > 0
    )

    print_result(
        "Missing file rejected",
        True,
    )


# ============================================================
# EMPTY FILE
# ============================================================

def test_empty_file(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "empty.pdf"
    )

    file_path.write_bytes(
        b""
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is False
        and result["valid"] is False
        and "File is empty." in result["errors"]
    )

    print_result(
        "Empty file rejected",
        True,
    )


# ============================================================
# UNSUPPORTED EXTENSION
# ============================================================

def test_unsupported_extension(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "test.txt"
    )

    file_path.write_text(
        "This is not a supported document."
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is False
        and result["file_type"] == "Unsupported"
        and len(result["errors"]) > 0
    )

    print_result(
        "Unsupported extension rejected",
        True,
    )


# ============================================================
# INVALID PDF
# ============================================================

def test_invalid_pdf(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "invalid.pdf"
    )

    file_path.write_bytes(
        b"This is not a real PDF file."
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is False
        and len(result["errors"]) > 0
    )

    print_result(
        "Invalid PDF rejected",
        True,
    )


# ============================================================
# VALID PDF
# ============================================================

def test_valid_pdf(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "valid.pdf"
    )

    pdf_content = (
        b"%PDF-1.4\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog /Pages 2 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /Type /Pages /Kids [] /Count 0 >>\n"
        b"endobj\n"
        b"trailer\n"
        b"<< /Root 1 0 R >>\n"
        b"%%EOF\n"
    )

    file_path.write_bytes(
        pdf_content
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is True
        and result["file_type"] == "PDF Document"
    )

    print_result(
        "Valid PDF identified safely",
        True,
    )


# ============================================================
# INVALID DOCX
# ============================================================

def test_invalid_docx(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "invalid.docx"
    )

    file_path.write_bytes(
        b"This is not a real DOCX file."
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is False
        and len(result["errors"]) > 0
    )

    print_result(
        "Invalid DOCX rejected",
        True,
    )


# ============================================================
# INVALID IMAGE
# ============================================================

def test_invalid_image(
    tmp_path: Path,
) -> None:

    file_path = (
        tmp_path / "invalid.jpg"
    )

    file_path.write_bytes(
        b"This is not a real image."
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is False
        and len(result["errors"]) > 0
    )

    print_result(
        "Invalid image rejected",
        True,
    )


# ============================================================
# VALID PNG
# ============================================================

def test_valid_image(
    tmp_path: Path,
) -> None:

    from PIL import Image

    file_path = (
        tmp_path / "valid.png"
    )

    image = Image.new(
        "RGB",
        (100, 100),
        "white",
    )

    image.save(
        file_path,
        format="PNG",
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is True
        and result["file_type"] == "PNG Image"
        and result["metadata"]["width"] == 100
        and result["metadata"]["height"] == 100
    )

    print_result(
        "Valid PNG identified safely",
        True,
    )


# ============================================================
# VALID DOCX
# ============================================================

def test_valid_docx(
    tmp_path: Path,
) -> None:

    from docx import Document

    file_path = (
        tmp_path / "valid.docx"
    )

    document = Document()

    document.add_paragraph(
        "FraudLens document analysis test."
    )

    document.core_properties.author = (
        "FraudLens Test"
    )

    document.save(
        file_path
    )

    result = analyze_document(
        file_path
    )

    assert (
        result["checked"] is True
        and result["valid"] is True
        and result["file_type"] == "Microsoft Word Document"
        and (
            "FraudLens document analysis test."
            in result["text"]
        )
    )

    print_result(
        "Valid DOCX identified and text extracted",
        True,
    )

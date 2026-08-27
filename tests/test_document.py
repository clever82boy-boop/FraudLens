from pathlib import Path

from app.analyzers.document import analyze_document


def test_missing_file_rejected(tmp_path: Path):
    result = analyze_document(
        tmp_path / "missing.pdf"
    )

    assert result["checked"] is False
    assert result["valid"] is False
    assert result["errors"]


def test_empty_file_rejected(tmp_path: Path):
    path = tmp_path / "empty.pdf"
    path.touch()

    result = analyze_document(path)

    assert result["checked"] is False
    assert result["valid"] is False
    assert result["file_size"] == 0
    assert result["errors"]


def test_unsupported_extension_rejected(tmp_path: Path):
    path = tmp_path / "unknown.xyz"
    path.write_bytes(b"FraudLens test")

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["valid"] is False
    assert result["document_type"] == "Unsupported"
    assert result["extension"] == ".xyz"


def test_unsupported_text_file_rejected(tmp_path: Path):
    path = tmp_path / "test.txt"
    path.write_bytes(b"FraudLens test")

    result = analyze_document(path)

    assert result["valid"] is False
    assert result["extension"] == ".txt"
    assert result["document_type"] == "Unsupported"


def test_invalid_pdf_rejected(tmp_path: Path):
    path = tmp_path / "fake.pdf"
    path.write_bytes(
        b"This is not actually a PDF."
    )

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["document_type"] == "PDF"
    assert result["valid"] is False
    assert result["errors"]


def test_invalid_docx_rejected(tmp_path: Path):
    path = tmp_path / "fake.docx"
    path.write_bytes(
        b"This is not actually a DOCX."
    )

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["document_type"] == "Microsoft Word document"
    assert result["valid"] is False
    assert result["errors"]


def test_invalid_png_rejected(tmp_path: Path):
    path = tmp_path / "fake.png"
    path.write_bytes(
        b"This is not actually a PNG."
    )

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["document_type"] == "PNG image"
    assert result["valid"] is False
    assert result["errors"]


def test_pdf_identified_safely(tmp_path: Path):
    path = tmp_path / "valid.pdf"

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
        b"%%EOF"
    )

    path.write_bytes(pdf_content)

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["document_type"] == "PDF"


def test_pdf_validation_does_not_crash(tmp_path: Path):
    path = tmp_path / "document.pdf"

    path.write_bytes(
        b"%PDF-1.7\nFraudLens test"
    )

    result = analyze_document(path)

    assert result["checked"] is True
    assert result["document_type"] == "PDF"


def test_result_schema(tmp_path: Path):
    path = tmp_path / "test.xyz"
    path.write_bytes(b"FraudLens")

    result = analyze_document(path)

    required_fields = {
        "checked",
        "valid",
        "file_name",
        "extension",
        "document_type",
        "file_type",
        "file_size",
        "size_bytes",
        "text",
        "text_length",
        "metadata",
        "indicators",
        "errors",
    }

    assert required_fields.issubset(
        result.keys()
    )


def test_oversized_document_rejected(tmp_path: Path):
    path = tmp_path / "large.pdf"

    from app.analyzers.document import MAX_DOCUMENT_SIZE

    with path.open("wb") as file:
        file.truncate(MAX_DOCUMENT_SIZE + 1)

    result = analyze_document(path)

    assert result["checked"] is False
    assert result["valid"] is False
    assert result["file_size"] == MAX_DOCUMENT_SIZE + 1
    assert result["size_bytes"] == MAX_DOCUMENT_SIZE + 1
    assert result["errors"]

    assert any(
        "size limit" in error.lower()
        for error in result["errors"]
    )

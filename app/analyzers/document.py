from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any


# ============================================================
# SUPPORTED EXTENSIONS
# ============================================================

SUPPORTED_EXTENSIONS = {
    ".pdf",
    ".docx",
    ".png",
    ".jpg",
    ".jpeg",
}


# ============================================================
# BASE RESULT
# ============================================================

def _base_result(
    file_path: Path,
) -> dict[str, Any]:

    return {
        "checked": False,
        "valid": False,

        "file_name": file_path.name,
        "extension": file_path.suffix.lower(),

        "document_type": "Unknown",

        "file_type": None,

        "file_size": 0,
        "size_bytes": 0,

        "text": "",
        "text_length": 0,

        "metadata": {},

        "indicators": [],

        "errors": [],
    }


# ============================================================
# TEXT HELPERS
# ============================================================

def _normalise_text(
    text: str,
) -> str:

    return " ".join(
        text.lower().split()
    )


def _contains_any(
    text: str,
    terms: tuple[str, ...],
) -> bool:

    return any(
        term in text
        for term in terms
    )


# ============================================================
# FRAUD INDICATOR EXTRACTION
# ============================================================

def _detect_fraud_indicators(
    result: dict[str, Any],
) -> None:
    """
    Extract observable document indicators.

    Indicators are evidence only.
    They do not prove that a document is fraudulent.
    """

    indicators: list[str] = []

    text = str(
        result.get(
            "text",
            "",
        )
    )

    normalized = _normalise_text(
        text
    )

    metadata = result.get(
        "metadata",
        {},
    )

    if not isinstance(
        metadata,
        dict,
    ):
        metadata = {}

    # ========================================================
    # FAKE / FORGED / COUNTERFEIT LANGUAGE
    # ========================================================

    fake_terms = (
        "fake document",
        "forged document",
        "counterfeit document",
        "fake certificate",
        "forged certificate",
        "counterfeit certificate",
        "fake invoice",
        "forged invoice",
        "fake receipt",
        "forged receipt",
        "fake identity",
        "forged identity",
    )

    if _contains_any(
        normalized,
        fake_terms,
    ):

        indicators.append(
            "Explicit fake/forged document language"
        )

    # ========================================================
    # SAMPLE / TEMPLATE LANGUAGE
    # ========================================================

    sample_terms = (
        "sample document",
        "document sample",
        "example document",
        "template document",
        "sample certificate",
        "sample invoice",
        "sample receipt",
        "not an official document",
    )

    if _contains_any(
        normalized,
        sample_terms,
    ):

        indicators.append(
            "Sample or template document language"
        )

    # ========================================================
    # UNOFFICIAL LANGUAGE
    # ========================================================

    unofficial_terms = (
        "unofficial",
        "not official",
        "not valid",
        "invalid document",
        "for demonstration only",
        "for demo purposes",
    )

    if _contains_any(
        normalized,
        unofficial_terms,
    ):

        indicators.append(
            "Unofficial or demonstration-document language"
        )

    # ========================================================
    # RECEIPT / INVOICE CHARACTERISTICS
    # ========================================================

    receipt_terms = (
        "receipt",
        "invoice",
        "payment received",
        "amount paid",
        "transaction",
        "total amount",
        "subtotal",
        "tax",
    )

    receipt_matches = sum(
        1
        for term in receipt_terms
        if term in normalized
    )

    if receipt_matches >= 3:

        indicators.append(
            "Document contains multiple receipt/invoice characteristics"
        )

    # ========================================================
    # IDENTITY DOCUMENT CHARACTERISTICS
    # ========================================================

    identity_terms = (
        "identity card",
        "national id",
        "national identity",
        "passport",
        "driver license",
        "driving licence",
        "driver's license",
        "date of birth",
        "document number",
        "national identification",
    )

    identity_matches = sum(
        1
        for term in identity_terms
        if term in normalized
    )

    if identity_matches >= 2:

        indicators.append(
            "Document contains multiple identity-document characteristics"
        )

    # ========================================================
    # REPEATED TEXT
    # ========================================================

    words = normalized.split()

    if len(words) >= 20:

        counts = Counter(
            words
        )

        repeated_words = [
            word
            for word, count in counts.items()
            if count >= 8
            and len(word) >= 4
        ]

        if repeated_words:

            indicators.append(
                "Repeated text detected in document"
            )

    # ========================================================
    # METADATA
    # ========================================================

    metadata_text = " ".join(
        str(value).lower()
        for value in metadata.values()
        if value is not None
    )

    suspicious_metadata_terms = (
        "fake",
        "forged",
        "counterfeit",
        "template",
        "sample",
        "edited",
        "modified",
    )

    if _contains_any(
        metadata_text,
        suspicious_metadata_terms,
    ):

        indicators.append(
            "Suspicious document metadata language"
        )

    # ========================================================
    # UNIQUE INDICATORS
    # ========================================================

    result["indicators"] = list(
        dict.fromkeys(
            indicators
        )
    )


# ============================================================
# PDF ANALYZER
# ============================================================

def _analyze_pdf(
    path: Path,
    result: dict[str, Any],
) -> None:

    result["file_type"] = "PDF Document"

    try:

        data = path.read_bytes()

    except OSError as exc:

        result["errors"].append(
            f"Unable to read PDF: {exc}"
        )

        return

    # ========================================================
    # PDF SIGNATURE
    # ========================================================

    if not data.startswith(
        b"%PDF-"
    ):

        result["errors"].append(
            "Invalid PDF file signature."
        )

        return

    # ========================================================
    # EOF MARKER
    # ========================================================

    if b"%%EOF" not in data:

        result["errors"].append(
            "PDF appears incomplete or missing EOF marker."
        )

        return

    # ========================================================
    # PDF CONTENT
    # ========================================================

    try:

        import fitz

        document = fitz.open(
            str(path)
        )

        text_parts: list[str] = []

        for page in document:

            try:

                page_text = page.get_text()

                if page_text:

                    text_parts.append(
                        page_text
                    )

            except Exception:

                continue

        text = "\n".join(
            text_parts
        )

        result["text"] = text

        result["text_length"] = len(
            text
        )

        metadata = document.metadata

        if isinstance(
            metadata,
            dict,
        ):

            result["metadata"] = metadata

        document.close()

    except ImportError:

        # The PDF signature is still valid even when
        # optional text extraction is unavailable.
        result["text"] = ""
        result["text_length"] = 0

    except Exception as exc:

        result["errors"].append(
            f"Unable to extract PDF content: {exc}"
        )

    # ========================================================
    # VALIDATION
    # ========================================================

    if not result["errors"]:

        result["valid"] = True

    _detect_fraud_indicators(
        result
    )


# ============================================================
# DOCX ANALYZER
# ============================================================

def _analyze_docx(
    path: Path,
    result: dict[str, Any],
) -> None:

    result["file_type"] = (
        "Microsoft Word Document"
    )

    try:

        from docx import Document

        document = Document(
            str(path)
        )

        text_parts: list[str] = []

        # ----------------------------------------------------
        # PARAGRAPHS
        # ----------------------------------------------------

        for paragraph in document.paragraphs:

            if paragraph.text:

                text_parts.append(
                    paragraph.text
                )

        # ----------------------------------------------------
        # TABLES
        # ----------------------------------------------------

        for table in document.tables:

            for row in table.rows:

                for cell in row.cells:

                    if cell.text:

                        text_parts.append(
                            cell.text
                        )

        text = "\n".join(
            text_parts
        )

        result["text"] = text

        result["text_length"] = len(
            text
        )

        # ----------------------------------------------------
        # METADATA
        # ----------------------------------------------------

        properties = document.core_properties

        metadata = {
            "author": properties.author,
            "title": properties.title,
            "subject": properties.subject,
            "keywords": properties.keywords,
            "comments": properties.comments,
            "last_modified_by": (
                properties.last_modified_by
            ),
        }

        result["metadata"] = {
            key: value
            for key, value in metadata.items()
            if value
        }

        result["valid"] = True

    except ImportError:

        result["errors"].append(
            "python-docx is not installed."
        )

    except Exception as exc:

        result["errors"].append(
            f"Invalid DOCX: {exc}"
        )

    _detect_fraud_indicators(
        result
    )


# ============================================================
# IMAGE ANALYZER
# ============================================================

def _analyze_image(
    path: Path,
    result: dict[str, Any],
) -> None:

    try:

        from PIL import Image

        image = Image.open(
            str(path)
        )

        image.verify()

        image.close()

        image = Image.open(
            str(path)
        )

        result["metadata"] = {
            "format": image.format,
            "mode": image.mode,
            "width": image.width,
            "height": image.height,
        }

        result["text"] = ""

        result["text_length"] = 0

        result["valid"] = True

        image.close()

        _detect_fraud_indicators(
            result
        )

    except ImportError:

        result["errors"].append(
            "Pillow is not installed."
        )

    except Exception as exc:

        result["errors"].append(
            f"Invalid image: {exc}"
        )


# ============================================================
# MAIN DOCUMENT ANALYZER
# ============================================================

def analyze_document(
    file_path: str | Path,
) -> dict[str, Any]:
    """
    Main FraudLens document analyzer.

    Supported:

        PDF
        DOCX
        PNG
        JPG
        JPEG

    Returns a dictionary compatible with
    the FraudLens document investigation engine.
    """

    path = Path(
        file_path
    )

    result = _base_result(
        path
    )

    # ========================================================
    # FILE EXISTENCE
    # ========================================================

    if not path.exists():

        result["errors"].append(
            "File does not exist."
        )

        return result

    if not path.is_file():

        result["errors"].append(
            "Path is not a file."
        )

        return result

    # ========================================================
    # FILE SIZE
    # ========================================================

    try:

        file_size = path.stat().st_size

        result["file_size"] = file_size

        result["size_bytes"] = file_size

    except OSError as exc:

        result["errors"].append(
            "Unable to read file information: "
            f"{exc}"
        )

        return result

    # ========================================================
    # EMPTY FILE
    # ========================================================

    if file_size == 0:

        result["errors"].append(
            "File is empty."
        )

        return result

    # ========================================================
    # EXTENSION
    # ========================================================

    extension = path.suffix.lower()

    result["extension"] = extension

    # ========================================================
    # UNSUPPORTED FILE
    # ========================================================

    if extension not in SUPPORTED_EXTENSIONS:

        result["checked"] = True

        result["valid"] = False

        result["document_type"] = "Unsupported"

        result["file_type"] = "Unsupported"

        result["errors"].append(
            "Unsupported file extension: "
            f"{extension}"
        )

        return result

    # ========================================================
    # ANALYSIS STARTED
    # ========================================================

    result["checked"] = True

    # ========================================================
    # PDF
    # ========================================================

    if extension == ".pdf":

        result["document_type"] = "PDF"

        _analyze_pdf(
            path,
            result,
        )

        return result

    # ========================================================
    # DOCX
    # ========================================================

    if extension == ".docx":

        result["document_type"] = (
            "Microsoft Word document"
        )

        _analyze_docx(
            path,
            result,
        )

        return result

    # ========================================================
    # PNG
    # ========================================================

    if extension == ".png":

        result["document_type"] = (
            "PNG image"
        )

        result["file_type"] = (
            "PNG Image"
        )

        _analyze_image(
            path,
            result,
        )

        return result

    # ========================================================
    # JPG / JPEG
    # ========================================================

    if extension in {
        ".jpg",
        ".jpeg",
    }:

        result["document_type"] = (
            "JPEG image"
        )

        result["file_type"] = (
            "JPEG Image"
        )

        _analyze_image(
            path,
            result,
        )

        return result

    # ========================================================
    # DEFENSIVE FALLBACK
    # ========================================================

    result["checked"] = True

    result["valid"] = False

    result["document_type"] = "Unsupported"

    result["file_type"] = "Unsupported"

    result["errors"].append(
        "Unable to determine document type."
    )

    return result

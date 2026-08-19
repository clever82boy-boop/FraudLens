from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import re


# ============================================================
# DOCUMENT FRAUD SIGNAL
# ============================================================

@dataclass
class DocumentFraudSignal:
    """
    A single explainable document-fraud indicator.
    """

    name: str
    points: int
    explanation: str


# ============================================================
# DOCUMENT FRAUD RESULT
# ============================================================

@dataclass
class DocumentFraudResult:
    """
    Result of the FraudLens document-fraud analysis.
    """

    checked: bool
    risk_score: int
    risk_level: str
    confidence: str
    document_type: str
    signals: list[DocumentFraudSignal] = field(
        default_factory=list
    )
    indicators: list[str] = field(
        default_factory=list
    )
    errors: list[str] = field(
        default_factory=list
    )


# ============================================================
# HELPERS
# ============================================================

def _safe_int(
    value: Any,
    default: int = 0,
) -> int:
    """
    Safely convert a value to an integer.
    """

    try:
        return int(value)

    except (TypeError, ValueError):
        return default


def _clean_text(
    value: Any,
) -> str:
    """
    Convert arbitrary input into normalized text.
    """

    if value is None:
        return ""

    return str(value).strip()


def _unique_strings(
    values: Any,
) -> list[str]:
    """
    Return unique non-empty strings while
    preserving order.
    """

    if not values:
        return []

    if isinstance(values, str):
        values = [values]

    result: list[str] = []
    seen: set[str] = set()

    for value in values:

        value = _clean_text(value)

        if not value:
            continue

        lowered = value.lower()

        if lowered in seen:
            continue

        seen.add(lowered)
        result.append(value)

    return result


def _add_signal(
    signals: list[DocumentFraudSignal],
    name: str,
    points: int,
    explanation: str,
) -> None:
    """
    Add a document-fraud signal.
    """

    points = _safe_int(points)

    if points <= 0:
        return

    signals.append(
        DocumentFraudSignal(
            name=name,
            points=points,
            explanation=explanation,
        )
    )


def _risk_level(
    score: int,
) -> str:
    """
    Convert score into FraudLens document risk level.
    """

    if score >= 70:
        return "HIGH"

    if score >= 40:
        return "MEDIUM"

    return "LOW"


# ============================================================
# DOCUMENT TYPE
# ============================================================

def _detect_document_type(
    extension: str,
    file_type: str = "",
) -> str:
    """
    Determine a simple document category from the
    extension/file type.
    """

    extension = extension.lower().strip()

    file_type_lower = file_type.lower().strip()

    if extension == ".pdf":
        return "PDF"

    if extension == ".docx":
        return "DOCX"

    if extension in {
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".bmp",
        ".tiff",
        ".tif",
    }:

        return "IMAGE"

    if "pdf" in file_type_lower:
        return "PDF"

    if "word" in file_type_lower:
        return "DOCX"

    if "image" in file_type_lower:
        return "IMAGE"

    return "UNKNOWN"


# ============================================================
# TEXT NORMALIZATION
# ============================================================

def _normalize_text(
    text: str,
) -> str:
    """
    Normalize extracted document text while
    preserving line boundaries.

    Line boundaries are important because the
    fraud analyzer uses them to detect repeated
    text.
    """

    text = text.replace(
        "\x00",
        " ",
    )

    # Normalize spaces/tabs inside each line.
    lines = []

    for line in text.splitlines():

        line = re.sub(
            r"[ \t]+",
            " ",
            line,
        ).strip()

        if line:
            lines.append(line)

    return "\n".join(lines)


# ============================================================
# DUPLICATE TEXT DETECTION
# ============================================================

def _find_duplicate_lines(
    text: str,
) -> list[str]:
    """
    Find repeated non-trivial lines.

    Repetition alone does NOT prove fraud.
    It is only an indicator that may deserve
    further investigation.
    """

    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip()
    ]

    counts: dict[str, int] = {}

    for line in lines:

        normalized = re.sub(
            r"\s+",
            " ",
            line.lower(),
        )

        if len(normalized) < 12:
            continue

        counts[normalized] = (
            counts.get(normalized, 0) + 1
        )

    duplicates: list[str] = []

    for line, count in counts.items():

        if count >= 2:
            duplicates.append(line)

    return duplicates


# ============================================================
# SUSPICIOUS PHRASES
# ============================================================

SUSPICIOUS_DOCUMENT_PHRASES = (
    "edited document",
    "edited copy",
    "sample document",
    "sample copy",
    "fake document",
    "fake id",
    "fake receipt",
    "forged document",
    "forged copy",
    "template only",
    "not an official document",
    "not valid",
    "specimen",
)


def _find_suspicious_phrases(
    text: str,
) -> list[str]:
    """
    Search for explicit phrases indicating that
    a document may be a sample, fake, edited copy,
    or otherwise unofficial.

    This does NOT prove that the document is fake.
    """

    normalized = text.lower()

    found: list[str] = []

    for phrase in SUSPICIOUS_DOCUMENT_PHRASES:

        if phrase in normalized:
            found.append(phrase)

    return found


# ============================================================
# RECEIPT / PAYMENT INDICATORS
# ============================================================

RECEIPT_TERMS = (
    "receipt",
    "invoice",
    "subtotal",
    "total",
    "amount paid",
    "payment",
    "transaction",
    "transaction id",
    "invoice number",
    "receipt number",
)


def _looks_like_receipt(
    text: str,
) -> bool:
    """
    Determine whether extracted text resembles a
    receipt/invoice/payment document.

    This is classification only.
    """

    normalized = text.lower()

    matches = 0

    for term in RECEIPT_TERMS:

        if term in normalized:
            matches += 1

    return matches >= 2


# ============================================================
# IDENTITY DOCUMENT INDICATORS
# ============================================================

ID_TERMS = (
    "date of birth",
    "date of birth:",
    "nationality",
    "surname",
    "given names",
    "given name",
    "passport",
    "passport number",
    "identity card",
    "identification number",
    "id number",
    "national id",
    "date of issue",
    "date of expiry",
)


def _looks_like_identity_document(
    text: str,
) -> bool:
    """
    Determine whether extracted text resembles an
    identity document.
    """

    normalized = text.lower()

    matches = 0

    for term in ID_TERMS:

        if term in normalized:
            matches += 1

    return matches >= 2


# ============================================================
# RESULT / SCORE
# ============================================================

def _calculate_confidence(
    *,
    text_available: bool,
    metadata_available: bool,
    document_type: str,
) -> str:
    """
    Calculate analysis confidence.

    Confidence measures the quality of the analysis,
    NOT whether the document is fraudulent.
    """

    evidence = 0

    if document_type != "UNKNOWN":
        evidence += 1

    if metadata_available:
        evidence += 1

    if text_available:
        evidence += 2

    if evidence >= 4:
        return "HIGH"

    if evidence >= 2:
        return "MEDIUM"

    return "LOW"


# ============================================================
# MAIN ANALYZER
# ============================================================

def analyze_document_fraud(
    document_result: dict,
) -> DocumentFraudResult:
    """
    Analyze an already-validated document for
    basic fraud indicators.

    IMPORTANT:

    This analyzer does NOT claim to prove that a
    document is fake.

    It detects suspicious characteristics that may
    justify additional investigation.
    """

    if not isinstance(
        document_result,
        dict,
    ):

        return DocumentFraudResult(
            checked=False,
            risk_score=0,
            risk_level="LOW",
            confidence="LOW",
            document_type="UNKNOWN",
            errors=[
                "Invalid document analysis result."
            ],
        )

    # ========================================================
    # VALIDATION
    # ========================================================

    checked = bool(
        document_result.get(
            "checked",
            False,
        )
    )

    valid = bool(
        document_result.get(
            "valid",
            False,
        )
    )

    if not checked:

        return DocumentFraudResult(
            checked=False,
            risk_score=0,
            risk_level="LOW",
            confidence="LOW",
            document_type="UNKNOWN",
            errors=[
                "Document was not checked."
            ],
        )

    if not valid:

        return DocumentFraudResult(
            checked=True,
            risk_score=0,
            risk_level="LOW",
            confidence="LOW",
            document_type="UNKNOWN",
            errors=[
                "Document is invalid and cannot "
                "be safely analyzed."
            ],
        )

    # ========================================================
    # BASIC DATA
    # ========================================================

    extension = _clean_text(
        document_result.get(
            "extension",
            "",
        )
    ).lower()

    file_type = _clean_text(
        document_result.get(
            "file_type",
            "",
        )
    )

    document_type = _detect_document_type(
        extension,
        file_type,
    )

    text = _normalize_text(
        _clean_text(
            document_result.get(
                "text",
                "",
            )
        )
    )

    metadata = document_result.get(
        "metadata",
        {},
    )

    if not isinstance(
        metadata,
        dict,
    ):
        metadata = {}

    signals: list[DocumentFraudSignal] = []

    indicators: list[str] = []

    # ========================================================
    # 1. TEXT AVAILABILITY
    # ========================================================

    text_available = bool(
        len(text) >= 10
    )

    metadata_available = bool(
        metadata
    )

    # ========================================================
    # 2. EXPLICIT SUSPICIOUS LANGUAGE
    # ========================================================

    suspicious_phrases = (
        _find_suspicious_phrases(
            text
        )
    )

    if suspicious_phrases:

        for phrase in suspicious_phrases:

            indicators.append(
                f"Suspicious phrase detected: {phrase}"
            )

        _add_signal(
            signals,
            "Suspicious document language",
            30,
            (
                "The document contains language "
                "associated with samples, edited copies, "
                "specimens, or potentially fraudulent "
                "documents."
            ),
        )

    # ========================================================
    # 3. DUPLICATE TEXT
    # ========================================================

    duplicate_lines = (
        _find_duplicate_lines(
            text
        )
    )

    if duplicate_lines:

        indicators.append(
            "Repeated text detected in document"
        )

        _add_signal(
            signals,
            "Repeated document text",
            10,
            (
                "The document contains repeated "
                "non-trivial text. This can occur "
                "normally in templates, but may also "
                "indicate unusual document construction."
            ),
        )

    # ========================================================
    # 4. RECEIPT CLASSIFICATION
    # ========================================================

    receipt_document = (
        _looks_like_receipt(
            text
        )
    )

    if receipt_document:

        indicators.append(
            "Document resembles a receipt or invoice"
        )

    # ========================================================
    # 5. ID CLASSIFICATION
    # ========================================================

    identity_document = (
        _looks_like_identity_document(
            text
        )
    )

    if identity_document:

        indicators.append(
            "Document resembles an identity document"
        )

    # ========================================================
    # 6. SUSPICIOUS RECEIPT LANGUAGE
    # ========================================================

    if (
        receipt_document
        and suspicious_phrases
    ):

        _add_signal(
            signals,
            "Suspicious receipt/invoice",
            25,
            (
                "The document resembles a receipt or "
                "invoice and also contains language "
                "associated with samples, edits, or "
                "unofficial documents."
            ),
        )

    # ========================================================
    # 7. SUSPICIOUS ID LANGUAGE
    # ========================================================

    if (
        identity_document
        and suspicious_phrases
    ):

        _add_signal(
            signals,
            "Suspicious identity document",
            25,
            (
                "The document resembles an identity "
                "document and contains language "
                "associated with samples, edits, "
                "specimens, or unofficial copies."
            ),
        )

    # ========================================================
    # 8. METADATA INDICATORS
    # ========================================================

    metadata_strings: list[str] = []

    for key, value in metadata.items():

        if value is None:
            continue

        metadata_strings.append(
            f"{key}: {value}"
        )

    metadata_text = " ".join(
        metadata_strings
    ).lower()

    suspicious_metadata_terms = (
        "photoshop",
        "gimp",
        "paint.net",
        "canva",
        "pixlr",
        "illustrator",
        "adobe photoshop",
    )

    metadata_editing_matches = [
        term
        for term in suspicious_metadata_terms
        if term in metadata_text
    ]

    if metadata_editing_matches:

        indicators.append(
            "Image-editing software referenced in metadata"
        )

        _add_signal(
            signals,
            "Editing software metadata",
            20,
            (
                "The document metadata references "
                "image-editing software. This alone "
                "does not prove manipulation because "
                "legitimate documents may also be "
                "processed using editing software."
            ),
        )

    # ========================================================
    # 9. EMPTY TEXT IMAGE
    # ========================================================

    if (
        document_type == "IMAGE"
        and not text_available
    ):

        indicators.append(
            "Image contains no extracted text"
        )

    # ========================================================
    # 10. EMPTY TEXT PDF
    # ========================================================

    if (
        document_type == "PDF"
        and not text_available
    ):

        indicators.append(
            "PDF contains no extractable text"
        )

    # ========================================================
    # 11. SCORE
    # ========================================================

    # Deduplicate signals by name while keeping
    # the strongest occurrence.

    strongest_signals: dict[
        str,
        DocumentFraudSignal,
    ] = {}

    for signal in signals:

        existing = strongest_signals.get(
            signal.name
        )

        if (
            existing is None
            or signal.points > existing.points
        ):

            strongest_signals[
                signal.name
            ] = signal

    signals = list(
        strongest_signals.values()
    )

    signals.sort(
        key=lambda signal: signal.points,
        reverse=True,
    )

    risk_score = sum(
        signal.points
        for signal in signals
    )

    risk_score = min(
        max(risk_score, 0),
        100,
    )

    # ========================================================
    # 12. RISK LEVEL
    # ========================================================

    risk_level = _risk_level(
        risk_score
    )

    # ========================================================
    # 13. CONFIDENCE
    # ========================================================

    confidence = _calculate_confidence(
        text_available=text_available,
        metadata_available=metadata_available,
        document_type=document_type,
    )

    # ========================================================
    # 14. RESULT
    # ========================================================

    return DocumentFraudResult(
        checked=True,
        risk_score=risk_score,
        risk_level=risk_level,
        confidence=confidence,
        document_type=document_type,
        signals=signals,
        indicators=_unique_strings(
            indicators
        ),
        errors=[],
    )

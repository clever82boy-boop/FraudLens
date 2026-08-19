from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# ============================================================
# DOCUMENT INVESTIGATION RESULT
# ============================================================

@dataclass
class DocumentInvestigationResult:
    """
    Final FraudLens assessment for a document.

    This component does NOT claim that a document is
    definitely genuine or definitely forged.

    It evaluates observable fraud indicators.
    """

    score: int
    level: str
    confidence: str
    indicators: list[str] = field(
        default_factory=list
    )
    explanations: list[str] = field(
        default_factory=list
    )


# ============================================================
# HELPERS
# ============================================================

def _safe_int(
    value: Any,
    default: int = 0,
) -> int:
    try:
        return int(value)

    except (TypeError, ValueError):
        return default


def _unique_strings(
    values: Any,
) -> list[str]:

    if not values:
        return []

    if isinstance(values, str):
        values = [values]

    result: list[str] = []
    seen: set[str] = set()

    for value in values:

        if value is None:
            continue

        text = str(value).strip()

        if not text:
            continue

        if text in seen:
            continue

        seen.add(text)
        result.append(text)

    return result


# ============================================================
# RISK LEVEL
# ============================================================

def _risk_level(
    score: int,
) -> str:

    if score >= 70:
        return "HIGH"

    if score >= 40:
        return "MEDIUM"

    return "LOW"


# ============================================================
# CONFIDENCE
# ============================================================

def _calculate_confidence(
    *,
    document_result: dict,
    indicator_count: int,
) -> str:
    """
    Confidence describes how much usable evidence
    FraudLens actually obtained.

    It is deliberately separate from the risk score.
    """

    if not document_result.get(
        "checked",
        False,
    ):

        return "LOW"

    if not document_result.get(
        "valid",
        False,
    ):

        return "LOW"

    evidence = 1

    # Extracted text is useful evidence.
    if _safe_int(
        document_result.get(
            "text_length",
            0,
        )
    ) > 0:

        evidence += 1

    # Metadata is useful evidence.
    if document_result.get(
        "metadata"
    ):

        evidence += 1

    # Multiple independent indicators increase
    # confidence in the assessment.
    if indicator_count >= 2:

        evidence += 2

    elif indicator_count == 1:

        evidence += 1

    if evidence >= 5:

        return "HIGH"

    if evidence >= 3:

        return "MEDIUM"

    return "LOW"


# ============================================================
# MAIN DOCUMENT INVESTIGATION
# ============================================================

def investigate_document(
    document_result: dict,
) -> DocumentInvestigationResult:
    """
    Convert document analyzer evidence into a
    FraudLens document-fraud assessment.

    IMPORTANT:

    The document analyzer collects evidence.

    This function converts that evidence into
    document-specific risk points.

    It does NOT alter the existing URL risk engine.
    """

    indicators: list[str] = []
    explanations: list[str] = []

    score = 0

    # ========================================================
    # BASIC VALIDATION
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

        return DocumentInvestigationResult(
            score=0,
            level="LOW",
            confidence="LOW",
            indicators=[],
            explanations=[
                "The document could not be analyzed."
            ],
        )

    if not valid:

        return DocumentInvestigationResult(
            score=0,
            level="LOW",
            confidence="LOW",
            indicators=[],
            explanations=[
                "The document failed validation."
            ],
        )

    # ========================================================
    # EXISTING DOCUMENT FRAUD INDICATORS
    # ========================================================

    raw_indicators = _unique_strings(
        document_result.get(
            "indicators",
            [],
        )
    )

    for indicator in raw_indicators:

        indicator_lower = indicator.lower()

        # ----------------------------------------------------
        # EXPLICIT FAKE DOCUMENT LANGUAGE
        # ----------------------------------------------------

        if (
            "fake document"
            in indicator_lower
            or
            "forged document"
            in indicator_lower
            or
            "counterfeit document"
            in indicator_lower
        ):

            score += 30

            indicators.append(
                "Explicit fake-document language"
            )

            explanations.append(
                (
                    "The document contains language "
                    "explicitly associated with fake, "
                    "forged, or counterfeit documents."
                )
            )

            continue

        # ----------------------------------------------------
        # SAMPLE DOCUMENT LANGUAGE
        # ----------------------------------------------------

        if (
            "sample document"
            in indicator_lower
            or
            "sample"
            in indicator_lower
        ):

            score += 30

            indicators.append(
                "Sample-document language"
            )

            explanations.append(
                (
                    "The document contains wording "
                    "indicating that it may be a sample "
                    "or template rather than an authentic "
                    "issued document."
                )
            )

            continue

        # ----------------------------------------------------
        # REPEATED TEXT
        # ----------------------------------------------------

        if (
            "repeated text"
            in indicator_lower
            or
            "duplicate text"
            in indicator_lower
        ):

            score += 10

            indicators.append(
                "Repeated document text"
            )

            explanations.append(
                (
                    "The document contains unusually "
                    "repeated text patterns."
                )
            )

            continue

        # ----------------------------------------------------
        # SUSPICIOUS RECEIPT
        # ----------------------------------------------------

        if (
            "receipt"
            in indicator_lower
            and
            (
                "suspicious"
                in indicator_lower
                or
                "fake"
                in indicator_lower
                or
                "fraud"
                in indicator_lower
            )
        ):

            score += 25

            indicators.append(
                "Suspicious receipt characteristics"
            )

            explanations.append(
                (
                    "The document contains characteristics "
                    "associated with suspicious or fabricated "
                    "receipts."
                )
            )

            continue

        # ----------------------------------------------------
        # SUSPICIOUS IDENTITY DOCUMENT
        # ----------------------------------------------------

        if (
            (
                "identity document"
                in indicator_lower
                or
                "identity card"
                in indicator_lower
                or
                "id card"
                in indicator_lower
            )
            and
            (
                "suspicious"
                in indicator_lower
                or
                "fake"
                in indicator_lower
                or
                "fraud"
                in indicator_lower
            )
        ):

            score += 25

            indicators.append(
                "Suspicious identity-document characteristics"
            )

            explanations.append(
                (
                    "The document contains characteristics "
                    "associated with a suspicious identity "
                    "document."
                )
            )

            continue

        # ----------------------------------------------------
        # EDITING SOFTWARE
        # ----------------------------------------------------

        if (
            "editing software"
            in indicator_lower
            or
            "edited with"
            in indicator_lower
            or
            "graphic editor"
            in indicator_lower
        ):

            score += 20

            indicators.append(
                "Editing-software metadata"
            )

            explanations.append(
                (
                    "Document metadata indicates that "
                    "editing software may have been used."
                )
            )

    # ========================================================
    # DEDUPLICATE INDICATORS
    # ========================================================

    indicators = _unique_strings(
        indicators
    )

    explanations = _unique_strings(
        explanations
    )

    # ========================================================
    # SCORE LIMIT
    # ========================================================

    score = min(
        max(score, 0),
        100,
    )

    # ========================================================
    # LEVEL
    # ========================================================

    level = _risk_level(
        score
    )

    # ========================================================
    # CONFIDENCE
    # ========================================================

    confidence = _calculate_confidence(
        document_result=document_result,
        indicator_count=len(indicators),
    )

    # ========================================================
    # FINAL RESULT
    # ========================================================

    return DocumentInvestigationResult(
        score=score,
        level=level,
        confidence=confidence,
        indicators=indicators,
        explanations=explanations,
    )

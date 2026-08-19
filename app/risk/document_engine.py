from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.analyzers.document import analyze_document
from app.analyzers.document_investigation import (
    investigate_document,
)


# ============================================================
# DOCUMENT ENGINE RESULT
# ============================================================

@dataclass
class DocumentEngineResult:
    """
    Unified result returned by the FraudLens document engine.
    """

    checked: bool
    valid: bool
    file_name: str
    file_type: str
    score: int
    level: str
    confidence: str
    indicators: list[str] = field(
        default_factory=list
    )
    explanations: list[str] = field(
        default_factory=list
    )
    errors: list[str] = field(
        default_factory=list
    )
    metadata: dict[str, Any] = field(
        default_factory=dict
    )
    text: str = ""


# ============================================================
# SAFE HELPERS
# ============================================================

def _safe_string(
    value: Any,
    default: str = "",
) -> str:
    """
    Safely convert a value to a string.
    """

    if value is None:
        return default

    return str(value)


def _unique_strings(
    values: Any,
) -> list[str]:
    """
    Remove duplicate strings while preserving order.
    """

    if not values:
        return []

    if isinstance(values, str):
        values = [values]

    result: list[str] = []
    seen: set[str] = set()

    for value in values:

        if value is None:
            continue

        value = str(value).strip()

        if not value:
            continue

        if value in seen:
            continue

        seen.add(value)
        result.append(value)

    return result


# ============================================================
# MAIN DOCUMENT ENGINE
# ============================================================

def analyze_document_file(
    file_path: str,
) -> DocumentEngineResult:
    """
    Run the complete FraudLens document pipeline.

    Pipeline:

        file
          ↓
        document analyzer
          ↓
        document investigation
          ↓
        unified result
    """

    # ========================================================
    # STEP 1 — DOCUMENT ANALYZER
    # ========================================================

    document_result = analyze_document(
        file_path
    )

    # ========================================================
    # BASIC DOCUMENT INFORMATION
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

    file_name = _safe_string(
        document_result.get(
            "file_name",
            "",
        )
    )

    file_type = _safe_string(
        document_result.get(
            "file_type",
            "",
        )
    )

    text = _safe_string(
        document_result.get(
            "text",
            "",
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

    errors = _unique_strings(
        document_result.get(
            "errors",
            [],
        )
    )

    # ========================================================
    # STEP 2 — INVALID / UNCHECKED DOCUMENT
    # ========================================================

    if not checked or not valid:

        return DocumentEngineResult(
            checked=checked,
            valid=valid,
            file_name=file_name,
            file_type=file_type,
            score=0,
            level="LOW",
            confidence="LOW",
            indicators=[],
            explanations=[],
            errors=errors,
            metadata=metadata,
            text=text,
        )

    # ========================================================
    # STEP 3 — DOCUMENT INVESTIGATION
    # ========================================================

    investigation = investigate_document(
        document_result
    )

    # ========================================================
    # STEP 4 — FINAL RESULT
    # ========================================================

    return DocumentEngineResult(
        checked=checked,
        valid=valid,
        file_name=file_name,
        file_type=file_type,
        score=investigation.score,
        level=investigation.level,
        confidence=investigation.confidence,
        indicators=_unique_strings(
            investigation.indicators
        ),
        explanations=_unique_strings(
            investigation.explanations
        ),
        errors=errors,
        metadata=metadata,
        text=text,
    )

from __future__ import annotations

from typing import Any


# ============================================================
# SUPPORTED TARGET TYPES
# ============================================================

SUPPORTED_TARGET_TYPES = {
    "url",
    "document",
    "malware",
}


# ============================================================
# VALID VALUES
# ============================================================

VALID_LEVELS = {
    "LOW",
    "MEDIUM",
    "HIGH",
}


VALID_CONFIDENCE = {
    "LOW",
    "MEDIUM",
    "HIGH",
}


VALID_MALWARE_STATUSES = {
    "MALICIOUS",
    "SUSPICIOUS",
    "CLEAN",
    "UNKNOWN",
}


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

    try:
        return str(value).strip()

    except Exception:
        return default


def _safe_int(
    value: Any,
    default: int = 0,
) -> int:
    """
    Safely convert a value to an integer.
    """

    if value is None:
        return default

    try:
        return int(value)

    except (TypeError, ValueError):
        return default

    except Exception:
        return default

def _safe_float(
    value: Any,
    default: float = 0.0,
) -> float:
    """
    Safely convert a value to a float.

    Invalid values never raise exceptions.
    """

    if value is None:
        return default

    try:
        return float(value)

    except (TypeError, ValueError):
        return default

    except Exception:
        return default


def _clamp_score(
    score: Any,
) -> int:
    """
    Keep risk scores inside the FraudLens
    0-100 range.
    """

    value = _safe_int(
        score,
        0,
    )

    if value < 0:
        return 0

    if value > 100:
        return 100

    return value


def _unique_strings(
    values: Any,
) -> list[str]:
    """
    Remove duplicate string values while preserving order.

    Hostile or malformed iterables must never escape
    an exception into the investigation pipeline.
    """

    if values is None:
        return []

    if isinstance(
        values,
        str,
    ):
        values = [values]

    try:
        iterator = iter(values)

    except Exception:
        return []

    result: list[str] = []
    seen: set[str] = set()

    while True:

        try:
            value = next(iterator)

        except StopIteration:
            break

        except Exception:
            # A hostile iterator must not crash
            # investigation normalization.
            break

        if value is None:
            continue

        try:
            text = _safe_string(
                value
            )

        except Exception:
            continue

        if not text:
            continue

        if text in seen:
            continue

        seen.add(text)

        result.append(
            text
        )

    return result


def _normalize_level(
    level: Any,
    score: int = 0,
) -> str:
    """
    Normalize a supplied risk level.

    If the supplied value is invalid, derive
    the level from the score.
    """

    normalized = _safe_string(
        level
    ).upper()

    if normalized in VALID_LEVELS:
        return normalized

    if score >= 70:
        return "HIGH"

    if score >= 40:
        return "MEDIUM"

    return "LOW"


def _normalize_confidence(
    confidence: Any,
) -> str:
    """
    Normalize confidence values.
    """

    normalized = _safe_string(
        confidence
    ).upper()

    if normalized in VALID_CONFIDENCE:
        return normalized

    return "LOW"


def _error_result(
    target_type: str | None,
    message: str,
) -> dict[str, Any]:
    """
    Build a safe unified error result.
    """

    return {
        "checked": False,
        "target_type": target_type,
        "score": 0,
        "level": "LOW",
        "confidence": "LOW",
        "indicators": [],
        "explanations": [],
        "errors": [
            _safe_string(
                message,
                "Unknown investigation error.",
            )
        ],
    }


# ============================================================
# RISK SIGNAL EXTRACTION
# ============================================================

def _extract_risk_signals(
    analysis: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """
    Extract indicators and explanations from
    RiskEngine RiskSignal objects or dictionaries.

    RiskEngine returns signals through:

        analysis["signals"]

    A RiskSignal may contain:

        name
        explanation
    """

    indicators: list[str] = []
    explanations: list[str] = []

    signals = analysis.get(
        "signals",
        [],
    )

    if not signals:
        return (
            indicators,
            explanations,
        )

    if isinstance(
        signals,
        dict,
    ):
        signals = [signals]

    try:
        iterator = iter(signals)

    except TypeError:
        return (
            indicators,
            explanations,
        )

    for signal in iterator:

        # ----------------------------------------------------
        # RiskSignal dataclass/object
        # ----------------------------------------------------

        if hasattr(
            signal,
            "name",
        ):

            name = _safe_string(
                getattr(
                    signal,
                    "name",
                    "",
                )
            ).strip()

            explanation = _safe_string(
                getattr(
                    signal,
                    "explanation",
                    "",
                )
            ).strip()

        # ----------------------------------------------------
        # Dictionary representation
        # ----------------------------------------------------

        elif isinstance(
            signal,
            dict,
        ):

            name = _safe_string(
                signal.get(
                    "name",
                    "",
                )
            ).strip()

            explanation = _safe_string(
                signal.get(
                    "explanation",
                    "",
                )
            ).strip()

        else:

            continue

        if name:
            indicators.append(
                name
            )

        if explanation:
            explanations.append(
                explanation
            )

    return (
        _unique_strings(
            indicators
        ),
        _unique_strings(
            explanations
        ),
    )


# ============================================================
# URL RESULT NORMALIZATION
# ============================================================

def _normalize_url_result(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    """
    Normalize URL investigation results into the
    unified FraudLens result structure.

    Supports both:

        1. Complete URL pipeline results containing
           a nested "risk" dictionary.

        2. Direct RiskEngine-style results containing
           score, level, confidence, indicators,
           explanations, and signals at the top level.
    """

    # ========================================================
    # DETERMINE RISK SOURCE
    # ========================================================

    risk = analysis.get(
        "risk"
    )

    if isinstance(
        risk,
        dict,
    ):
        risk_source = risk
    else:
        risk_source = analysis

    # ========================================================
    # SCORE
    # ========================================================

    score = _clamp_score(
        _safe_int(
            risk_source.get(
                "score",
                0,
            )
        )
    )

    # ========================================================
    # RISK SIGNALS
    # ========================================================

    (
        signal_indicators,
        signal_explanations,
    ) = _extract_risk_signals(
        risk_source
    )

    # ========================================================
    # EXISTING INDICATORS
    # ========================================================

    existing_indicators = _unique_strings(
        risk_source.get(
            "indicators",
            [],
        )
    )

    existing_explanations = _unique_strings(
        risk_source.get(
            "explanations",
            [],
        )
    )

    indicators = _unique_strings(
        signal_indicators
        + existing_indicators
    )

    explanations = _unique_strings(
        signal_explanations
        + existing_explanations
    )

    # ========================================================
    # RESULT
    # ========================================================

    result = {
        "checked": True,
        "target_type": "url",
        "score": score,
        "level": _normalize_level(
            risk_source.get(
                "level"
            ),
            score,
        ),
        "confidence": _normalize_confidence(
            risk_source.get(
                "confidence"
            )
        ),
        "indicators": indicators,
        "explanations": explanations,
        "errors": _unique_strings(
            risk_source.get(
                "errors",
                [],
            )
        ),
    }

    # ========================================================
    # PRESERVE COMPLETE PIPELINE INTELLIGENCE
    # ========================================================
    #
    # These fields exist when the full URL pipeline calls
    # investigate(). They must remain available.
    #
    # Direct RiskEngine-style input does not contain them,
    # so empty defaults are used.
    # ========================================================

    result["url"] = (
        analysis.get(
            "url",
            {},
        )
        if isinstance(
            analysis.get(
                "url",
                {},
            ),
            dict,
        )
        else {}
    )

    result["dns"] = (
        analysis.get(
            "dns",
            {},
        )
        if isinstance(
            analysis.get(
                "dns",
                {},
            ),
            dict,
        )
        else {}
    )

    result["rdap"] = (
        analysis.get(
            "rdap",
            {},
        )
        if isinstance(
            analysis.get(
                "rdap",
                {},
            ),
            dict,
        )
        else {}
    )

    result["website"] = (
        analysis.get(
            "website",
            {},
        )
        if isinstance(
            analysis.get(
                "website",
                {},
            ),
            dict,
        )
        else {}
    )

    result["reputation"] = analysis.get(
        "reputation"
    )

    result["impersonation"] = (
        analysis.get(
            "impersonation",
            {},
        )
        if isinstance(
            analysis.get(
                "impersonation",
                {},
            ),
            dict,
        )
        else {}
    )

    # ========================================================
    # PRESERVE RISK OBJECT
    # ========================================================

    if isinstance(
        analysis.get(
            "risk"
        ),
        dict,
    ):
        result["risk"] = analysis["risk"]
    else:
        result["risk"] = {}

    return result


# ============================================================
# DOCUMENT RESULT NORMALIZATION
# ============================================================

def _normalize_document_result(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    """
    Normalize an existing DocumentEngineResult
    dictionary into the unified result structure.
    """

    checked = bool(
        analysis.get(
            "checked",
            False,
        )
    )

    valid = bool(
        analysis.get(
            "valid",
            False,
        )
    )

    # ========================================================
    # NOT CHECKED
    # ========================================================

    if not checked:

        return {
            "checked": False,
            "target_type": "document",
            "score": 0,
            "level": "LOW",
            "confidence": "LOW",
            "indicators": [],
            "explanations": [],
            "errors": _unique_strings(
                analysis.get(
                    "errors",
                    [],
                )
            ),
        }

    # ========================================================
    # INVALID DOCUMENT
    # ========================================================

    if not valid:

        errors = _unique_strings(
            analysis.get(
                "errors",
                [],
            )
        )

        if not errors:

            errors = [
                "The document failed validation."
            ]

        return {
            "checked": False,
            "target_type": "document",
            "score": 0,
            "level": "LOW",
            "confidence": "LOW",
            "indicators": [],
            "explanations": [],
            "errors": errors,
        }

    # ========================================================
    # SCORE
    # ========================================================

    score = _clamp_score(
        _safe_int(
            analysis.get(
                "score",
                0,
            )
        )
    )

    # ========================================================
    # RESULT
    # ========================================================

    result: dict[str, Any] = {
        "checked": True,
        "target_type": "document",
        "score": score,
        "level": _normalize_level(
            analysis.get(
                "level"
            ),
            score,
        ),
        "confidence": _normalize_confidence(
            analysis.get(
                "confidence"
            )
        ),
        "indicators": _unique_strings(
            analysis.get(
                "indicators",
                [],
            )
        ),
        "explanations": _unique_strings(
            analysis.get(
                "explanations",
                [],
            )
        ),
        "errors": _unique_strings(
            analysis.get(
                "errors",
                [],
            )
        ),
    }

    # ========================================================
    # PRESERVE DOCUMENT INFORMATION
    # ========================================================

    file_name = analysis.get(
        "file_name"
    )

    if file_name is not None:

        result["file_name"] = _safe_string(
            file_name
        )

    file_type = analysis.get(
        "file_type"
    )

    if file_type is not None:

        result["file_type"] = _safe_string(
            file_type
        )

    return result


# ============================================================
# MALWARE RESULT NORMALIZATION
# ============================================================

def _normalize_malware_result(
    analysis: dict[str, Any],
) -> dict[str, Any]:
    """
    Normalize an existing Malware Intelligence result
    into the unified FraudLens result structure.

    Malware analysis itself is NOT performed here.

    This function only normalizes the result produced by:

        app.malware.intelligence.investigate_malware_file()
    """

    # ========================================================
    # CHECKED STATE
    # ========================================================

    checked = bool(
        analysis.get(
            "checked",
            False,
        )
    )

    # ========================================================
    # STATUS
    # ========================================================

    status = _safe_string(
        analysis.get(
            "status",
            analysis.get(
                "verdict_status",
                "UNKNOWN",
            ),
        )
    ).upper().strip()

    # Some malware results store the verdict status
    # inside a nested verdict object.
    if status == "UNKNOWN":

        verdict = analysis.get(
            "verdict"
        )

        if isinstance(
            verdict,
            dict,
        ):

            nested_status = _safe_string(
                verdict.get(
                    "status",
                    "UNKNOWN",
                )
            ).upper().strip()

            if nested_status:
                status = nested_status

    if status not in VALID_MALWARE_STATUSES:
        status = "UNKNOWN"

    # ========================================================
    # SCORE
    # ========================================================

    score = _clamp_score(
        _safe_int(
            analysis.get(
                "score",
                0,
            )
        )
    )

    # If the top-level score is missing but the verdict
    # contains one, preserve it.
    if score == 0:

        verdict = analysis.get(
            "verdict"
        )

        if isinstance(
            verdict,
            dict,
        ):

            verdict_score = _safe_int(
                verdict.get(
                    "score",
                    0,
                )
            )

            score = _clamp_score(
                verdict_score
            )

    # ========================================================
    # LEVEL
    #
    # Malware verdicts use status + score.
    # The unified layer still exposes the standard
    # FraudLens LOW/MEDIUM/HIGH level.
    # ========================================================

    supplied_level = analysis.get(
        "level"
    )

    level = _normalize_level(
        supplied_level,
        score,
    )

    # A confirmed malicious malware result should not
    # accidentally appear as LOW simply because an older
    # result did not provide a level.
    if (
        supplied_level is None
        and status == "MALICIOUS"
        and score < 70
    ):
        level = "HIGH"

    # ========================================================
    # CONFIDENCE
    # ========================================================

    confidence = _normalize_confidence(
        analysis.get(
            "confidence",
            analysis.get(
                "reputation_confidence",
                None,
            ),
        )
    )

    # If confidence is absent, try the nested verdict.
    if (
        confidence == "LOW"
        and not analysis.get("confidence")
    ):

        verdict = analysis.get(
            "verdict"
        )

        if isinstance(
            verdict,
            dict,
        ):

            confidence = _normalize_confidence(
                verdict.get(
                    "confidence"
                )
            )

    # ========================================================
    # STATIC INDICATORS
    # ========================================================

    static_indicators = _unique_strings(
        analysis.get(
            "static_indicators",
            analysis.get(
                "indicators",
                [],
            ),
        )
    )

    # ========================================================
    # GENERAL INDICATORS
    # ========================================================

    indicators = _unique_strings(
        analysis.get(
            "indicators",
            [],
        )
    )

    # Static indicators are important malware evidence,
    # therefore include them in the unified indicator set.
    indicators = _unique_strings(
        indicators
        + static_indicators
    )

    # ========================================================
    # SUSPICIOUS STRINGS
    # ========================================================

    suspicious_strings = _unique_strings(
        analysis.get(
            "suspicious_strings",
            [],
        )
    )

    # Suspicious strings are also useful evidence.
    indicators = _unique_strings(
        indicators
        + suspicious_strings
    )

    # ========================================================
    # URL / DOMAIN / IP EVIDENCE
    # ========================================================

    urls = _unique_strings(
        analysis.get(
            "urls",
            [],
        )
    )

    domains = _unique_strings(
        analysis.get(
            "domains",
            [],
        )
    )

    ipv4_addresses = _unique_strings(
        analysis.get(
            "ipv4_addresses",
            [],
        )
    )

    # ========================================================
    # EXPLANATIONS
    # ========================================================

    explanations = _unique_strings(
        analysis.get(
            "explanations",
            [],
        )
    )

    # Malware verdict reasons are useful explanations.
    reasons = _unique_strings(
        analysis.get(
            "reasons",
            [],
        )
    )

    explanations = _unique_strings(
        explanations
        + reasons
    )

    # Also preserve nested verdict reasons.
    verdict = analysis.get(
        "verdict"
    )

    if isinstance(
        verdict,
        dict,
    ):

        verdict_reasons = _unique_strings(
            verdict.get(
                "reasons",
                [],
            )
        )

        explanations = _unique_strings(
            explanations
            + verdict_reasons
        )

    # ========================================================
    # ERRORS
    # ========================================================

    errors = _unique_strings(
        analysis.get(
            "errors",
            [],
        )
    )

    # Preserve legacy singular error field too.
    singular_error = analysis.get(
        "error"
    )

    if singular_error:

        errors = _unique_strings(
            errors
            + [
                _safe_string(
                    singular_error
                )
            ]
        )

    # ========================================================
    # RESULT
    # ========================================================

    result: dict[str, Any] = {
        "checked": checked,

        "target_type": "malware",

        "score": score,

        "level": level,

        "confidence": confidence,

        "indicators": indicators,

        "explanations": explanations,

        "errors": errors,

        # ----------------------------------------------------
        # Malware-specific verdict
        # ----------------------------------------------------

        "status": status,

        # ----------------------------------------------------
        # File identity
        # ----------------------------------------------------

        "filename": _safe_string(
            analysis.get(
                "filename",
                analysis.get(
                    "file_name",
                    "",
                ),
            )
        ),

        "size": _safe_int(
            analysis.get(
                "size",
                0,
            )
        ),

        "md5": _safe_string(
            analysis.get(
                "md5",
                "",
            )
        ),

        "sha1": _safe_string(
            analysis.get(
                "sha1",
                "",
            )
        ),

        "sha256": _safe_string(
            analysis.get(
                "sha256",
                "",
            )
        ),

        # ----------------------------------------------------
        # Malware static intelligence
        # ----------------------------------------------------

        "static_indicators": static_indicators,

        "suspicious_strings": suspicious_strings,

        "urls": urls,

        "domains": domains,

        "ipv4_addresses": ipv4_addresses,

        "file_type": _safe_string(
            analysis.get(
                "file_type",
                "Unknown",
            ),
            "Unknown",
        ),

        "category": _safe_string(
            analysis.get(
                "category",
                "unknown",
            ),
            "unknown",
        ),

        "extension": _safe_string(
            analysis.get(
                "extension",
                "",
            )
        ),

        "entropy": _safe_float(
            analysis.get(
                "entropy",
                0.0,
            ),
            0.0,
        ),

        # ----------------------------------------------------
        # Reputation
        # ----------------------------------------------------

        "reputation_checked": bool(
            analysis.get(
                "reputation_checked",
                False,
            )
        ),

        "reputation_status": _safe_string(
            analysis.get(
                "reputation_status",
                "UNKNOWN",
            ),
            "UNKNOWN",
        ).upper(),

        "reputation_confidence": _normalize_confidence(
            analysis.get(
                "reputation_confidence",
                "LOW",
            )
        ),

        "malicious_count": _safe_int(
            analysis.get(
                "malicious_count",
                0,
            )
        ),

        "suspicious_count": _safe_int(
            analysis.get(
                "suspicious_count",
                0,
            )
        ),

        "harmless_count": _safe_int(
            analysis.get(
                "harmless_count",
                0,
            )
        ),

        "undetected_count": _safe_int(
            analysis.get(
                "undetected_count",
                0,
            )
        ),

        "timeout_count": _safe_int(
            analysis.get(
                "timeout_count",
                0,
            )
        ),

        "detections": _unique_strings(
            analysis.get(
                "detections",
                [],
            )
        ),

        "sources": _unique_strings(
            analysis.get(
                "sources",
                [],
            )
        ),

        # ----------------------------------------------------
        # Static score
        # ----------------------------------------------------

        "static_score": _clamp_score(
            _safe_int(
                analysis.get(
                    "static_score",
                    0,
                )
            )
        ),

        # ----------------------------------------------------
        # Verdict
        # ----------------------------------------------------

        "verdict": analysis.get(
            "verdict"
        ),
    }

    # ========================================================
    # PRESERVE HASHES DICTIONARY
    # ========================================================

    hashes = analysis.get(
        "hashes"
    )

    if isinstance(
        hashes,
        dict,
    ):

        result["hashes"] = {
            "md5": _safe_string(
                hashes.get(
                    "md5",
                    result["md5"],
                )
            ),
            "sha1": _safe_string(
                hashes.get(
                    "sha1",
                    result["sha1"],
                )
            ),
            "sha256": _safe_string(
                hashes.get(
                    "sha256",
                    result["sha256"],
                )
            ),
        }

    else:

        result["hashes"] = {
            "md5": result["md5"],
            "sha1": result["sha1"],
            "sha256": result["sha256"],
        }

    # ========================================================
    # PRESERVE REPUTATION OBJECT
    # ========================================================

    reputation = analysis.get(
        "reputation"
    )

    if reputation is not None:
        result["reputation"] = reputation

    return result


# ============================================================
# MAIN UNIFIED INVESTIGATION
# ============================================================

def investigate(
    *,
    target_type: str,
    analysis: Any,
) -> dict[str, Any]:
    """
    Normalize URL, document, and malware investigations
    into one consistent FraudLens structure.

    This component does NOT perform analysis itself.

    It sits above the existing engines:

        URL engine
             ↓
        unified investigation

        Document engine
             ↓
        unified investigation

        Malware intelligence
             ↓
        unified investigation
    """

    normalized_target_type = _safe_string(
        target_type
    ).lower().strip()

    # ========================================================
    # TARGET TYPE VALIDATION
    # ========================================================

    if normalized_target_type not in (
        SUPPORTED_TARGET_TYPES
    ):

        return _error_result(
            target_type=normalized_target_type,
            message=(
                "Unsupported target type: "
                f"{normalized_target_type or 'empty'}"
            ),
        )

    # ========================================================
    # ANALYSIS TYPE VALIDATION
    # ========================================================

    if not isinstance(
        analysis,
        dict,
    ):

        return _error_result(
            target_type=normalized_target_type,
            message=(
                "Analysis result must be a dictionary."
            ),
        )

    # ========================================================
    # ANALYSIS NORMALIZATION
    # ========================================================
    #
    # Accept dictionaries directly.
    #
    # Also accept dataclass-style / object results and convert
    # them safely before normalization.
    #
    # The unified layer is the final normalization boundary,
    # so it should not unnecessarily reject valid engine-style
    # result objects.
    # ========================================================

    if not isinstance(
        analysis,
        dict,
    ):

        if hasattr(
            analysis,
            "__dict__",
        ):

            try:

                analysis = vars(
                    analysis
                )

            except Exception:

                return _error_result(
                    target_type=normalized_target_type,
                    message=(
                        "Analysis result could not "
                        "be converted into a dictionary."
                    ),
                )

        else:

            return _error_result(
                target_type=normalized_target_type,
                message=(
                    "Analysis result must be a dictionary "
                    "or dataclass-style object."
                ),
            )

    if not isinstance(
        analysis,
        dict,
    ):

        return _error_result(
            target_type=normalized_target_type,
            message=(
                "Analysis result could not be normalized "
                "into a dictionary."
            ),
        )

    # ========================================================
    # URL
    # ========================================================

    if normalized_target_type == "url":

        return _normalize_url_result(
            analysis
        )

    # ========================================================
    # DOCUMENT
    # ========================================================

    if normalized_target_type == "document":

        return _normalize_document_result(
            analysis
        )

    # ========================================================
    # MALWARE
    # ========================================================

    if normalized_target_type == "malware":

        return _normalize_malware_result(
            analysis
        )

    # ========================================================
    # FALLBACK
    # ========================================================

    return _error_result(
        target_type=normalized_target_type,
        message=(
            "Unsupported investigation target type."
        ),
    )

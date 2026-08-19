from __future__ import annotations

from typing import Any


# ============================================================
# FRAUDLENS INVESTIGATION REPORT
# ============================================================

def _safe_string(
    value: Any,
    default: str = "",
) -> str:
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
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(
    value: Any,
    default: float = 0.0,
) -> float:
    try:
        return float(value)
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

        try:
            text = str(value).strip()
        except Exception:
            continue

        if not text:
            continue

        if text in seen:
            continue

        seen.add(text)
        result.append(text)

    return result


# ============================================================
# SCORE SAFETY
# ============================================================

def _clamp_score(
    score: Any,
) -> int:

    value = _safe_int(score)

    if value < 0:
        return 0

    if value > 100:
        return 100

    return value


# ============================================================
# RISK LABEL
# ============================================================

def _risk_label(
    level: Any,
) -> str:

    value = _safe_string(
        level,
        "LOW",
    ).upper()

    if value == "HIGH":
        return "HIGH RISK"

    if value == "MEDIUM":
        return "MEDIUM RISK"

    return "LOW RISK"


# ============================================================
# TARGET LABEL
# ============================================================

def _target_label(
    target_type: Any,
) -> str:

    value = _safe_string(
        target_type,
        "unknown",
    ).lower()

    if value == "url":
        return "URL"

    if value == "document":
        return "DOCUMENT"

    if value == "malware":
        return "MALWARE"

    return value.upper()


# ============================================================
# MALWARE STATUS
# ============================================================

def _malware_status(
    status: Any,
) -> str:
    """
    Normalize the malware verdict status.

    Supported values:

        CLEAN
        SUSPICIOUS
        MALICIOUS
        UNKNOWN
    """

    value = _safe_string(
        status,
        "UNKNOWN",
    ).upper()

    if value in {
        "CLEAN",
        "SUSPICIOUS",
        "MALICIOUS",
        "UNKNOWN",
    }:
        return value

    return "UNKNOWN"


# ============================================================
# REPORT DATA
# ============================================================

def build_report(
    investigation: dict[str, Any],
    target: str = "",
) -> dict[str, Any]:
    """
    Convert the unified FraudLens investigation result
    into a stable report structure.

    This function does not perform investigation.

    It only formats already-produced evidence.
    """

    if not isinstance(
        investigation,
        dict,
    ):
        investigation = {}

    checked = bool(
        investigation.get(
            "checked",
            False,
        )
    )

    target_type = _target_label(
        investigation.get(
            "target_type",
            "unknown",
        )
    )

    score = _clamp_score(
        investigation.get(
            "score",
            0,
        )
    )

    level = _risk_label(
        investigation.get(
            "level",
            "LOW",
        )
    )

    confidence = _safe_string(
        investigation.get(
            "confidence",
            "LOW",
        ),
        "LOW",
    ).upper()

    indicators = _unique_strings(
        investigation.get(
            "indicators",
            [],
        )
    )

    explanations = _unique_strings(
        investigation.get(
            "explanations",
            [],
        )
    )

    errors = _unique_strings(
        investigation.get(
            "errors",
            [],
        )
    )

    clean_target = _safe_string(
        target,
        "",
    )

    report: dict[str, Any] = {
        "checked": checked,
        "target": clean_target,
        "target_type": target_type,
        "score": score,
        "level": level,
        "confidence": confidence,
        "indicators": indicators,
        "explanations": explanations,
        "errors": errors,
    }

    # ========================================================
    # MALWARE REPORT DATA
    # ========================================================

    if target_type == "MALWARE":

        report.update(
            {
                "status": _malware_status(
                    investigation.get(
                        "status",
                        "UNKNOWN",
                    )
                ),

                "filename": _safe_string(
                    investigation.get(
                        "filename",
                        "",
                    )
                ),

                "size": _safe_int(
                    investigation.get(
                        "size",
                        0,
                    )
                ),

                "md5": _safe_string(
                    investigation.get(
                        "md5",
                        "",
                    )
                ),

                "sha1": _safe_string(
                    investigation.get(
                        "sha1",
                        "",
                    )
                ),

                "sha256": _safe_string(
                    investigation.get(
                        "sha256",
                        "",
                    )
                ),

                "file_type": _safe_string(
                    investigation.get(
                        "file_type",
                        "Unknown",
                    ),
                    "Unknown",
                ),

                "category": _safe_string(
                    investigation.get(
                        "category",
                        "unknown",
                    ),
                    "unknown",
                ),

                "extension": _safe_string(
                    investigation.get(
                        "extension",
                        "",
                    )
                ),

                "entropy": _safe_float(
                    investigation.get(
                        "entropy",
                        0.0,
                    )
                ),

                "static_indicators": _unique_strings(
                    investigation.get(
                        "static_indicators",
                        [],
                    )
                ),

                "suspicious_strings": _unique_strings(
                    investigation.get(
                        "suspicious_strings",
                        [],
                    )
                ),

                "urls": _unique_strings(
                    investigation.get(
                        "urls",
                        [],
                    )
                ),

                "domains": _unique_strings(
                    investigation.get(
                        "domains",
                        [],
                    )
                ),

                "ipv4_addresses": _unique_strings(
                    investigation.get(
                        "ipv4_addresses",
                        [],
                    )
                ),

                "reputation_checked": bool(
                    investigation.get(
                        "reputation_checked",
                        False,
                    )
                ),

                "malicious_count": _safe_int(
                    investigation.get(
                        "malicious_count",
                        0,
                    )
                ),

                "suspicious_count": _safe_int(
                    investigation.get(
                        "suspicious_count",
                        0,
                    )
                ),

                "harmless_count": _safe_int(
                    investigation.get(
                        "harmless_count",
                        0,
                    )
                ),

                "undetected_count": _safe_int(
                    investigation.get(
                        "undetected_count",
                        0,
                    )
                ),

                "timeout_count": _safe_int(
                    investigation.get(
                        "timeout_count",
                        0,
                    )
                ),

                "detections": _unique_strings(
                    investigation.get(
                        "detections",
                        [],
                    )
                ),

                "sources": _unique_strings(
                    investigation.get(
                        "sources",
                        [],
                    )
                ),
            }
        )

    return report


# ============================================================
# TEXT REPORT
# ============================================================

def render_text_report(
    report: dict[str, Any],
) -> str:
    """
    Render a human-readable FraudLens report.

    This is intentionally independent from Telegram,
    Discord, HTML, or any other transport.
    """

    if not isinstance(
        report,
        dict,
    ):
        report = {}

    target = _safe_string(
        report.get(
            "target",
            "",
        ),
        "Unknown",
    )

    target_type = _safe_string(
        report.get(
            "target_type",
            "UNKNOWN",
        ),
        "UNKNOWN",
    )

    score = _clamp_score(
        report.get(
            "score",
            0,
        )
    )

    level = _safe_string(
        report.get(
            "level",
            "LOW RISK",
        ),
        "LOW RISK",
    )

    confidence = _safe_string(
        report.get(
            "confidence",
            "LOW",
        ),
        "LOW",
    )

    checked = bool(
        report.get(
            "checked",
            False,
        )
    )

    indicators = _unique_strings(
        report.get(
            "indicators",
            [],
        )
    )

    explanations = _unique_strings(
        report.get(
            "explanations",
            [],
        )
    )

    errors = _unique_strings(
        report.get(
            "errors",
            [],
        )
    )

    lines: list[str] = []

    lines.append(
        "FraudLens Investigation"
    )

    lines.append(
        "=" * 60
    )

    lines.append(
        f"Target: {target}"
    )

    lines.append(
        f"Type: {target_type}"
    )

    lines.append("")

    lines.append(
        f"Risk: {level}"
    )

    lines.append(
        f"Score: {score}/100"
    )

    lines.append(
        f"Confidence: {confidence}"
    )

    lines.append(
        f"Checked: {'Yes' if checked else 'No'}"
    )

    # ========================================================
    # MALWARE SUMMARY
    # ========================================================

    if target_type == "MALWARE":

        status = _malware_status(
            report.get(
                "status",
                "UNKNOWN",
            )
        )

        lines.append("")

        lines.append(
            "MALWARE VERDICT"
        )

        lines.append(
            "-" * 60
        )

        lines.append(
            f"Status: {status}"
        )

        # ----------------------------------------------------
        # FILE INTELLIGENCE
        # ----------------------------------------------------

        lines.append("")

        lines.append(
            "FILE INTELLIGENCE"
        )

        lines.append(
            "-" * 60
        )

        filename = _safe_string(
            report.get(
                "filename",
                "",
            )
        )

        if filename:
            lines.append(
                f"Filename: {filename}"
            )

        size = _safe_int(
            report.get(
                "size",
                0,
            )
        )

        if size:
            lines.append(
                f"Size: {size} bytes"
            )

        file_type = _safe_string(
            report.get(
                "file_type",
                "Unknown",
            ),
            "Unknown",
        )

        lines.append(
            f"File Type: {file_type}"
        )

        category = _safe_string(
            report.get(
                "category",
                "unknown",
            ),
            "unknown",
        )

        lines.append(
            f"Category: {category}"
        )

        extension = _safe_string(
            report.get(
                "extension",
                "",
            )
        )

        if extension:
            lines.append(
                f"Extension: {extension}"
            )

        entropy = _safe_float(
            report.get(
                "entropy",
                0.0,
            )
        )

        lines.append(
            f"Entropy: {entropy:.4f}"
        )

        # ----------------------------------------------------
        # HASHES
        # ----------------------------------------------------

        hashes = [
            (
                "MD5",
                report.get(
                    "md5",
                    "",
                ),
            ),
            (
                "SHA-1",
                report.get(
                    "sha1",
                    "",
                ),
            ),
            (
                "SHA-256",
                report.get(
                    "sha256",
                    "",
                ),
            ),
        ]

        if any(
            _safe_string(value)
            for _, value in hashes
        ):

            lines.append("")

            lines.append(
                "FILE HASHES"
            )

            lines.append(
                "-" * 60
            )

            for label, value in hashes:

                text = _safe_string(
                    value
                )

                if text:
                    lines.append(
                        f"{label}: {text}"
                    )

        # ----------------------------------------------------
        # STATIC INTELLIGENCE
        # ----------------------------------------------------

        static_indicators = _unique_strings(
            report.get(
                "static_indicators",
                [],
            )
        )

        suspicious_strings = _unique_strings(
            report.get(
                "suspicious_strings",
                [],
            )
        )

        urls = _unique_strings(
            report.get(
                "urls",
                [],
            )
        )

        domains = _unique_strings(
            report.get(
                "domains",
                [],
            )
        )

        ipv4_addresses = _unique_strings(
            report.get(
                "ipv4_addresses",
                [],
            )
        )

        if (
            static_indicators
            or suspicious_strings
            or urls
            or domains
            or ipv4_addresses
        ):

            lines.append("")

            lines.append(
                "STATIC INTELLIGENCE"
            )

            lines.append(
                "-" * 60
            )

            if static_indicators:

                lines.append(
                    "Indicators:"
                )

                for indicator in static_indicators:

                    lines.append(
                        f"• {indicator}"
                    )

            if suspicious_strings:

                lines.append("")

                lines.append(
                    "Suspicious Strings:"
                )

                for value in suspicious_strings:

                    lines.append(
                        f"• {value}"
                    )

            if urls:

                lines.append("")

                lines.append(
                    "Embedded URLs:"
                )

                for value in urls:

                    lines.append(
                        f"• {value}"
                    )

            if domains:

                lines.append("")

                lines.append(
                    "Embedded Domains:"
                )

                for value in domains:

                    lines.append(
                        f"• {value}"
                    )

            if ipv4_addresses:

                lines.append("")

                lines.append(
                    "Embedded IPv4 Addresses:"
                )

                for value in ipv4_addresses:

                    lines.append(
                        f"• {value}"
                    )

        # ----------------------------------------------------
        # REPUTATION
        # ----------------------------------------------------

        reputation_checked = bool(
            report.get(
                "reputation_checked",
                False,
            )
        )

        malicious_count = _safe_int(
            report.get(
                "malicious_count",
                0,
            )
        )

        suspicious_count = _safe_int(
            report.get(
                "suspicious_count",
                0,
            )
        )

        harmless_count = _safe_int(
            report.get(
                "harmless_count",
                0,
            )
        )

        undetected_count = _safe_int(
            report.get(
                "undetected_count",
                0,
            )
        )

        timeout_count = _safe_int(
            report.get(
                "timeout_count",
                0,
            )
        )

        detections = _unique_strings(
            report.get(
                "detections",
                [],
            )
        )

        sources = _unique_strings(
            report.get(
                "sources",
                [],
            )
        )

        if (
            reputation_checked
            or malicious_count
            or suspicious_count
            or harmless_count
            or undetected_count
            or timeout_count
            or detections
            or sources
        ):

            lines.append("")

            lines.append(
                "REPUTATION"
            )

            lines.append(
                "-" * 60
            )

            lines.append(
                "Reputation Checked: "
                f"{'Yes' if reputation_checked else 'No'}"
            )

            lines.append(
                f"Malicious Detections: "
                f"{malicious_count}"
            )

            lines.append(
                f"Suspicious Detections: "
                f"{suspicious_count}"
            )

            lines.append(
                f"Harmless: "
                f"{harmless_count}"
            )

            lines.append(
                f"Undetected: "
                f"{undetected_count}"
            )

            lines.append(
                f"Timeout: "
                f"{timeout_count}"
            )

            if sources:

                lines.append("")

                lines.append(
                    "Sources:"
                )

                for source in sources:

                    lines.append(
                        f"• {source}"
                    )

            if detections:

                lines.append("")

                lines.append(
                    "Detections:"
                )

                for detection in detections:

                    lines.append(
                        f"• {detection}"
                    )

    # ========================================================
    # STANDARD INDICATORS
    # ========================================================

    if indicators:

        lines.append("")
        lines.append(
            "RISK INDICATORS"
        )
        lines.append(
            "-" * 60
        )

        for indicator in indicators:

            lines.append(
                f"• {indicator}"
            )

    # ========================================================
    # EXPLANATIONS
    # ========================================================

    if explanations:

        lines.append("")
        lines.append(
            "WHY"
        )
        lines.append(
            "-" * 60
        )

        for explanation in explanations:

            lines.append(
                f"• {explanation}"
            )

    # ========================================================
    # ERRORS
    # ========================================================

    if errors:

        lines.append("")
        lines.append(
            "ANALYZER STATUS"
        )
        lines.append(
            "-" * 60
        )

        for error in errors:

            lines.append(
                f"• {error}"
            )

    # ========================================================
    # DISCLAIMER
    # ========================================================

    lines.append("")
    lines.append(
        "-" * 60
    )

    lines.append(
        "FraudLens provides a preliminary automated "
        "assessment based on available evidence."
    )

    lines.append(
        "A risk score is not proof that a target is "
        "fraudulent or safe."
    )

    return "\n".join(lines)


# ============================================================
# COMPLETE REPORT
# ============================================================

def generate_report(
    investigation: dict[str, Any],
    target: str = "",
) -> str:
    """
    Convenience function.

    Takes a unified investigation result and
    returns the final human-readable report.
    """

    report = build_report(
        investigation,
        target=target,
    )

    return render_text_report(
        report
    )

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


# ============================================================
# RISK SIGNAL
# ============================================================

@dataclass
class RiskSignal:
    """
    A single explainable FraudLens risk signal.
    """

    name: str
    points: int
    explanation: str


# ============================================================
# RISK RESULT
# ============================================================

@dataclass
class RiskResult:
    """
    Final FraudLens risk assessment.
    """

    score: int
    level: str
    confidence: str
    signals: list[RiskSignal] = field(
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

    except (
        TypeError,
        ValueError,
    ):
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

        value = str(value).strip()

        if not value:
            continue

        if value in seen:
            continue

        seen.add(value)
        result.append(value)

    return result


def _add_signal(
    signals: list[RiskSignal],
    name: str,
    points: int,
    explanation: str,
) -> None:

    points = _safe_int(points)

    if points <= 0:
        return

    signals.append(
        RiskSignal(
            name=name,
            points=points,
            explanation=explanation,
        )
    )


def _domain_age_days(
    created: str | None,
) -> int | None:

    if not created:
        return None

    try:

        created_dt = datetime.fromisoformat(
            str(created).replace(
                "Z",
                "+00:00",
            )
        )

        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(
                tzinfo=timezone.utc
            )

        now = datetime.now(
            timezone.utc
        )

        return max(
            (now - created_dt).days,
            0,
        )

    except (
        ValueError,
        TypeError,
    ):

        return None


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
    url_result: dict,
    dns_result: dict,
    rdap_result: dict,
    website_result: dict,
    reputation_result: Any,
    impersonation_result: dict,
) -> str:
    """
    Confidence represents how much independent evidence
    FraudLens successfully collected.

    Confidence is independent from the risk score.
    """

    evidence = 0

    # --------------------------------------------------------
    # URL
    # --------------------------------------------------------

    if url_result.get(
        "valid",
        False,
    ):
        evidence += 1

    # --------------------------------------------------------
    # DNS
    # --------------------------------------------------------

    dns_records_found = any(
        dns_result.get(
            record_type
        )
        for record_type in (
            "a",
            "aaaa",
            "mx",
            "ns",
            "txt",
        )
    )

    if dns_records_found:
        evidence += 1

    # --------------------------------------------------------
    # RDAP
    # --------------------------------------------------------

    if rdap_result.get(
        "found",
        False,
    ):
        evidence += 1

    # --------------------------------------------------------
    # WEBSITE
    # --------------------------------------------------------

    if website_result.get(
        "reachable",
        False,
    ):
        evidence += 2

    # --------------------------------------------------------
    # IMPERSONATION
    # --------------------------------------------------------

    if impersonation_result.get(
        "checked",
        False,
    ):
        evidence += 1

    # --------------------------------------------------------
    # REPUTATION
    # --------------------------------------------------------

    reputation_checked = bool(
        getattr(
            reputation_result,
            "checked",
            False,
        )
    )

    if reputation_checked:

        evidence += 1

        sources = _unique_strings(
            getattr(
                reputation_result,
                "sources",
                [],
            )
        )

        external_provider = False

        for source in sources:

            source_lower = source.lower()

            local_provider = (
                "local" in source_lower
                or "test" in source_lower
                or "fraudlens" in source_lower
            )

            if not local_provider:

                external_provider = True
                break

        if external_provider:
            evidence += 1

    # --------------------------------------------------------
    # FINAL CONFIDENCE
    # --------------------------------------------------------

    if evidence >= 6:
        return "HIGH"

    if evidence >= 3:
        return "MEDIUM"

    return "LOW"


# ============================================================
# MAIN RISK ENGINE
# ============================================================

def calculate_risk(
    *,
    url_result: dict,
    dns_result: dict,
    rdap_result: dict,
    website_result: dict,
    reputation_result: Any,
    impersonation_result: dict,
) -> RiskResult:
    """
    Convert collected analyzer evidence into a
    0-100 FraudLens risk score.

    Evidence is evaluated independently.
    """

    signals: list[RiskSignal] = []

    # ========================================================
    # 1. URL STRUCTURE
    # ========================================================

    url_indicators = _unique_strings(
        url_result.get(
            "indicators",
            [],
        )
    )

    # --------------------------------------------------------
    # HTTPS
    # --------------------------------------------------------

    if (
        url_result.get("valid")
        and not url_result.get(
            "uses_https",
            False,
        )
    ):

        _add_signal(
            signals,
            "No HTTPS",
            10,
            (
                "The target URL does not use HTTPS. "
                "This is a weak risk signal because "
                "legitimate websites can still use HTTP."
            ),
        )

    # --------------------------------------------------------
    # IP ADDRESS
    # --------------------------------------------------------

    if url_result.get(
        "is_ip_address",
        False,
    ):

        _add_signal(
            signals,
            "IP-based URL",
            20,
            (
                "The target uses an IP address "
                "instead of a conventional domain."
            ),
        )

    # --------------------------------------------------------
    # DECEPTIVE LANGUAGE
    # --------------------------------------------------------

    deceptive_indicators = [
        indicator
        for indicator in url_indicators
        if "deceptive url language"
        in indicator.lower()
    ]

    if deceptive_indicators:

        _add_signal(
            signals,
            "Deceptive URL language",
            10,
            deceptive_indicators[0],
        )

    # --------------------------------------------------------
    # DEEP SUBDOMAIN
    # --------------------------------------------------------

    deep_subdomain_indicators = [
        indicator
        for indicator in url_indicators
        if "deep subdomain"
        in indicator.lower()
    ]

    if deep_subdomain_indicators:

        _add_signal(
            signals,
            "Deep subdomain structure",
            5,
            deep_subdomain_indicators[0],
        )

    # --------------------------------------------------------
    # EMBEDDED CREDENTIALS
    # --------------------------------------------------------

    credential_indicators = [
        indicator
        for indicator in url_indicators
        if (
            "embedded username"
            in indicator.lower()
            or
            "embedded username or password"
            in indicator.lower()
        )
    ]

    if credential_indicators:

        _add_signal(
            signals,
            "Credentials in URL",
            15,
            credential_indicators[0],
        )

    # --------------------------------------------------------
    # PUNYCODE
    # --------------------------------------------------------

    punycode_indicators = [
        indicator
        for indicator in url_indicators
        if "punycode"
        in indicator.lower()
    ]

    if punycode_indicators:

        _add_signal(
            signals,
            "Punycode domain",
            10,
            punycode_indicators[0],
        )

    # --------------------------------------------------------
    # LONG URL
    # --------------------------------------------------------

    long_url_indicators = [
        indicator
        for indicator in url_indicators
        if "long url"
        in indicator.lower()
    ]

    if long_url_indicators:

        _add_signal(
            signals,
            "Unusually long URL",
            5,
            long_url_indicators[0],
        )

    # --------------------------------------------------------
    # MANY PARAMETERS
    # --------------------------------------------------------

    parameter_indicators = [
        indicator
        for indicator in url_indicators
        if (
            "large number of parameters"
            in indicator.lower()
        )
    ]

    if parameter_indicators:

        _add_signal(
            signals,
            "Many URL parameters",
            5,
            parameter_indicators[0],
        )

    # ========================================================
    # 2. BRAND IMPERSONATION
    # ========================================================

    impersonation_checked = bool(
        impersonation_result.get(
            "checked",
            False,
        )
    )

    impersonation_suspicious = bool(
        impersonation_result.get(
            "suspicious",
            False,
        )
    )

    impersonation_score = _safe_int(
        impersonation_result.get(
            "score",
            0,
        )
    )

    impersonation_brand = (
        impersonation_result.get(
            "brand"
        )
        or "a known brand"
    )

    impersonation_indicators = _unique_strings(
        impersonation_result.get(
            "indicators",
            [],
        )
    )

    if (
        impersonation_checked
        and impersonation_suspicious
    ):

        indicator_text = " ".join(
            impersonation_indicators
        ).lower()

        has_lookalike = (
            "lookalike characters"
            in indicator_text
        )

        has_subdomain = (
            "brand appears in a subdomain"
            in indicator_text
        )

        has_suspicious_terms = (
            "suspicious action terms"
            in indicator_text
        )

        has_userinfo = (
            "user-information"
            in indicator_text
        )

        if has_lookalike:

            _add_signal(
                signals,
                "Possible brand impersonation",
                40,
                (
                    f"The domain uses lookalike "
                    f"characters to resemble "
                    f"{impersonation_brand}. "
                    f"This is a strong phishing indicator."
                ),
            )

        elif has_subdomain:

            _add_signal(
                signals,
                "Possible brand impersonation",
                35,
                (
                    f"The domain places "
                    f"{impersonation_brand} in a "
                    f"subdomain outside the official "
                    f"brand domain."
                ),
            )

        elif has_suspicious_terms:

            _add_signal(
                signals,
                "Possible brand impersonation",
                30,
                (
                    f"The domain combines the known "
                    f"brand {impersonation_brand} with "
                    f"suspicious action or security wording."
                ),
            )

        elif has_userinfo:

            _add_signal(
                signals,
                "Brand deception in URL",
                35,
                (
                    f"The URL appears to place the "
                    f"brand {impersonation_brand} in "
                    f"user-information before the actual "
                    f"destination domain."
                ),
            )

        else:

            fallback_points = min(
                max(
                    impersonation_score,
                    15,
                ),
                35,
            )

            _add_signal(
                signals,
                "Possible brand impersonation",
                fallback_points,
                (
                    f"The domain contains characteristics "
                    f"associated with impersonating "
                    f"{impersonation_brand}."
                ),
            )

    # ========================================================
    # 3. WEBSITE INTELLIGENCE
    # ========================================================

    website_reachable = bool(
        website_result.get(
            "reachable",
            False,
        )
    )

    password_fields = _safe_int(
        website_result.get(
            "password_fields",
            0,
        )
    )

    payment_keywords = _unique_strings(
        website_result.get(
            "payment_keywords",
            [],
        )
    )

    redirects = _safe_int(
        website_result.get(
            "redirect_count",
            0,
        )
    )

    # --------------------------------------------------------
    # PASSWORD + IMPERSONATION
    # --------------------------------------------------------

    if (
        website_reachable
        and password_fields > 0
        and impersonation_suspicious
    ):

        _add_signal(
            signals,
            "Credential collection on suspicious domain",
            15,
            (
                "The website contains password fields "
                "while the domain also shows brand "
                "impersonation characteristics."
            ),
        )

    # --------------------------------------------------------
    # PAYMENT + IMPERSONATION
    # --------------------------------------------------------

    if (
        website_reachable
        and payment_keywords
        and impersonation_suspicious
    ):

        _add_signal(
            signals,
            "Payment content on suspicious domain",
            15,
            (
                "The website contains payment-related "
                "content while the domain shows "
                "brand impersonation characteristics."
            ),
        )

    # --------------------------------------------------------
    # REDIRECTS
    # --------------------------------------------------------

    if (
        website_reachable
        and redirects >= 3
    ):

        _add_signal(
            signals,
            "Multiple redirects",
            5,
            (
                f"The request followed "
                f"{redirects} redirects."
            ),
        )

    # ========================================================
    # 4. DOMAIN AGE
    # ========================================================

    if rdap_result.get(
        "found",
        False,
    ):

        age_days = _domain_age_days(
            rdap_result.get(
                "created"
            )
        )

        if age_days is not None:

            if age_days < 30:

                _add_signal(
                    signals,
                    "Very new domain",
                    20,
                    (
                        f"The domain appears to be "
                        f"only {age_days} days old."
                    ),
                )

            elif age_days < 90:

                _add_signal(
                    signals,
                    "Recently registered domain",
                    12,
                    (
                        "The domain appears to be "
                        "less than 90 days old."
                    ),
                )

            elif age_days < 365:

                _add_signal(
                    signals,
                    "Young domain",
                    5,
                    (
                        "The domain appears to be "
                        "less than one year old."
                    ),
                )

    # ========================================================
    # 5. REPUTATION INTELLIGENCE
    # ========================================================

    reputation_checked = bool(
        getattr(
            reputation_result,
            "checked",
            False,
        )
    )

    reputation_malicious = bool(
        getattr(
            reputation_result,
            "malicious",
            False,
        )
    )

    reputation_suspicious = bool(
        getattr(
            reputation_result,
            "suspicious",
            False,
        )
    )

    reputation_confidence = str(
        getattr(
            reputation_result,
            "confidence",
            "LOW",
        )
        or "LOW"
    ).upper()

    reputation_malicious_count = _safe_int(
        getattr(
            reputation_result,
            "malicious_count",
            0,
        )
    )

    reputation_suspicious_count = _safe_int(
        getattr(
            reputation_result,
            "suspicious_count",
            0,
        )
    )

    reputation_detections = _unique_strings(
        getattr(
            reputation_result,
            "detections",
            [],
        )
    )

    if reputation_checked:

        detection_count = len(
            reputation_detections
        )

        # ====================================================
        # EXPLICIT MALICIOUS COUNT
        #
        # 0 engines -> +0
        # 1 engine  -> +0
        # 2-4       -> +25
        # 5+        -> +50
        #
        # A single external reputation detection is not
        # strong enough to increase the risk score.
        # ====================================================

        if reputation_malicious_count > 0:

            if reputation_malicious_count == 1:

                # ------------------------------------------------
                # SINGLE ENGINE:
                #
                # Intentionally no score.
                #
                # This prevents one false-positive reputation
                # engine from increasing the target's risk.
                # ------------------------------------------------

                pass

            elif reputation_malicious_count < 5:

                _add_signal(
                    signals,
                    "Reputation detection",
                    25,
                    (
                        f"Multiple reputation engines "
                        f"reported malicious activity "
                        f"({reputation_malicious_count} "
                        f"malicious detections)."
                    ),
                )

            else:

                _add_signal(
                    signals,
                    "Reputation detection",
                    50,
                    (
                        f"Multiple reputation engines "
                        f"reported the target as malicious "
                        f"or phishing "
                        f"({reputation_malicious_count} "
                        f"malicious detections)."
                    ),
                )

        # ====================================================
        # MALICIOUS BOOLEAN WITHOUT COUNT
        #
        # malicious=True with count=0 means the provider
        # supplied a malicious verdict but no explicit engine
        # count.
        #
        # LOW + detection -> no score
        # MEDIUM + detection -> +25
        # HIGH + detection -> +40
        #
        # This is deliberately separate from the explicit
        # count logic above.
        # ====================================================

        elif reputation_malicious:

            if (
                reputation_confidence == "HIGH"
                and detection_count >= 1
            ):

                _add_signal(
                    signals,
                    "Reputation detection",
                    40,
                    (
                        "A high-confidence reputation "
                        "provider reported malicious or "
                        "phishing activity, but did not "
                        "provide an explicit engine count."
                    ),
                )

            elif (
                reputation_confidence == "MEDIUM"
                and detection_count >= 1
            ):

                _add_signal(
                    signals,
                    "Reputation detection",
                    25,
                    (
                        "A medium-confidence reputation "
                        "provider reported malicious or "
                        "phishing activity, but did not "
                        "provide an explicit engine count."
                    ),
                )

            else:

                pass

        # ====================================================
        # EXPLICIT SUSPICIOUS COUNT
        #
        # 1-2 -> +5
        # 3+  -> +15
        # ====================================================

        elif reputation_suspicious_count > 0:

            if reputation_suspicious_count >= 3:

                _add_signal(
                    signals,
                    "Suspicious reputation",
                    15,
                    (
                        f"Multiple reputation engines "
                        f"reported suspicious activity "
                        f"({reputation_suspicious_count} "
                        f"suspicious detections)."
                    ),
                )

            else:

                _add_signal(
                    signals,
                    "Suspicious reputation",
                    5,
                    (
                        f"Reputation intelligence returned "
                        f"{reputation_suspicious_count} "
                        f"suspicious detection(s)."
                    ),
                )

        # ====================================================
        # SUSPICIOUS BOOLEAN WITHOUT COUNT
        #
        # Do not invent a count.
        # ====================================================

        elif reputation_suspicious:

            pass

        # ====================================================
        # DETECTION FALLBACK
        #
        # Used when raw detection strings exist but explicit
        # malicious/suspicious counts do not.
        #
        # 3+ detections -> +15
        # ====================================================

        elif (
            detection_count >= 3
            and reputation_malicious_count == 0
            and reputation_suspicious_count == 0
        ):

            _add_signal(
                signals,
                "Multiple reputation detections",
                15,
                (
                    f"{detection_count} reputation "
                    f"detections were returned, but the "
                    f"provider did not supply explicit "
                    f"malicious or suspicious counts."
                ),
            )

    # ========================================================
    # 6. DNS INTELLIGENCE
    # ========================================================

    dns_errors = _unique_strings(
        dns_result.get(
            "errors",
            [],
        )
    )

    dns_records_found = any(
        dns_result.get(
            record_type
        )
        for record_type in (
            "a",
            "aaaa",
            "mx",
            "ns",
            "txt",
        )
    )

    dns_nxdomain = any(
        "does not exist"
        in error.lower()
        for error in dns_errors
    )

    if (
        dns_nxdomain
        and not dns_records_found
    ):

        _add_signal(
            signals,
            "Domain does not resolve",
            15,
            (
                "DNS intelligence indicates that "
                "the domain does not currently resolve."
            ),
        )

    # ========================================================
    # 7. SIGNAL DEDUPLICATION
    # ========================================================

    strongest_signals: dict[
        str,
        RiskSignal,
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

    # ========================================================
    # 8. FINAL SCORE
    # ========================================================

    score = sum(
        signal.points
        for signal in signals
    )

    score = min(
        max(
            score,
            0,
        ),
        100,
    )

    # ========================================================
    # 9. RISK LEVEL
    # ========================================================

    level = _risk_level(
        score
    )

    # ========================================================
    # 10. CONFIDENCE
    # ========================================================

    confidence = _calculate_confidence(
        url_result=url_result,
        dns_result=dns_result,
        rdap_result=rdap_result,
        website_result=website_result,
        reputation_result=reputation_result,
        impersonation_result=impersonation_result,
    )

    # ========================================================
    # 11. RESULT
    # ========================================================

    return RiskResult(
        score=score,
        level=level,
        confidence=confidence,
        signals=signals,
    )

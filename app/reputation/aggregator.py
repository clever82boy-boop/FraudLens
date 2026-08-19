from __future__ import annotations

from app.reputation.base import (
    ReputationProvider,
    ReputationResult,
)


class ReputationAggregator(ReputationProvider):
    """
    Combines multiple reputation providers into one
    normalized ReputationResult.

    Important design rules:

    1. Malicious and suspicious are separate verdicts.
    2. A malicious provider result is NOT automatically
       converted into a suspicious result.
    3. Provider detection counts are preserved.
    4. Conflicting provider verdicts reduce reputation
       confidence.
    5. The risk engine remains responsible for assigning
       FraudLens risk points.
    """

    name = "Reputation Aggregator"

    # ========================================================
    # INITIALIZATION
    # ========================================================

    def __init__(
        self,
        providers: list[ReputationProvider],
    ) -> None:

        self.providers = providers

    # ========================================================
    # SAFE INTEGER
    # ========================================================

    @staticmethod
    def _safe_int(
        value: object,
    ) -> int:

        try:
            return max(
                int(value or 0),
                0,
            )

        except (
            TypeError,
            ValueError,
        ):
            return 0

    # ========================================================
    # UNIQUE STRINGS
    # ========================================================

    @staticmethod
    def _unique_strings(
        values: object,
    ) -> list[str]:

        if not values:
            return []

        if isinstance(
            values,
            str,
        ):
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

    # ========================================================
    # CONFIDENCE RANKING
    # ========================================================

    @staticmethod
    def _confidence_rank(
        confidence: object,
    ) -> int:

        value = str(
            confidence or "LOW"
        ).strip().upper()

        if value == "HIGH":
            return 3

        if value == "MEDIUM":
            return 2

        return 1

    # ========================================================
    # CONFIDENCE NAME
    # ========================================================

    @staticmethod
    def _confidence_name(
        rank: int,
    ) -> str:

        if rank >= 3:
            return "HIGH"

        if rank == 2:
            return "MEDIUM"

        return "LOW"

    # ========================================================
    # MERGE RESULTS
    # ========================================================

    @classmethod
    def _merge_results(
        cls,
        results: list[ReputationResult],
    ) -> ReputationResult:
        """
        Merge provider results into one normalized result.

        Example:

            Local:
                clean / HIGH

            VirusTotal:
                malicious / LOW
                1 detection

        Result:

            malicious = True
            suspicious = False
            confidence = LOW

        A single malicious engine does not automatically
        become a FraudLens risk signal. The risk engine
        decides how much weight the evidence deserves.
        """

        # ====================================================
        # NO RESULTS
        # ====================================================

        if not results:

            return ReputationResult(
                checked=False,
                malicious=False,
                suspicious=False,
                confidence="LOW",
                sources=[],
                detections=[],
                errors=[
                    "No reputation providers returned a result."
                ],
                malicious_count=0,
                suspicious_count=0,
                harmless_count=0,
                undetected_count=0,
                timeout_count=0,
            )

        # ====================================================
        # ONLY CHECKED PROVIDERS
        # ====================================================

        checked_results = [
            result
            for result in results
            if bool(
                getattr(
                    result,
                    "checked",
                    False,
                )
            )
        ]

        # ====================================================
        # SOURCES
        # ====================================================

        sources: list[str] = []

        for result in results:

            for source in getattr(
                result,
                "sources",
                [],
            ):

                source_text = str(
                    source
                ).strip()

                if not source_text:
                    continue

                if source_text not in sources:
                    sources.append(
                        source_text
                    )

        # ====================================================
        # DETECTIONS
        # ====================================================

        detections: list[str] = []

        for result in results:

            for detection in getattr(
                result,
                "detections",
                [],
            ):

                detection_text = str(
                    detection
                ).strip()

                if not detection_text:
                    continue

                if detection_text not in detections:

                    detections.append(
                        detection_text
                    )

        # ====================================================
        # ERRORS
        # ====================================================

        errors: list[str] = []

        for result in results:

            for error in getattr(
                result,
                "errors",
                [],
            ):

                error_text = str(
                    error
                ).strip()

                if not error_text:
                    continue

                if error_text not in errors:

                    errors.append(
                        error_text
                    )

        # ====================================================
        # PROVIDER VERDICTS
        # ====================================================

        malicious_results = [
            result
            for result in checked_results
            if bool(
                getattr(
                    result,
                    "malicious",
                    False,
                )
            )
        ]

        suspicious_results = [
            result
            for result in checked_results
            if bool(
                getattr(
                    result,
                    "suspicious",
                    False,
                )
            )
        ]

        clean_results = [
            result
            for result in checked_results
            if (
                not bool(
                    getattr(
                        result,
                        "malicious",
                        False,
                    )
                )
                and
                not bool(
                    getattr(
                        result,
                        "suspicious",
                        False,
                    )
                )
            )
        ]

        # ====================================================
        # IMPORTANT:
        #
        # DO NOT convert malicious -> suspicious.
        #
        # These are independent normalized fields.
        # ====================================================

        malicious = bool(
            malicious_results
        )

        suspicious = bool(
            suspicious_results
        )

        # ====================================================
        # RAW ENGINE COUNTS
        # ====================================================

        malicious_count = sum(
            cls._safe_int(
                getattr(
                    result,
                    "malicious_count",
                    0,
                )
            )
            for result in results
        )

        suspicious_count = sum(
            cls._safe_int(
                getattr(
                    result,
                    "suspicious_count",
                    0,
                )
            )
            for result in results
        )

        harmless_count = sum(
            cls._safe_int(
                getattr(
                    result,
                    "harmless_count",
                    0,
                )
            )
            for result in results
        )

        undetected_count = sum(
            cls._safe_int(
                getattr(
                    result,
                    "undetected_count",
                    0,
                )
            )
            for result in results
        )

        timeout_count = sum(
            cls._safe_int(
                getattr(
                    result,
                    "timeout_count",
                    0,
                )
            )
            for result in results
        )

        # ====================================================
        # CHECKED
        # ====================================================

        checked = bool(
            checked_results
        )

        # ====================================================
        # CONFIDENCE
        # ====================================================

        confidence = "LOW"

        if checked_results:

            # ------------------------------------------------
            # Determine provider confidence.
            # ------------------------------------------------

            provider_ranks = [
                cls._confidence_rank(
                    getattr(
                        result,
                        "confidence",
                        "LOW",
                    )
                )
                for result in checked_results
            ]

            highest_rank = max(
                provider_ranks,
                default=1,
            )

            # ------------------------------------------------
            # If providers disagree on the verdict,
            # confidence cannot simply be HIGH.
            # ------------------------------------------------

            verdict_types: set[str] = set()

            for result in checked_results:

                result_malicious = bool(
                    getattr(
                        result,
                        "malicious",
                        False,
                    )
                )

                result_suspicious = bool(
                    getattr(
                        result,
                        "suspicious",
                        False,
                    )
                )

                if result_malicious:

                    verdict_types.add(
                        "MALICIOUS"
                    )

                elif result_suspicious:

                    verdict_types.add(
                        "SUSPICIOUS"
                    )

                else:

                    verdict_types.add(
                        "CLEAN"
                    )

            conflicting = (
                len(verdict_types) > 1
            )

            # ------------------------------------------------
            # No conflicting verdicts.
            # ------------------------------------------------

            if not conflicting:

                confidence = cls._confidence_name(
                    highest_rank
                )

            # ------------------------------------------------
            # Conflicting verdicts.
            #
            # Cap at MEDIUM.
            # ------------------------------------------------

            else:

                confidence = cls._confidence_name(
                    min(
                        highest_rank,
                        2,
                    )
                )

        # ====================================================
        # SPECIAL CASE:
        #
        # A single low-confidence malicious detection
        # should not produce HIGH reputation confidence.
        #
        # Example:
        #
        # Google
        #   Local = clean/high
        #   VT = malicious/low
        #   malicious_count = 1
        #
        # Result:
        #
        #   malicious = True
        #   confidence = LOW/MEDIUM
        #
        # The risk engine can then reject the single
        # detection as insufficient evidence.
        # ====================================================

        if (
            malicious
            and malicious_count <= 1
        ):

            confidence = "LOW"

        # ====================================================
        # MULTIPLE MALICIOUS DETECTIONS
        # ====================================================

        elif (
            malicious
            and malicious_count >= 5
            and not clean_results
            and not suspicious_results
        ):

            confidence = "HIGH"

        # ====================================================
        # MULTIPLE SUSPICIOUS DETECTIONS
        # ====================================================

        elif (
            suspicious
            and suspicious_count >= 3
        ):

            if confidence == "LOW":

                confidence = "MEDIUM"

        # ====================================================
        # RETURN NORMALIZED RESULT
        # ====================================================

        return ReputationResult(
            checked=checked,
            malicious=malicious,
            suspicious=suspicious,
            confidence=confidence,
            sources=sources,
            detections=detections,
            errors=errors,
            malicious_count=malicious_count,
            suspicious_count=suspicious_count,
            harmless_count=harmless_count,
            undetected_count=undetected_count,
            timeout_count=timeout_count,
        )

    # ========================================================
    # CHECK URL
    # ========================================================

    def check_url(
        self,
        url: str,
    ) -> ReputationResult:
        """
        Query all configured reputation providers.

        Individual provider failures do not crash the
        entire investigation.
        """

        results: list[ReputationResult] = []

        for provider in self.providers:

            try:

                result = provider.check_url(
                    url
                )

                if not isinstance(
                    result,
                    ReputationResult,
                ):

                    results.append(
                        ReputationResult(
                            checked=False,
                            malicious=False,
                            suspicious=False,
                            confidence="LOW",
                            sources=[
                                getattr(
                                    provider,
                                    "name",
                                    provider.__class__.__name__,
                                )
                            ],
                            detections=[],
                            errors=[
                                (
                                    "Provider returned "
                                    "an invalid ReputationResult."
                                )
                            ],
                        )
                    )

                    continue

                results.append(
                    result
                )

            except Exception as exc:

                provider_name = getattr(
                    provider,
                    "name",
                    provider.__class__.__name__,
                )

                results.append(
                    ReputationResult(
                        checked=False,
                        malicious=False,
                        suspicious=False,
                        confidence="LOW",
                        sources=[
                            str(
                                provider_name
                            )
                        ],
                        detections=[],
                        errors=[
                            (
                                f"{provider_name} "
                                f"failed: {exc}"
                            )
                        ],
                    )
                )

        return self._merge_results(
            results
        )

from __future__ import annotations

import base64
import os
from typing import Any

import httpx
from dotenv import load_dotenv

from app.reputation.base import (
    ReputationProvider,
    ReputationResult,
)


# =========================================
# ENVIRONMENT
# =========================================

load_dotenv()


VIRUSTOTAL_API_KEY = os.getenv(
    "VIRUSTOTAL_API_KEY",
    "",
).strip()


# =========================================
# CONFIGURATION
# =========================================

VIRUSTOTAL_API_URL = (
    "https://www.virustotal.com/api/v3"
)

REQUEST_TIMEOUT = 20.0


# =========================================
# VIRUSTOTAL PROVIDER
# =========================================

class VirusTotalProvider(ReputationProvider):
    """
    VirusTotal reputation provider.

    Converts VirusTotal API v3 results into
    FraudLens ReputationResult objects.

    Important:

    A single vendor detection does NOT
    automatically become a high-confidence
    malicious verdict.
    """

    name = "VirusTotal"

    # =========================================
    # INITIALIZATION
    # =========================================

    def __init__(
        self,
        api_key: str | None = None,
    ) -> None:

        self.api_key = (
            api_key
            or VIRUSTOTAL_API_KEY
        ).strip()

    # =========================================
    # HEADERS
    # =========================================

    def _headers(self) -> dict[str, str]:
        """
        Build VirusTotal API headers.
        """

        return {
            "x-apikey": self.api_key,
            "accept": "application/json",
        }

    # =========================================
    # API KEY VALIDATION
    # =========================================

    def _validate_api_key(
        self,
    ) -> ReputationResult | None:
        """
        Check whether a VirusTotal API key
        is configured.
        """

        if self.api_key:
            return None

        return ReputationResult(
            checked=False,
            confidence="LOW",
            sources=[self.name],
            errors=[
                "VirusTotal API key is not configured."
            ],
        )

    # =========================================
    # HTTP GET
    # =========================================

    def _get(
        self,
        endpoint: str,
    ) -> tuple[
        dict[str, Any] | None,
        str | None,
    ]:
        """
        Perform a GET request against VirusTotal.

        Returns:

            (JSON data, error message)
        """

        try:

            with httpx.Client(
                timeout=REQUEST_TIMEOUT,
                follow_redirects=True,
            ) as client:

                response = client.get(
                    f"{VIRUSTOTAL_API_URL}{endpoint}",
                    headers=self._headers(),
                )

            # ---------------------------------
            # Authentication failure
            # ---------------------------------

            if response.status_code == 401:

                return (
                    None,
                    "VirusTotal API authentication failed.",
                )

            # ---------------------------------
            # Permission failure
            # ---------------------------------

            if response.status_code == 403:

                return (
                    None,
                    "VirusTotal API access was denied.",
                )

            # ---------------------------------
            # Rate limiting
            # ---------------------------------

            if response.status_code == 429:

                return (
                    None,
                    "VirusTotal API rate limit reached.",
                )

            # ---------------------------------
            # Other HTTP errors
            # ---------------------------------

            if response.status_code >= 400:

                return (
                    None,
                    (
                        "VirusTotal API returned HTTP "
                        f"{response.status_code}."
                    ),
                )

            # ---------------------------------
            # JSON parsing
            # ---------------------------------

            try:

                data = response.json()

            except ValueError:

                return (
                    None,
                    "VirusTotal returned invalid JSON.",
                )

            return data, None

        except httpx.TimeoutException:

            return (
                None,
                "VirusTotal request timed out.",
            )

        except httpx.RequestError as error:

            return (
                None,
                f"VirusTotal request failed: {error}",
            )

        except Exception as error:

            return (
                None,
                f"Unexpected VirusTotal error: {error}",
            )

    # =========================================
    # ANALYSIS EXTRACTION
    # =========================================

    @staticmethod
    def _extract_analysis(
        data: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Extract VirusTotal analysis statistics
        and vendor detections.

        This method does not decide whether the
        target is ultimately malicious.

        It only extracts evidence.
        """

        attributes = (
            data.get("data", {})
            .get("attributes", {})
        )

        stats = (
            attributes.get(
                "last_analysis_stats",
                {},
            )
            or {}
        )

        malicious_count = int(
            stats.get(
                "malicious",
                0,
            )
            or 0
        )

        suspicious_count = int(
            stats.get(
                "suspicious",
                0,
            )
            or 0
        )

        harmless_count = int(
            stats.get(
                "harmless",
                0,
            )
            or 0
        )

        undetected_count = int(
            stats.get(
                "undetected",
                0,
            )
            or 0
        )

        timeout_count = int(
            stats.get(
                "timeout",
                0,
            )
            or 0
        )

        detections: list[str] = []

        results = (
            attributes.get(
                "last_analysis_results",
                {},
            )
            or {}
        )

        for engine_name, result in results.items():

            if not isinstance(
                result,
                dict,
            ):
                continue

            category = str(
                result.get(
                    "category",
                    "",
                )
                or ""
            ).lower()

            result_name = (
                result.get("result")
            )

            if category not in {
                "malicious",
                "suspicious",
            }:
                continue

            if result_name:

                detections.append(
                    f"{engine_name}: {result_name}"
                )

            else:

                detections.append(
                    f"{engine_name}: {category}"
                )

        return {
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "harmless_count": harmless_count,
            "undetected_count": undetected_count,
            "timeout_count": timeout_count,
            "detections": detections,
        }

    # =========================================
    # VERDICT
    # =========================================

    @staticmethod
    def _calculate_verdict(
        *,
        malicious_count: int,
        suspicious_count: int,
        harmless_count: int,
        undetected_count: int,
    ) -> tuple[
        bool,
        bool,
        str,
    ]:
        """
        Convert raw detection counts into a
        conservative FraudLens verdict.

        Rules:

        0 malicious + 0 suspicious
            -> clean

        1 malicious
            -> suspicious / LOW

        2-4 malicious
            -> suspicious / MEDIUM

        5+ malicious
            -> malicious / HIGH

        Suspicious-only results
            -> suspicious

        A high malicious ratio can strengthen
        the verdict.
        """

        total_analyzed = (
            malicious_count
            + suspicious_count
            + harmless_count
            + undetected_count
        )

        # -------------------------------------
        # No detections
        # -------------------------------------

        if (
            malicious_count == 0
            and suspicious_count == 0
        ):

            return (
                False,
                False,
                "HIGH"
                if total_analyzed >= 20
                else "MEDIUM"
                if total_analyzed >= 5
                else "LOW",
            )

        # -------------------------------------
        # Five or more malicious engines
        # -------------------------------------

        if malicious_count >= 5:

            return (
                True,
                False,
                "HIGH",
            )

        # -------------------------------------
        # Two to four malicious engines
        # -------------------------------------

        if malicious_count >= 2:

            return (
                False,
                True,
                "MEDIUM",
            )

        # -------------------------------------
        # One malicious engine
        # -------------------------------------

        if malicious_count == 1:

            return (
                False,
                True,
                "LOW",
            )

        # -------------------------------------
        # Suspicious-only result
        # -------------------------------------

        if suspicious_count > 0:

            if suspicious_count >= 3:

                return (
                    False,
                    True,
                    "MEDIUM",
                )

            return (
                False,
                True,
                "LOW",
            )

        return (
            False,
            False,
            "LOW",
        )

    # =========================================
    # BUILD RESULT
    # =========================================

    def _build_result(
        self,
        data: dict[str, Any],
    ) -> ReputationResult:
        """
        Convert VirusTotal API data into a
        normalized FraudLens ReputationResult.
        """

        analysis = (
            self._extract_analysis(
                data
            )
        )

        malicious_count = analysis[
            "malicious_count"
        ]

        suspicious_count = analysis[
            "suspicious_count"
        ]

        harmless_count = analysis[
            "harmless_count"
        ]

        undetected_count = analysis[
            "undetected_count"
        ]

        timeout_count = analysis[
            "timeout_count"
        ]

        detections = analysis[
            "detections"
        ]

        (
            malicious,
            suspicious,
            confidence,
        ) = self._calculate_verdict(
            malicious_count=malicious_count,
            suspicious_count=suspicious_count,
            harmless_count=harmless_count,
            undetected_count=undetected_count,
        )

        return ReputationResult(
            checked=True,
            malicious=malicious,
            suspicious=suspicious,
            confidence=confidence,
            sources=[self.name],
            detections=detections,
            errors=[],
            malicious_count=malicious_count,
            suspicious_count=suspicious_count,
            harmless_count=harmless_count,
            undetected_count=undetected_count,
            timeout_count=timeout_count,
        )

    # =========================================
    # URL CHECK
    # =========================================

    def check_url(
        self,
        url: str,
    ) -> ReputationResult:
        """
        Check a URL using VirusTotal.
        """

        key_error = (
            self._validate_api_key()
        )

        if key_error:
            return key_error

        if not url:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "No URL supplied."
                ],
            )

        url = url.strip()

        if not url:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "No URL supplied."
                ],
            )

        # =====================================
        # VIRUSTOTAL URL IDENTIFIER
        # =====================================

        url_id = (
            base64.urlsafe_b64encode(
                url.encode(
                    "utf-8"
                )
            )
            .decode(
                "utf-8"
            )
            .rstrip("=")
        )

        data, error = self._get(
            f"/urls/{url_id}"
        )

        if error:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[error],
            )

        if not data:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "VirusTotal returned no data."
                ],
            )

        return self._build_result(
            data
        )

    # =========================================
    # DOMAIN CHECK
    # =========================================

    def check_domain(
        self,
        domain: str,
    ) -> ReputationResult:
        """
        Check a domain using VirusTotal.
        """

        key_error = (
            self._validate_api_key()
        )

        if key_error:
            return key_error

        if not domain:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "No domain supplied."
                ],
            )

        domain = (
            domain.strip()
            .lower()
            .rstrip(".")
        )

        if not domain:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "No domain supplied."
                ],
            )

        data, error = self._get(
            f"/domains/{domain}"
        )

        if error:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[error],
            )

        if not data:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "VirusTotal returned no data."
                ],
            )

        return self._build_result(
            data
        )

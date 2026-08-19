from __future__ import annotations

from urllib.parse import urlparse

from app.reputation.base import (
    ReputationProvider,
    ReputationResult,
)


class LocalReputationProvider(ReputationProvider):
    """
    Local reputation provider.

    This provider does not contact an external service.

    It is designed for:
    - local testing
    - known malicious indicators
    - allowlists
    - future cached threat intelligence
    """

    name = "FraudLens Local Reputation"

    # =========================================
    # KNOWN MALICIOUS DOMAINS
    # =========================================

    MALICIOUS_DOMAINS = {
        # Add confirmed malicious domains here.
    }

    # =========================================
    # KNOWN SUSPICIOUS DOMAINS
    # =========================================

    SUSPICIOUS_DOMAINS = {
        # Add suspicious domains here.
    }

    # =========================================
    # KNOWN MALICIOUS URLS
    # =========================================

    MALICIOUS_URLS = {
        # Add exact malicious URLs here.
    }

    # =========================================
    # ALLOWLIST
    # =========================================

    ALLOWED_DOMAINS = {
        "example.com",
        "github.com",
        "google.com",
        "paypal.com",
    }

    # =========================================
    # HELPERS
    # =========================================

    @staticmethod
    def _extract_domain(
        value: str,
    ) -> str | None:
        """
        Extract the actual hostname from a URL
        or accept a bare domain.

        Important:
        For URLs such as:

            https://paypal.com@attacker.com/login

        urlparse correctly identifies:

            attacker.com

        as the actual destination hostname.
        """

        if not value:
            return None

        value = value.strip()

        try:
            if "://" not in value:
                value = "https://" + value

            parsed = urlparse(value)

            hostname = parsed.hostname

            if not hostname:
                return None

            return hostname.lower().rstrip(".")

        except (
            ValueError,
            TypeError,
        ):
            return None

    @staticmethod
    def _normalize_url(
        url: str,
    ) -> str:
        """
        Normalize a URL for exact local matching.

        This is intentionally conservative.
        """

        return (
            url.strip()
            .rstrip("/")
            .lower()
        )

    # =========================================
    # URL CHECK
    # =========================================

    def check_url(
        self,
        url: str,
    ) -> ReputationResult:

        if not url:
            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "No URL supplied."
                ],
            )

        normalized_url = self._normalize_url(
            url
        )

        domain = self._extract_domain(
            url
        )

        if not domain:
            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "Could not extract destination domain."
                ],
            )

        # =====================================
        # EXACT MALICIOUS URL
        # =====================================

        if normalized_url in {
            self._normalize_url(item)
            for item in self.MALICIOUS_URLS
        }:

            return ReputationResult(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                sources=[self.name],
                detections=[
                    "Exact URL matched a local malicious indicator."
                ],
                errors=[],
            )

        # =====================================
        # MALICIOUS DOMAIN
        # =====================================

        if domain in self.MALICIOUS_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                sources=[self.name],
                detections=[
                    f"Domain matched local malicious intelligence: {domain}"
                ],
                errors=[],
            )

        # =====================================
        # SUSPICIOUS DOMAIN
        # =====================================

        if domain in self.SUSPICIOUS_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="MEDIUM",
                sources=[self.name],
                detections=[
                    f"Domain matched local suspicious intelligence: {domain}"
                ],
                errors=[],
            )

        # =====================================
        # ALLOWLIST
        # =====================================

        if domain in self.ALLOWED_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=False,
                suspicious=False,
                confidence="HIGH",
                sources=[self.name],
                detections=[],
                errors=[],
            )

        # =====================================
        # UNKNOWN
        # =====================================

        return ReputationResult(
            checked=True,
            malicious=False,
            suspicious=False,
            confidence="LOW",
            sources=[self.name],
            detections=[],
            errors=[],
        )

    # =========================================
    # DOMAIN CHECK
    # =========================================

    def check_domain(
        self,
        domain: str,
    ) -> ReputationResult:

        hostname = self._extract_domain(
            domain
        )

        if not hostname:

            return ReputationResult(
                checked=False,
                confidence="LOW",
                sources=[self.name],
                errors=[
                    "Could not parse domain."
                ],
            )

        # =====================================
        # MALICIOUS
        # =====================================

        if hostname in self.MALICIOUS_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=True,
                suspicious=False,
                confidence="HIGH",
                sources=[self.name],
                detections=[
                    f"Domain matched local malicious intelligence: {hostname}"
                ],
                errors=[],
            )

        # =====================================
        # SUSPICIOUS
        # =====================================

        if hostname in self.SUSPICIOUS_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=False,
                suspicious=True,
                confidence="MEDIUM",
                sources=[self.name],
                detections=[
                    f"Domain matched local suspicious intelligence: {hostname}"
                ],
                errors=[],
            )

        # =====================================
        # ALLOWLIST
        # =====================================

        if hostname in self.ALLOWED_DOMAINS:

            return ReputationResult(
                checked=True,
                malicious=False,
                suspicious=False,
                confidence="HIGH",
                sources=[self.name],
                detections=[],
                errors=[],
            )

        # =====================================
        # UNKNOWN
        # =====================================

        return ReputationResult(
            checked=True,
            malicious=False,
            suspicious=False,
            confidence="LOW",
            sources=[self.name],
            detections=[],
            errors=[],
        )

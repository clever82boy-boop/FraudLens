from dataclasses import dataclass, field


@dataclass
class ReputationResult:
    """
    Normalized reputation information.

    This is deliberately provider-independent.

    The additional VirusTotal-style counters are
    optional and remain useful to any future
    reputation provider that can supply them.
    """

    checked: bool = False

    malicious: bool = False

    suspicious: bool = False

    confidence: str = "LOW"

    sources: list[str] = field(
        default_factory=list
    )

    detections: list[str] = field(
        default_factory=list
    )

    errors: list[str] = field(
        default_factory=list
    )

    # =========================================
    # OPTIONAL REPUTATION STATISTICS
    # =========================================

    malicious_count: int = 0

    suspicious_count: int = 0

    harmless_count: int = 0

    undetected_count: int = 0

    timeout_count: int = 0


class ReputationProvider:
    """
    Base interface for reputation providers.

    Every future provider should implement
    this interface.
    """

    name = "Unknown Provider"

    def check_url(
        self,
        url: str,
    ) -> ReputationResult:

        raise NotImplementedError

    def check_domain(
        self,
        domain: str,
    ) -> ReputationResult:

        raise NotImplementedError

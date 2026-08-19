from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


# ============================================================
# SUPPORTED DOCUMENT EXTENSIONS
# ============================================================

DOCUMENT_EXTENSIONS = {
    ".pdf",
    ".docx",
    ".png",
    ".jpg",
    ".jpeg",
}


# ============================================================
# SUPPORTED MALWARE / EXECUTABLE EXTENSIONS
# ============================================================
#
# These extensions identify files that should enter the
# malware-intelligence pipeline.
#
# IMPORTANT:
# Extension detection does NOT mean the file is malicious.
# It only determines which analyzer should inspect it.
#
# The malware engine itself performs static analysis and
# NEVER executes the file.
# ============================================================

MALWARE_EXTENSIONS = {
    # Windows executables
    ".exe",
    ".dll",
    ".scr",
    ".cpl",
    ".sys",
    ".ocx",

    # Windows installers / packages
    ".msi",
    ".msp",

    # Command / scripting files
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",

    # Java / executable archives
    ".jar",

    # DOS executable
    ".com",
}


# ============================================================
# HELPERS
# ============================================================

def _safe_target(value: Any) -> str:
    if value is None:
        return ""

    try:
        return str(value).strip()
    except Exception:
        return ""


def _looks_like_url(target: str) -> bool:
    value = target.strip().lower()

    if not value:
        return False

    if value.startswith("http://"):
        return True

    if value.startswith("https://"):
        return True

    # Domain-style target such as example.com
    if (
        "." in value
        and " " not in value
        and not value.startswith("/")
    ):
        return True

    return False


def _looks_like_document(target: str) -> bool:
    try:
        return (
            Path(target).suffix.lower()
            in DOCUMENT_EXTENSIONS
        )
    except Exception:
        return False


def _looks_like_malware_target(target: str) -> bool:
    """
    Determine whether a target should enter the
    malware-intelligence pipeline.

    This checks the filename extension only.

    It does NOT execute the file and does NOT
    determine whether the file is malicious.
    """

    try:
        return (
            Path(target).suffix.lower()
            in MALWARE_EXTENSIONS
        )

    except Exception:
        return False


def _unique_strings(values: Any) -> list[str]:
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

        if not text or text in seen:
            continue

        seen.add(text)
        result.append(text)

    return result


def _error_result(
    message: str,
    target_type: str | None = None,
) -> dict[str, Any]:

    return {
        "checked": False,
        "target_type": target_type,
        "score": 0,
        "level": "LOW",
        "confidence": "LOW",
        "indicators": [],
        "explanations": [],
        "errors": [message],
    }

# ============================================================
# TARGET TYPE
# ============================================================

def detect_target_type(
    target: Any,
) -> str | None:
    """
    Determine the correct FraudLens investigation pipeline.

    Priority:

        1. Explicit URL
        2. Document
        3. Malware file
        4. Domain-style URL

    The .com extension is special because .com can be
    both a legitimate domain suffix and a DOS executable
    extension.
    """

    value = _safe_target(target)

    if not value:
        return None

    # --------------------------------------------------------
    # Explicit HTTP / HTTPS URL
    # --------------------------------------------------------

    if value.lower().startswith(
        (
            "http://",
            "https://",
        )
    ):
        return "url"

    # --------------------------------------------------------
    # Document
    # --------------------------------------------------------

    if _looks_like_document(value):
        return "document"

    # --------------------------------------------------------
    # Malware / executable
    #
    # For .com files, only classify as malware if the
    # actual file exists. Otherwise example.com should
    # remain a URL/domain.
    # --------------------------------------------------------

    if _looks_like_malware_target(value):

        if Path(value).suffix.lower() == ".com":

            try:
                if Path(value).is_file():
                    return "malware"
            except Exception:
                pass

        else:
            return "malware"

    # --------------------------------------------------------
    # Domain-style URL
    # --------------------------------------------------------

    if _looks_like_url(value):
        return "url"

    return None

# ============================================================
# URL NORMALIZATION
# ============================================================

def _normalize_url(
    target: str,
) -> str:

    value = target.strip()

    if value.startswith(
        ("http://", "https://")
    ):
        return value

    return f"https://{value}"


# ============================================================
# HOSTNAME
# ============================================================

def _extract_hostname(
    url: str,
) -> str:

    try:

        parsed = urlparse(url)

        hostname = parsed.hostname

        if hostname:
            return hostname.lower()

    except Exception:
        pass

    return ""


# ============================================================
# REPUTATION
# ============================================================

def _get_reputation_result(
    url: str,
) -> Any:

    try:

        from app.reputation.aggregator import (
            ReputationAggregator,
        )

        from app.reputation.local import (
            LocalReputationProvider,
        )

        providers = [
            LocalReputationProvider()
        ]

        # VirusTotal is optional.
        # If no API key exists, the provider is
        # simply not added.

        vt_api_key = os.getenv(
            "VIRUSTOTAL_API_KEY"
        )

        if vt_api_key:

            try:

                from app.reputation.virustotal import (
                    VirusTotalProvider,
                )

                providers.append(
                    VirusTotalProvider(
                        api_key=vt_api_key
                    )
                )

            except Exception:
                pass

        aggregator = ReputationAggregator(
            providers
        )

        return aggregator.check_url(
            url
        )

    except Exception as exc:

        return {
            "checked": False,
            "malicious": False,
            "suspicious": False,
            "confidence": "LOW",
            "sources": [],
            "detections": [],
            "errors": [
                f"Reputation unavailable: {exc}"
            ],
            "malicious_count": 0,
            "suspicious_count": 0,
            "harmless_count": 0,
            "undetected_count": 0,
            "timeout_count": 0,
        }


# ============================================================
# URL PIPELINE
# ============================================================

def _run_url_pipeline(
    target: str,
) -> dict[str, Any]:

    try:

        from app.analyzers.url import (
            analyze_url,
        )

        from app.analyzers.domain import (
            get_dns_records,
        )

        from app.analyzers.rdap import (
            get_rdap_data,
        )

        from app.analyzers.website import (
            analyze_website,
        )

        from app.analyzers.impersonation import (
            analyze_impersonation,
        )

        from app.risk.engine import (
            calculate_risk,
        )

    except Exception as exc:

        return _error_result(
            f"Unable to load URL components: {exc}",
            "url",
        )

    url = _normalize_url(target)

    # --------------------------------------------------------
    # URL ANALYSIS
    # --------------------------------------------------------

    try:

        url_result = analyze_url(url)

        if not isinstance(
            url_result,
            dict,
        ):
            url_result = {}

    except Exception as exc:

        return _error_result(
            f"URL analyzer failed: {exc}",
            "url",
        )

    # --------------------------------------------------------
    # HOSTNAME
    # --------------------------------------------------------

    hostname = _extract_hostname(url)

    if not hostname:

        hostname = str(
            url_result.get(
                "domain",
                "",
            )
        ).strip().lower()

    # --------------------------------------------------------
    # DNS
    # --------------------------------------------------------

    try:

        dns_result = (
            get_dns_records(
                hostname
            )
            if hostname
            else {}
        )

        if not isinstance(
            dns_result,
            dict,
        ):
            dns_result = {}

    except Exception:

        dns_result = {}

    # --------------------------------------------------------
    # RDAP
    # --------------------------------------------------------

    try:

        rdap_result = (
            get_rdap_data(
                hostname
            )
            if hostname
            else {}
        )

        if not isinstance(
            rdap_result,
            dict,
        ):
            rdap_result = {}

    except Exception:

        rdap_result = {}

    # --------------------------------------------------------
    # WEBSITE
    # --------------------------------------------------------

    try:

        website_result = (
            analyze_website(url)
        )

        if not isinstance(
            website_result,
            dict,
        ):
            website_result = {}

    except Exception:

        website_result = {}

    # --------------------------------------------------------
    # REPUTATION
    # --------------------------------------------------------

    reputation_result = (
        _get_reputation_result(url)
    )

    # --------------------------------------------------------
    # IMPERSONATION
    # --------------------------------------------------------

    try:

        impersonation_result = (
            analyze_impersonation(url)
        )

        if not isinstance(
            impersonation_result,
            dict,
        ):
            impersonation_result = {}

    except Exception as exc:

        impersonation_result = {
            "checked": False,
            "indicators": [],
            "errors": [
                f"Impersonation analysis failed: {exc}"
            ],
        }

    # --------------------------------------------------------
    # RISK ENGINE
    # --------------------------------------------------------

    try:

        risk_result = calculate_risk(
            url_result=url_result,
            dns_result=dns_result,
            rdap_result=rdap_result,
            website_result=website_result,
            reputation_result=reputation_result,
            impersonation_result=impersonation_result,
        )

    except Exception as exc:

        return _error_result(
            f"Risk engine failed: {exc}",
            "url",
        )

    # --------------------------------------------------------
    # CONVERT RISK RESULT
    # --------------------------------------------------------

    if hasattr(
        risk_result,
        "__dict__",
    ):

        risk_result = vars(
            risk_result
        )

    if not isinstance(
        risk_result,
        dict,
    ):

        return _error_result(
            "Risk engine returned an invalid result.",
            "url",
        )

    # --------------------------------------------------------
    # UNIFIED INVESTIGATION
    # --------------------------------------------------------

    try:

        from app.investigation.unified import (
            investigate,
        )

        return investigate(
            target_type="url",
            analysis=risk_result,
        )

    except Exception as exc:

        return _error_result(
            f"Unified URL investigation failed: {exc}",
            "url",
        )


# ============================================================
# DOCUMENT PIPELINE
# ============================================================

def _run_document_pipeline(
    target: str,
) -> dict[str, Any]:

    try:

        from app.risk.document_engine import (
            analyze_document_file,
        )

        document_result = (
            analyze_document_file(
                target
            )
        )

        if hasattr(
            document_result,
            "__dict__",
        ):

            document_result = vars(
                document_result
            )

        if not isinstance(
            document_result,
            dict,
        ):

            return _error_result(
                "Document engine returned an invalid result.",
                "document",
            )

        from app.investigation.unified import (
            investigate,
        )

        return investigate(
            target_type="document",
            analysis=document_result,
        )

    except Exception as exc:

        return _error_result(
            f"Document investigation failed: {exc}",
            "document",
        )


# ============================================================
# MALWARE PIPELINE
# ============================================================

def _run_malware_pipeline(
    target: str,
) -> dict[str, Any]:
    """
    Run the FraudLens malware-intelligence pipeline.

    The malware engine performs static analysis and
    reputation checks. Files are NEVER executed.
    """

    try:

        from app.malware.intelligence import (
            investigate_malware_file,
        )

    except Exception as exc:

        return _error_result(
            f"Unable to load malware intelligence: {exc}",
            "malware",
        )

    try:

        malware_result = investigate_malware_file(
            target
        )

    except Exception as exc:

        return _error_result(
            f"Malware investigation failed: {exc}",
            "malware",
        )

    # --------------------------------------------------------
    # Validate engine result
    # --------------------------------------------------------

    if hasattr(
        malware_result,
        "__dict__",
    ):

        malware_result = vars(
            malware_result
        )

    if not isinstance(
        malware_result,
        dict,
    ):

        return _error_result(
            "Malware intelligence returned an invalid result.",
            "malware",
        )

    # --------------------------------------------------------
    # Unified normalization
    # --------------------------------------------------------

    try:

        from app.investigation.unified import (
            investigate,
        )

        return investigate(
            target_type="malware",
            analysis=malware_result,
        )

    except Exception as exc:

        return _error_result(
            f"Unified malware investigation failed: {exc}",
            "malware",
        )


# ============================================================
# MAIN PIPELINE
# ============================================================

def investigate_target(
    target: Any,
) -> dict[str, Any]:

    value = _safe_target(target)

    # --------------------------------------------------------
    # EMPTY
    # --------------------------------------------------------

    if not value:

        return _error_result(
            "No investigation target was provided."
        )

    # --------------------------------------------------------
    # TARGET TYPE
    # --------------------------------------------------------

    target_type = detect_target_type(
        value
    )

    if target_type is None:

        return _error_result(
            (
                "Unable to determine whether "
                "the target is a supported URL, "
                "document, or malware file."
            )
        )

    # --------------------------------------------------------
    # URL
    # --------------------------------------------------------

    if target_type == "url":

        return _run_url_pipeline(
            value
        )

    # --------------------------------------------------------
    # DOCUMENT
    # --------------------------------------------------------

    if target_type == "document":

        return _run_document_pipeline(
            value
        )

    # --------------------------------------------------------
    # MALWARE
    # --------------------------------------------------------

    if target_type == "malware":

        return _run_malware_pipeline(
            value
        )

    # --------------------------------------------------------
    # FALLBACK
    # --------------------------------------------------------

    return _error_result(
        "Unsupported investigation target type.",
        target_type,
    )

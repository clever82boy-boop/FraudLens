from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor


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
# FILE SIGNATURES
# ============================================================

FILE_SIGNATURES = (
    (
        b"MZ",
        "malware",
    ),
    (
        b"\x7fELF",
        "malware",
    ),
    (
        b"%PDF-",
        "document",
    ),
    (
        b"\x89PNG\r\n\x1a\n",
        "document",
    ),
    (
        b"\xff\xd8\xff",
        "document",
    ),
    (
        b"GIF87a",
        "document",
    ),
    (
        b"GIF89a",
        "document",
    ),
)


# ============================================================
# HELPERS
# ============================================================

def _safe_target(
    target: Any,
) -> str:
    """
    Safely convert an investigation target into a clean string.

    Invalid values never raise exceptions.
    """

    if target is None:
        return ""

    try:
        value = str(target).strip()
    except Exception:
        return ""

    return value


def _error_result(
    message: str,
    target_type: str | None = None,
) -> dict[str, Any]:
    """
    Return a stable structured error result.

    Investigation failures must never escape as uncaught
    exceptions from the main pipeline.
    """

    try:
        error_message = str(message)
    except Exception:
        error_message = "Unknown investigation error."

    return {
        "checked": False,
        "target_type": target_type,
        "score": 0,
        "level": "LOW",
        "confidence": "LOW",
        "indicators": [],
        "explanations": [],
        "errors": [
            error_message,
        ],
    }


def _looks_like_document(
    target: str,
) -> bool:
    """
    Determine whether a target has a supported document extension.

    This is extension-based fallback detection only.

    Existing file signatures are checked separately and take
    precedence over extensions.
    """

    value = _safe_target(target)

    if not value:
        return False

    lowered = value.lower()

    try:
        path = Path(value)
        suffix = path.suffix.lower()
    except Exception:
        return False

    return suffix in DOCUMENT_EXTENSIONS


def _looks_like_malware_target(
    target: str,
) -> bool:
    """
    Determine whether a target has a supported executable or
    script extension.

    This does NOT mean the file is malicious.

    The .com extension is deliberately excluded because .com
    is also a normal domain TLD and must not cause targets such
    as example.com to enter the malware pipeline.
    """

    value = _safe_target(target)

    if not value:
        return False

    try:
        suffix = Path(value).suffix.lower()
    except Exception:
        return False

    if suffix == ".com":
        return False

    return suffix in MALWARE_EXTENSIONS


def _looks_like_url(
    target: str,
) -> bool:
    """
    Determine whether a target looks like a supported URL
    or bare domain.

    Explicit HTTP/HTTPS URLs are accepted.

    Bare domains such as:

        example.com
        google.com

    are accepted.

    Local paths and obvious file targets are rejected.

    This function does not determine whether a URL is safe.
    It only determines whether the target has URL-like syntax.
    """

    value = _safe_target(target).lower()

    if not value:
        return False

    # --------------------------------------------------------
    # EXPLICIT HTTP / HTTPS URL
    # --------------------------------------------------------

    if value.startswith("http://"):
        return True

    if value.startswith("https://"):
        return True

    # --------------------------------------------------------
    # LOCAL / FILE PATHS
    # --------------------------------------------------------

    if value.startswith("/"):
        return False

    if value.startswith("./"):
        return False

    if value.startswith("../"):
        return False

    # Windows-style path
    if ":\\" in value:
        return False

    # --------------------------------------------------------
    # WHITESPACE
    # --------------------------------------------------------

    if any(char.isspace() for char in value):
        return False


    # --------------------------------------------------------
    # BARE DOMAIN
    # --------------------------------------------------------

    if "." not in value:
        return False

    # Bare domains cannot contain path separators.
    if "/" in value:
        return False

    parts = value.split(".")

    if len(parts) < 2:
        return False

    if any(not part for part in parts):
        return False

    # --------------------------------------------------------
    # TLD
    # --------------------------------------------------------

    tld = parts[-1]

    if not tld.isalpha():
        return False

    # --------------------------------------------------------
    # HOSTNAME LABELS
    # --------------------------------------------------------

    for part in parts:

        if not all(
            char.isalnum() or char == "-"
            for char in part
        ):
            return False

        if part.startswith("-"):
            return False

        if part.endswith("-"):
            return False

    # --------------------------------------------------------
    # KNOWN FILE EXTENSIONS
    # --------------------------------------------------------
    #
    # IMPORTANT:
    #
    # .com is deliberately excluded because:
    #
    #     example.com
    #
    # is a domain, not a malware target.
    # --------------------------------------------------------

    filename_extensions = (
        DOCUMENT_EXTENSIONS
        | (MALWARE_EXTENSIONS - {".com"})
        | {
            ".txt",
            ".zip",
            ".rar",
            ".7z",
            ".gz",
            ".tar",
            ".csv",
            ".json",
            ".xml",
            ".html",
            ".htm",
            ".log",
            ".bak",
            ".tmp",
        }
    )

    try:
        suffix = Path(value).suffix.lower()
    except Exception:
        return False

    if suffix in filename_extensions:
        return False

    return True

# ============================================================
# FILE SIGNATURE DETECTION
# ============================================================

def _detect_file_signature(
    target: str,
) -> str | None:
    """
    Determine the investigation target type from the
    actual file signature.

    The authoritative file-type detector lives in
    app.malware.static.

    This function only maps the detected file type to
    FraudLens investigation categories.

    Files are never executed.
    """

    value = _safe_target(target)

    if not value:
        return None

    try:
        from app.malware.static import (
            detect_file_type,
        )

    except Exception:
        return None

    try:
        file_type = detect_file_type(
            value
        )

    except Exception:
        return None

    if file_type in {
        "PE Executable",
        "ELF Executable",
    }:
        return "malware"

    if file_type in {
        "PDF Document",
        "PNG Image",
        "JPEG Image",
        "GIF Image",
    }:
        return "document"

    return None


# ============================================================
# EXTENSION / SIGNATURE MISMATCH
# ============================================================

def _has_malware_extension_signature_mismatch(
    target: str,
) -> bool:
    """
    Detect a malware-looking filename whose actual signature
    identifies it as a supported document.

    Example:

        invoice.exe -> PDF

    This is suspicious evidence.

    It does NOT mean the file is malicious.
    """

    value = _safe_target(target)

    if not value:
        return False

    path = Path(value)

    try:
        if not path.is_file():
            return False
    except (OSError, PermissionError):
        return False
    except Exception:
        return False

    extension = path.suffix.lower()

    if extension not in MALWARE_EXTENSIONS:
        return False

    signature_target_type = _detect_file_signature(value)

    return signature_target_type == "document"


# ============================================================

# ============================================================
# TARGET TYPE DETECTION
# ============================================================

def detect_target_type(
    target: str,
) -> str | None:
    """
    Determine which investigation pipeline should handle
    the supplied target.

    Detection priority:

        1. Explicit HTTP/HTTPS URL
        2. Existing file + known magic signature
        3. Domain-style URL
        4. Malware-looking file extension
        5. Document-looking file extension
        6. Unknown

    Actual file signatures take precedence over extensions.

    Files are only read for static signature detection.
    Files are NEVER executed.
    """

    value = _safe_target(target)

    if not value:
        return None

    lowered = value.lower()

    # --------------------------------------------------------
    # EXPLICIT HTTP / HTTPS URL
    # --------------------------------------------------------

    if lowered.startswith(("http://", "https://")):
        return "url"

    # --------------------------------------------------------
    # EXISTING FILE + MAGIC SIGNATURE
    # --------------------------------------------------------

    try:
        path = Path(value)
        is_file = path.is_file()
    except (OSError, PermissionError):
        is_file = False
    except Exception:
        is_file = False

    if is_file:
        signature_target_type = _detect_file_signature(value)

        if signature_target_type is not None:
            return signature_target_type

    # --------------------------------------------------------
    # DOMAIN / BARE URL
    # --------------------------------------------------------

    if _looks_like_url(value):
        return "url"

    # --------------------------------------------------------
    # MALWARE EXTENSION
    # --------------------------------------------------------

    if _looks_like_malware_target(value):
        return "malware"

    # --------------------------------------------------------
    # DOCUMENT EXTENSION
    # --------------------------------------------------------

    if _looks_like_document(value):
        return "document"

    # --------------------------------------------------------
    # UNKNOWN
    # --------------------------------------------------------

    return None


# ============================================================
# URL NORMALIZATION
# ============================================================

def _normalize_url(
    target: str,
) -> str:

    value = target.strip()

    if value.startswith(
        (
            "http://",
            "https://",
        )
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

        parsed = urlparse(
            url
        )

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
    """
    Safely obtain URL reputation intelligence.

    Reputation is supplemental evidence.

    A provider failure must NEVER crash the
    investigation pipeline.
    """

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

        # ----------------------------------------------------
        # OPTIONAL VIRUSTOTAL
        # ----------------------------------------------------

        vt_api_key = VIRUSTOTAL_API_KEY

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

                # VirusTotal is optional.
                # Local reputation continues working.
                pass

        # ----------------------------------------------------
        # AGGREGATE REPUTATION
        # ----------------------------------------------------

        aggregator = ReputationAggregator(
            providers
        )

        result = aggregator.check_url(
            url
        )

        # ----------------------------------------------------
        # VALIDATE RESULT
        # ----------------------------------------------------

        if result is None:

            return {
                "checked": False,
                "malicious": False,
                "suspicious": False,
                "confidence": "LOW",
                "sources": [],
                "detections": [],
                "errors": [
                    "Reputation provider returned no result."
                ],
                "malicious_count": 0,
                "suspicious_count": 0,
                "harmless_count": 0,
                "undetected_count": 0,
                "timeout_count": 0,
            }

        return result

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

    url = _normalize_url(
        target
    )

    # --------------------------------------------------------
    # URL ANALYSIS
    # --------------------------------------------------------

    try:

        url_result = analyze_url(
            url
        )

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
    # INVALID URL SHORT-CIRCUIT
    # --------------------------------------------------------
    #
    # Do not perform DNS, RDAP, website, reputation, or
    # impersonation network operations when the URL analyzer
    # has already determined that the URL is structurally
    # invalid.
    #
    # This reduces unnecessary network activity and prevents
    # malformed input from consuming investigation time.
    # --------------------------------------------------------

    if url_result.get("valid") is not True:

        indicators = url_result.get(
            "indicators",
            [],
        )

        if not isinstance(
            indicators,
            list,
        ):
            indicators = []

        return {
            "checked": False,
            "target_type": "url",
            "score": 0,
            "level": "LOW",
            "confidence": "LOW",
            "indicators": indicators,
            "explanations": [],
            "errors": [
                "Invalid URL.",
            ],
        }


    # --------------------------------------------------------
    # HOSTNAME
    # --------------------------------------------------------

    hostname = _extract_hostname(
        url
    )

    if not hostname:

        hostname = str(
            url_result.get(
                "domain",
                "",
            )
        ).strip().lower()

    # --------------------------------------------------------
    # PARALLEL NETWORK / INTELLIGENCE ANALYSIS
    # --------------------------------------------------------
    #
    # These analyzers are independent after URL validation.
    #
    # Each wrapper preserves the previous failure-isolation
    # behavior: one analyzer failing must never cancel or
    # corrupt the others.
    #
    # The analyzers are synchronous and network-bound, so a
    # small thread pool is appropriate here.
    # --------------------------------------------------------

    def run_dns() -> dict[str, Any]:

        try:

            result = (
                get_dns_records(
                    hostname
                )
                if hostname
                else {}
            )

            if not isinstance(
                result,
                dict,
            ):
                return {}

            return result

        except Exception as exc:

            return {
                "checked": False,
                "errors": [
                    f"DNS analysis failed: {exc}"
                ],
            }


    def run_rdap() -> dict[str, Any]:

        try:

            result = (
                get_rdap_data(
                    hostname
                )
                if hostname
                else {}
            )

            if not isinstance(
                result,
                dict,
            ):
                return {}

            return result

        except Exception as exc:

            return {
                "checked": False,
                "errors": [
                    f"RDAP analysis failed: {exc}"
                ],
            }


    def run_website() -> dict[str, Any]:

        try:

            result = analyze_website(
                url
            )

            if not isinstance(
                result,
                dict,
            ):
                return {}

            return result

        except Exception as exc:

            return {
                "checked": False,
                "errors": [
                    f"Website analysis failed: {exc}"
                ],
            }


    def run_reputation() -> dict[str, Any]:

        try:

            result = _get_reputation_result(
                url
            )

            if result is None:

                return {
                    "checked": False,
                    "malicious": False,
                    "suspicious": False,
                    "confidence": "LOW",
                    "sources": [],
                    "detections": [],
                    "errors": [
                        "Reputation provider returned no result."
                    ],
                    "malicious_count": 0,
                    "suspicious_count": 0,
                    "harmless_count": 0,
                    "undetected_count": 0,
                    "timeout_count": 0,
                }

            return result

        except Exception as exc:

            return {
                "checked": False,
                "malicious": False,
                "suspicious": False,
                "confidence": "LOW",
                "sources": [],
                "detections": [],
                "errors": [
                    f"Reputation pipeline failed: {exc}"
                ],
                "malicious_count": 0,
                "suspicious_count": 0,
                "harmless_count": 0,
                "undetected_count": 0,
                "timeout_count": 0,
            }


    def run_impersonation() -> dict[str, Any]:

        try:

            result = analyze_impersonation(
                url
            )

            if not isinstance(
                result,
                dict,
            ):
                return {}

            return result

        except Exception as exc:

            return {
                "checked": False,
                "indicators": [],
                "errors": [
                    f"Impersonation analysis failed: {exc}"
                ],
            }


    # --------------------------------------------------------
    # EXECUTE IN PARALLEL
    # --------------------------------------------------------

    with ThreadPoolExecutor(
        max_workers=5,
        thread_name_prefix="fraudlens-url",
    ) as executor:

        dns_future = executor.submit(
            run_dns
        )

        rdap_future = executor.submit(
            run_rdap
        )

        website_future = executor.submit(
            run_website
        )

        reputation_future = executor.submit(
            run_reputation
        )

        impersonation_future = executor.submit(
            run_impersonation
        )

        dns_result = dns_future.result()

        rdap_result = rdap_future.result()

        website_result = website_future.result()

        reputation_result = reputation_future.result()

        impersonation_result = (
            impersonation_future.result()
        )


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
            analysis={
                "risk": risk_result,
                "url": url_result,
                "dns": dns_result,
                "rdap": rdap_result,
                "website": website_result,
                "reputation": reputation_result,
                "impersonation": impersonation_result,
        },
    )

    except Exception as exc:

        return _error_result(
            f"Unified URL investigation failed: {exc}",
            "url",
        )


# ============================================================
# DOCUMENT PIPELINE
# ============================================================

# ============================================================
# DOCUMENT PIPELINE
# ============================================================

def _run_document_pipeline(
    target: str,
) -> dict[str, Any]:
    """
    Run the FraudLens document investigation pipeline.

    The document engine must remain isolated behind a
    defensive boundary.

    Invalid analyzer results and unexpected exceptions
    must never escape this function.
    """

    # --------------------------------------------------------
    # LOAD DOCUMENT ENGINE
    # --------------------------------------------------------

    try:

        from app.risk.document_engine import (
            analyze_document_file,
        )

    except Exception as exc:

        return _error_result(
            f"Unable to load document engine: {exc}",
            "document",
        )

    # --------------------------------------------------------
    # DOCUMENT ANALYSIS
    # --------------------------------------------------------

    try:

        document_result = (
            analyze_document_file(
                target
            )
        )

    except Exception as exc:

        return _error_result(
            f"Document engine failed: {exc}",
            "document",
        )

    # --------------------------------------------------------
    # NORMALIZE ENGINE RESULT
    # --------------------------------------------------------

    if hasattr(
        document_result,
        "__dict__",
    ):

        try:

            document_result = vars(
                document_result
            )

        except Exception as exc:

            return _error_result(
                f"Unable to normalize document result: {exc}",
                "document",
            )

    if not isinstance(
        document_result,
        dict,
    ):

        return _error_result(
            "Document engine returned an invalid result.",
            "document",
        )

    # --------------------------------------------------------
    # UNIFIED INVESTIGATION
    # --------------------------------------------------------

    try:

        from app.investigation.unified import (
            investigate,
        )

    except Exception as exc:

        return _error_result(
            f"Unable to load unified investigation: {exc}",
            "document",
        )

    try:

        return investigate(
            target_type="document",
            analysis=document_result,
        )

    except Exception as exc:

        return _error_result(
            f"Unified document investigation failed: {exc}",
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
    reputation checks.

    Files are NEVER executed.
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

        malware_result = (
            investigate_malware_file(
                target
            )
        )

    except Exception as exc:

        return _error_result(
            f"Malware investigation failed: {exc}",
            "malware",
        )

    # --------------------------------------------------------
    # VALIDATE ENGINE RESULT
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
    # UNIFIED NORMALIZATION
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
    """
    Safely investigate a supported FraudLens target.

    This is the top-level safety boundary.

    Unexpected exceptions must never escape.

    Supported target types:

        - url
        - document
        - malware

    Malware files are only statically analyzed.
    Files are NEVER executed.
    """

    try:

        # ----------------------------------------------------
        # NORMALIZE TARGET
        # ----------------------------------------------------

        value = _safe_target(target)

        if not value:
            return _error_result(
                "No investigation target was provided."
            )

        # ----------------------------------------------------
        # TARGET TYPE
        # ----------------------------------------------------

        try:
            target_type = detect_target_type(value)

        except Exception as exc:
            return _error_result(
                f"Target detection failed: {exc}"
            )

        if target_type is None:
            return _error_result(
                (
                    "Unable to determine whether "
                    "the target is a supported URL, "
                    "document, or malware file."
                )
            )

        # ----------------------------------------------------
        # EXTENSION / SIGNATURE MISMATCH
        # ----------------------------------------------------

        try:
            if _has_malware_extension_signature_mismatch(value):
                target_type = "malware"

        except Exception as exc:
            return _error_result(
                (
                    "File signature validation failed: "
                    f"{exc}"
                ),
                target_type,
            )

        # ----------------------------------------------------
        # SELECT PIPELINE
        # ----------------------------------------------------

        try:

            if target_type == "url":
                return _run_url_pipeline(value)

            if target_type == "document":
                return _run_document_pipeline(value)

            if target_type == "malware":
                return _run_malware_pipeline(value)

        except Exception as exc:

            return _error_result(
                (
                    "Unexpected investigation pipeline "
                    f"failure: {exc}"
                ),
                None,
            )

        # ----------------------------------------------------
        # UNSUPPORTED TYPE
        # ----------------------------------------------------

        return _error_result(
            f"Unsupported investigation target type: {target_type}",
            target_type,
        )

    except Exception as exc:

        return _error_result(
            (
                "Unexpected investigation pipeline "
                f"failure: {exc}"
            )
        )

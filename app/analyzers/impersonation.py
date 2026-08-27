from __future__ import annotations

from urllib.parse import urlparse

import tldextract


# =========================================
# KNOWN BRANDS
# =========================================

BRANDS = {
    "paypal": {
        "official_domains": {
            "paypal.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },

    "google": {
        "official_domains": {
            "google.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },

    "microsoft": {
        "official_domains": {
            "microsoft.com",
            "live.com",
            "office.com",
            "outlook.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },

    "apple": {
        "official_domains": {
            "apple.com",
            "icloud.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },

    "amazon": {
        "official_domains": {
            "amazon.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },

    "github": {
        "official_domains": {
            "github.com",
        },
        "suspicious_terms": {
            "login",
            "secure",
            "security",
            "verify",
            "verification",
            "account",
            "support",
            "update",
            "signin",
            "sign-in",
        },
    },
}


# =========================================
# LOOKALIKE CHARACTER MAP
# =========================================

LOOKALIKE_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
    }
)


# =========================================
# HELPERS
# =========================================

def _registered_domain(
    hostname: str,
) -> str:
    """
    Return the registrable domain.

    Example:

        paypal.com.attacker.com
        -> attacker.com
    """

    if not hostname:
        return ""

    extracted = tldextract.extract(
        hostname
    )

    if not extracted.domain or not extracted.suffix:
        return hostname.lower()

    return (
        f"{extracted.domain.lower()}."
        f"{extracted.suffix.lower()}"
    )


def _subdomains(
    hostname: str,
) -> list[str]:
    """
    Return subdomain components.
    """

    if not hostname:
        return []

    extracted = tldextract.extract(
        hostname
    )

    if not extracted.subdomain:
        return []

    return [
        part.lower()
        for part in extracted.subdomain.split(".")
        if part
    ]


def _looks_like_brand(
    value: str,
    brand: str,
) -> bool:
    """
    Detect simple lookalike substitutions.

    Example:

        paypa1 -> paypal
        g00gle -> google
    """

    if not value:
        return False

    normalized = (
        value.lower()
        .translate(LOOKALIKE_MAP)
    )

    return normalized == brand.lower()


def _brand_in_hostname(
    hostname: str,
    brand: str,
) -> bool:
    """
    Check whether a brand appears as a
    hostname component.
    """

    if not hostname:
        return False

    components = [
        part.lower()
        for part in hostname.split(".")
        if part
    ]

    return brand.lower() in components


def _suspicious_brand_terms(
    hostname: str,
    brand: str,
    terms: set[str],
) -> list[str]:
    """
    Detect suspicious combinations of a known brand
    and security/action terms anywhere in the hostname.

    Examples:

        paypal-login.example.com
        secure-paypal.example.com
        paypal-security.example.com
        google-verify.example.net

    This function only inspects hostname labels.

    It does NOT inspect the URL path.
    """

    if not hostname:
        return []

    hostname_lower = hostname.lower()

    labels = [
        label
        for label in hostname_lower.split(".")
        if label
    ]

    if not labels:
        return []

    brand_lower = brand.lower()

    # The hostname must contain the brand.
    if not any(
        brand_lower in label
        for label in labels
    ):
        return []

    found: list[str] = []

    for term in terms:

        term_lower = term.lower()

        # Do not treat the brand itself as a
        # suspicious term.
        if term_lower == brand_lower:
            continue

        for label in labels:

            if term_lower in label:
                found.append(term_lower)
                break

    return sorted(
        set(found)
    )


# =========================================
# MAIN ANALYZER
# =========================================

def analyze_impersonation(
    url: str,
) -> dict:
    """
    Analyze a URL for known-brand impersonation.

    Detects:

    1. Official brand domains
    2. Lookalike domains
    3. Brand names inside foreign subdomains
    4. Brand + suspicious security/action wording
    5. Brand deception inside URL user-info
    6. Ordinary brand mentions in URL paths

    A brand appearing only in a URL path is NOT
    automatically considered impersonation.
    """

    result = {
        "checked": True,
        "suspicious": False,
        "brand": None,
        "domain": None,
        "registered_domain": None,
        "score": 0,
        "indicators": [],
    }

    # =========================================
    # PARSE URL
    # =========================================

    try:
        parsed = urlparse(url)

    except Exception:
        result["checked"] = False
        result["indicators"].append(
            "URL parsing failed"
        )
        return result

    hostname = (
        parsed.hostname or ""
    ).lower()

    if not hostname:
        result["checked"] = False
        result["indicators"].append(
            "URL does not contain a hostname"
        )
        return result

    registered_domain = _registered_domain(
        hostname
    )

    subdomains = _subdomains(
        hostname
    )

    result["domain"] = hostname

    result["registered_domain"] = (
        registered_domain
    )

    # =========================================
    # USER-INFO DECEPTION
    # =========================================

    username = parsed.username

    if username:

        username_lower = (
            username.lower()
        )

        for brand in BRANDS:

            if brand in username_lower:

                result["suspicious"] = True
                result["brand"] = brand

                result["score"] = max(
                    result["score"],
                    40,
                )

                result["indicators"].append(
                    "Brand appears in URL "
                    "user-information before the "
                    "actual destination domain"
                )

                result["indicators"].append(
                    f"Actual destination domain is "
                    f"{registered_domain}"
                )

                break

    # =========================================
    # BRAND ANALYSIS
    # =========================================

    for brand, config in BRANDS.items():

        official_domains = config[
            "official_domains"
        ]

        suspicious_terms = config[
            "suspicious_terms"
        ]

        # -----------------------------------------
        # Official domain
        # -----------------------------------------

        if registered_domain in official_domains:
            continue

        # -----------------------------------------
        # Lookalike brand in hostname
        # -----------------------------------------

        hostname_components = [
            part.lower()
            for part in hostname.split(".")
            if part
        ]

        for component in hostname_components:

            if _looks_like_brand(
                component,
                brand,
            ):

                result["suspicious"] = True
                result["brand"] = brand

                result["score"] = max(
                    result["score"],
                    40,
                )

                result["indicators"].append(
                    f"Domain uses lookalike "
                    f"characters for brand: {brand}"
                )

                break

        # -----------------------------------------
        # Brand appears in foreign subdomain
        # -----------------------------------------

        if (
            brand in subdomains
            and registered_domain
            not in official_domains
        ):

            result["suspicious"] = True
            result["brand"] = brand

            result["score"] = max(
                result["score"],
                40,
            )

            result["indicators"].append(
                f"Brand appears in a subdomain "
                f"outside the official {brand} domain"
            )

            continue

        # -----------------------------------------
        # Brand + suspicious action term
        # -----------------------------------------

        suspicious_terms_found = (
            _suspicious_brand_terms(
                hostname,
                brand,
                suspicious_terms,
            )
        )

        if suspicious_terms_found:

            result["suspicious"] = True
            result["brand"] = brand

            result["score"] = max(
                result["score"],
                30,
            )

            for term in suspicious_terms_found:

                result["indicators"].append(
                    "Domain combines a known brand "
                    f"with suspicious action terms: "
                    f"{brand} + {term}"
                )

    # =========================================
    # SPECIAL CASE:
    # BRAND + EXTRA SUBDOMAIN STRUCTURE
    # =========================================

    if result["suspicious"]:

        brand = result["brand"]

        if brand:

            if (
                len(subdomains) >= 2
                and brand in subdomains
            ):

                indicator = (
                    "Brand-related domain uses "
                    "additional subdomain structure"
                )

                if indicator not in (
                    result["indicators"]
                ):

                    result["indicators"].append(
                        indicator
                    )

    # =========================================
    # DEDUPLICATE INDICATORS
    # =========================================

    result["indicators"] = list(
        dict.fromkeys(
            result["indicators"]
        )
    )

    # =========================================
    # FINAL NORMALIZATION
    # =========================================

    if not result["suspicious"]:

        result["brand"] = None
        result["score"] = 0

    return result

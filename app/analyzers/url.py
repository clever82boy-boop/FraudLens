from urllib.parse import urlparse
import ipaddress


# =========================================
# URL ANALYZER
# =========================================

def analyze_url(url: str) -> dict:
    """
    Analyze the structural characteristics of a URL.

    This analyzer does NOT decide whether a website
    is fraudulent. It only collects URL-level signals
    that the risk engine can evaluate later.
    """

    result = {
        "url": url,
        "normalized_url": None,
        "valid": False,
        "domain": None,
        "uses_https": False,
        "is_ip_address": False,
        "risk_score": 0,
        "indicators": [],
    }

    # =========================================
    # INPUT VALIDATION
    # =========================================

    if not isinstance(url, str):
        result["indicators"].append(
            "Invalid URL"
        )
        return result

    original_url = url.strip()

    if not original_url:
        result["indicators"].append(
            "Invalid URL"
        )
        return result

    # =========================================
    # NORMALIZE URL
    # =========================================

    if original_url.startswith(
        ("http://", "https://")
    ):
        normalized_url = original_url
    else:
        normalized_url = (
            "https://" + original_url
        )

    result["normalized_url"] = normalized_url

    # =========================================
    # PARSE URL
    # =========================================

    try:
        parsed = urlparse(
            normalized_url
        )
    except ValueError:
        result["indicators"].append(
            "Invalid URL"
        )
        return result

    if not parsed.netloc:
        result["indicators"].append(
            "Invalid URL"
        )
        return result

    # =========================================
    # EXTRACT HOSTNAME
    # =========================================

    try:
        domain = parsed.hostname
    except ValueError:
        result["indicators"].append(
            "Invalid URL"
        )
        return result

    if not domain:
        result["indicators"].append(
            "No domain detected"
        )
        return result

    domain = domain.lower().rstrip(".")

    # =========================================
    # HOSTNAME VALIDATION
    # =========================================

    hostname_parts = domain.split(".")

    if any(
        not part
        for part in hostname_parts
    ):
        result["indicators"].append(
            "Invalid hostname"
        )
        return result

    for part in hostname_parts:
        if (
            part.startswith("-")
            or part.endswith("-")
            or not all(
                character.isalnum()
                or character == "-"
                for character in part
            )
        ):
            result["indicators"].append(
                "Invalid hostname"
            )
            return result

    if not any(
        character.isalnum()
        for character in domain
    ):
        result["indicators"].append(
            "Invalid hostname"
        )
        return result

    result["valid"] = True
    result["domain"] = domain


    # =========================================
    # HTTPS
    # =========================================

    result["uses_https"] = (
        parsed.scheme.lower() == "https"
    )

    if not result["uses_https"]:
        result["risk_score"] += 10

        result["indicators"].append(
            "Website does not use HTTPS"
        )

    # =========================================
    # IP ADDRESS
    # =========================================

    try:
        ipaddress.ip_address(domain)

        result["is_ip_address"] = True

    except ValueError:
        result["is_ip_address"] = False

    if result["is_ip_address"]:
        result["risk_score"] += 25

        result["indicators"].append(
            "URL uses an IP address instead of a normal domain"
        )

    # =========================================
    # URL COMPONENTS
    # =========================================

    hostname = domain
    path = parsed.path.lower()
    query = parsed.query.lower()

    # =========================================
    # SENSITIVE PATH TERMS
    # =========================================

    sensitive_terms = {
        "login",
        "signin",
        "sign-in",
        "account",
        "password",
        "wallet",
        "checkout",
        "payment",
        "verify",
        "verification",
        "reset-password",
    }

    matched_sensitive = sorted(
        {
            term
            for term in sensitive_terms
            if term in path
        }
    )

    if matched_sensitive:
        result["indicators"].append(
            "Sensitive path detected: "
            + ", ".join(matched_sensitive)
        )

    # =========================================
    # HIGH-RISK LANGUAGE
    # =========================================

    high_risk_terms = {
        "urgent",
        "suspended",
        "suspension",
        "limited",
        "claim-now",
        "free-money",
        "bonus",
        "giveaway",
        "airdrop",
    }

    matched_high_risk = sorted(
        {
            term
            for term in high_risk_terms
            if term in path
            or term in query
        }
    )

    if matched_high_risk:

        points = min(
            len(matched_high_risk) * 5,
            15,
        )

        result["risk_score"] += points

        result["indicators"].append(
            "Potentially deceptive URL language detected: "
            + ", ".join(matched_high_risk)
        )

    # =========================================
    # EXCESSIVE SUBDOMAINS
    # =========================================

    hostname_parts = [
        part
        for part in hostname.split(".")
        if part
    ]

    if len(hostname_parts) >= 5:

        result["risk_score"] += 5

        result["indicators"].append(
            "Unusually deep subdomain structure"
        )

    # =========================================
    # EMBEDDED USER INFORMATION
    # =========================================

    if parsed.username or parsed.password:

        result["risk_score"] += 15

        result["indicators"].append(
            "URL contains embedded username or password information"
        )

    # =========================================
    # PUNYCODE
    # =========================================

    if any(
        label.startswith("xn--")
        for label in hostname.split(".")
    ):

        result["risk_score"] += 10

        result["indicators"].append(
            "Domain uses Punycode"
        )

    # =========================================
    # LONG URL
    # =========================================

    if len(normalized_url) > 250:

        result["risk_score"] += 5

        result["indicators"].append(
            "Unusually long URL"
        )

    # =========================================
    # MANY QUERY PARAMETERS
    # =========================================

    if query:

        parameter_count = len(
            query.split("&")
        )

        if parameter_count >= 8:

            result["risk_score"] += 5

            result["indicators"].append(
                "URL contains an unusually large number of parameters"
            )

    # =========================================
    # FINAL SCORE
    # =========================================

    result["risk_score"] = min(
        max(
            result["risk_score"],
            0,
        ),
        100,
    )

    return result

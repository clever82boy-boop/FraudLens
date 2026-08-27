from __future__ import annotations

import time
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.security.network import UnsafeNetworkTarget, validate_url


USER_AGENT = (
    "FraudLens/0.3 "
    "(security research; public-page analysis)"
)


def _safe_url(value: str) -> str:
    """
    Validate the initial URL before any network connection.
    """

    if not isinstance(value, str):
        raise UnsafeNetworkTarget(
            "Website URL must be a string."
        )

    value = value.strip()

    if not value:
        raise UnsafeNetworkTarget(
            "Website URL is empty."
        )

    parsed = urlparse(value)

    if parsed.scheme.lower() not in (
        "http",
        "https",
    ):
        raise UnsafeNetworkTarget(
            "Only HTTP and HTTPS targets are allowed."
        )

    if not parsed.hostname:
        raise UnsafeNetworkTarget(
            "Website URL has no hostname."
        )

    validate_url(value)

    return value


def analyze_website(url: str) -> dict:
    """
    Perform passive analysis of a publicly accessible webpage.

    Network access is restricted to publicly routable destinations.
    Redirects are followed only when the destination is also safe.

    This analyzer does not:
    - submit forms
    - log in
    - execute JavaScript
    - interact with payment systems
    """

    result = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "final_url": None,
        "redirect_count": 0,
        "response_time_ms": None,
        "content_type": None,
        "title": None,
        "forms": 0,
        "password_fields": 0,
        "payment_keywords": [],
        "external_domains": [],
        "errors": [],
    }

    headers = {
        "User-Agent": USER_AGENT
    }

    try:
        initial_url = _safe_url(url)

        start_time = time.perf_counter()

        with httpx.Client(
            headers=headers,
            timeout=10,
            follow_redirects=False,
        ) as client:

            current_url = initial_url
            redirect_count = 0

            while True:
                # ------------------------------------------------
                # Validate EVERY destination before connecting.
                # ------------------------------------------------

                validate_url(current_url)

                response = client.get(
                    current_url,
                )

                # ------------------------------------------------
                # REDIRECT HANDLING
                # ------------------------------------------------

                if response.is_redirect:
                    location = response.headers.get(
                        "location"
                    )

                    if not location:
                        break

                    next_url = urljoin(
                        current_url,
                        location,
                    )

                    # Validate the redirect destination before
                    # another request can occur.
                    validate_url(next_url)

                    redirect_count += 1

                    if redirect_count > 20:
                        raise UnsafeNetworkTarget(
                            "Website exceeded the maximum redirect limit."
                        )

                    current_url = next_url
                    continue

                break

        end_time = time.perf_counter()

        result["reachable"] = True
        result["status_code"] = response.status_code
        result["final_url"] = str(response.url)
        result["redirect_count"] = redirect_count

        result["response_time_ms"] = round(
            (end_time - start_time) * 1000
        )

        result["content_type"] = (
            response.headers.get("content-type")
        )

        # --------------------------------------------------------
        # ONLY PARSE HTML
        # --------------------------------------------------------

        if "text/html" not in (
            result["content_type"] or ""
        ).lower():
            return result

        soup = BeautifulSoup(
            response.text,
            "html.parser",
        )

        # --------------------------------------------------------
        # PAGE TITLE
        # --------------------------------------------------------

        if soup.title and soup.title.string:
            result["title"] = (
                soup.title.string.strip()[:200]
            )

        # --------------------------------------------------------
        # FORMS
        # --------------------------------------------------------

        forms = soup.find_all("form")

        result["forms"] = len(forms)

        # --------------------------------------------------------
        # PASSWORD FIELDS
        # --------------------------------------------------------

        password_fields = soup.find_all(
            "input",
            attrs={"type": "password"},
        )

        result["password_fields"] = len(
            password_fields
        )

        # --------------------------------------------------------
        # PAYMENT KEYWORDS
        # --------------------------------------------------------

        page_text = soup.get_text(
            " ",
            strip=True,
        ).lower()

        payment_terms = [
            "credit card",
            "debit card",
            "bank transfer",
            "wire transfer",
            "bitcoin",
            "crypto",
            "wallet",
            "payment",
            "deposit",
            "withdraw",
        ]

        result["payment_keywords"] = [
            term
            for term in payment_terms
            if term in page_text
        ]

        # --------------------------------------------------------
        # EXTERNAL DOMAINS
        # --------------------------------------------------------

        base_domain = (
            urlparse(
                str(response.url)
            )
            .netloc
            .lower()
        )

        external_domains = set()

        for tag in soup.find_all(
            [
                "a",
                "script",
                "iframe",
                "img",
                "link",
            ]
        ):

            attribute = (
                "href"
                if tag.name in [
                    "a",
                    "link",
                ]
                else "src"
            )

            value = tag.get(
                attribute
            )

            if not value:
                continue

            absolute_url = urljoin(
                str(response.url),
                value,
            )

            parsed = urlparse(
                absolute_url
            )

            if parsed.scheme not in (
                "http",
                "https",
            ):
                continue

            external_domain = (
                parsed.netloc.lower()
            )

            if (
                external_domain
                and external_domain != base_domain
            ):
                external_domains.add(
                    external_domain
                )

        result["external_domains"] = sorted(
            external_domains
        )[:30]

    except UnsafeNetworkTarget as error:
        result["errors"].append(
            f"Unsafe network target blocked: {error}"
        )

    except httpx.TimeoutException:
        result["errors"].append(
            "Website request timed out."
        )

    except httpx.HTTPError as error:
        result["errors"].append(
            f"HTTP request failed: {error}"
        )

    except Exception as error:
        result["errors"].append(
            f"Website analysis failed: {error}"
        )

    return result

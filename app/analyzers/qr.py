"""
FraudLens QR / Quishing Analyzer

Purpose:
    Decode QR codes from images and extract the
    embedded payload.

The analyzer does NOT decide whether the decoded
URL is malicious. It only extracts the QR content.

The extracted URL should then be passed through
the normal FraudLens investigation pipeline.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import cv2


# =========================================
# URL PATTERN
# =========================================

URL_PATTERN = re.compile(
    r"^(?:https?://|www\.)",
    re.IGNORECASE,
)


# =========================================
# HELPERS
# =========================================

def _clean_payload(payload: str) -> str:
    """
    Clean whitespace and common QR payload noise.
    """

    if not payload:
        return ""

    return payload.strip()


def _looks_like_url(value: str) -> bool:
    """
    Determine whether a decoded QR payload looks
    like a URL.
    """

    if not value:
        return False

    value = value.strip()

    if URL_PATTERN.match(value):
        return True

    # Handle bare domains such as:
    # example.com
    if " " not in value and "." in value:
        try:
            parsed = urlparse(
                f"https://{value}"
            )

            return bool(
                parsed.netloc
                and "." in parsed.netloc
            )

        except Exception:
            return False

    return False


def _normalize_url(value: str) -> str:
    """
    Convert a bare domain into an HTTPS URL.

    Example:

        example.com

    becomes:

        https://example.com
    """

    value = value.strip()

    if value.lower().startswith(
        ("http://", "https://")
    ):
        return value

    if value.lower().startswith("www."):
        return f"https://{value}"

    return f"https://{value}"


# =========================================
# QR DECODER
# =========================================

def decode_qr(image_path: str) -> dict:
    """
    Decode QR codes from an image.

    Parameters
    ----------
    image_path:
        Path to the image containing the QR code.

    Returns
    -------
    dict

    Example:

    {
        "success": True,
        "found": True,
        "count": 1,
        "payloads": [
            "https://example.com"
        ],
        "urls": [
            "https://example.com"
        ],
        "non_url_payloads": [],
        "indicators": []
    }
    """

    result = {
        "success": False,
        "found": False,
        "count": 0,
        "payloads": [],
        "urls": [],
        "non_url_payloads": [],
        "indicators": [],
        "error": None,
    }

    # =========================================
    # LOAD IMAGE
    # =========================================

    try:
        image = cv2.imread(image_path)

    except Exception as error:
        result["error"] = (
            f"Failed to read image: {error}"
        )

        return result

    if image is None:
        result["error"] = (
            "Could not read the supplied image."
        )

        return result

    # =========================================
    # CREATE QR DETECTOR
    # =========================================

    try:
        detector = cv2.QRCodeDetector()

    except Exception as error:
        result["error"] = (
            f"QR detector initialization failed: "
            f"{error}"
        )

        return result

    payloads: list[str] = []

    # =========================================
    # TRY MULTIPLE QR CODES
    # =========================================

    try:

        multi_result = (
            detector.detectAndDecodeMulti(
                image
            )
        )

        if multi_result:

            retval = multi_result[0]

            decoded_info = (
                multi_result[1]
                if len(multi_result) > 1
                else []
            )

            if retval and decoded_info:

                for payload in decoded_info:

                    payload = _clean_payload(
                        payload
                    )

                    if payload:
                        payloads.append(
                            payload
                        )

    except Exception:
        # Some OpenCV versions have inconsistent
        # support for detectAndDecodeMulti.
        pass

    # =========================================
    # FALLBACK: SINGLE QR
    # =========================================

    if not payloads:

        try:

            data, points, _ = (
                detector.detectAndDecode(
                    image
                )
            )

            data = _clean_payload(data)

            if data:
                payloads.append(data)

        except Exception as error:

            result["error"] = (
                f"QR decoding failed: {error}"
            )

            return result

    # =========================================
    # REMOVE DUPLICATES
    # =========================================

    unique_payloads = []

    seen = set()

    for payload in payloads:

        if payload in seen:
            continue

        seen.add(payload)

        unique_payloads.append(
            payload
        )

    payloads = unique_payloads

    # =========================================
    # NO QR FOUND
    # =========================================

    if not payloads:

        result["success"] = True
        result["found"] = False
        result["count"] = 0

        result["indicators"].append(
            "No readable QR code detected."
        )

        return result

    # =========================================
    # CLASSIFY PAYLOADS
    # =========================================

    urls = []
    non_url_payloads = []

    for payload in payloads:

        if _looks_like_url(payload):

            urls.append(
                _normalize_url(payload)
            )

        else:

            non_url_payloads.append(
                payload
            )

    # =========================================
    # RESULT
    # =========================================

    result["success"] = True
    result["found"] = True
    result["count"] = len(payloads)
    result["payloads"] = payloads
    result["urls"] = urls
    result["non_url_payloads"] = (
        non_url_payloads
    )

    # =========================================
    # QR INDICATORS
    # =========================================

    if urls:

        result["indicators"].append(
            f"QR code contains {len(urls)} URL"
            f"{'s' if len(urls) != 1 else ''}."
        )

    if non_url_payloads:

        result["indicators"].append(
            "QR code contains a non-URL payload."
        )

    if len(payloads) > 1:

        result["indicators"].append(
            f"Multiple QR payloads detected: "
            f"{len(payloads)}."
        )

    return result


# =========================================
# SINGLE URL HELPER
# =========================================

def decode_qr_url(
    image_path: str,
) -> str | None:
    """
    Convenience helper.

    Returns the first URL found inside a QR code.

    Returns None if no URL is found.
    """

    result = decode_qr(image_path)

    urls = result.get(
        "urls",
        [],
    )

    if not urls:
        return None

    return urls[0]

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
from pathlib import Path
from urllib.parse import urlparse

import cv2


# =========================================
# RESOURCE LIMITS
# =========================================

MAX_QR_IMAGE_SIZE = 10 * 1024 * 1024
MAX_QR_IMAGE_PIXELS = 25_000_000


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

def _clean_payload(
    payload: str,
) -> str:
    """
    Clean whitespace and common QR payload noise.
    """

    if not payload:
        return ""

    return payload.strip()


def _looks_like_url(
    value: str,
) -> bool:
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


def _normalize_url(
    value: str,
) -> str:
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

def decode_qr(
    image_path: str,
) -> dict:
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
        "indicators": [],
        "error": None,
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
    # LOAD IMAGE METADATA
    # =========================================

    path = Path(image_path)

    try:

        if not path.exists():

            result["error"] = (
                "Image file does not exist."
            )

            return result

        if not path.is_file():

            result["error"] = (
                "Image path is not a regular file."
            )

            return result

        file_size = path.stat().st_size

        if file_size == 0:

            result["error"] = (
                "Image file is empty."
            )

            return result

        # -------------------------------------
        # FILE SIZE LIMIT
        # -------------------------------------

        if file_size > MAX_QR_IMAGE_SIZE:

            result["error"] = (
                "Image exceeds the QR analysis "
                "size limit of "
                f"{MAX_QR_IMAGE_SIZE // (1024 * 1024)} MB."
            )

            return result

    except OSError as error:

        result["error"] = (
            f"Unable to read image metadata: {error}"
        )

        return result

    # =========================================
    # READ IMAGE
    # =========================================

    try:

        image = cv2.imread(
            str(path)
        )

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
    # IMAGE DIMENSION LIMIT
    # =========================================

    try:

        height, width = image.shape[:2]

        pixel_count = (
            int(width)
            * int(height)
        )

    except Exception as error:

        result["error"] = (
            "Unable to determine image dimensions: "
            f"{error}"
        )

        return result

    if pixel_count > MAX_QR_IMAGE_PIXELS:

        result["error"] = (
            "Image exceeds the QR analysis "
            "pixel limit of "
            f"{MAX_QR_IMAGE_PIXELS:,} pixels."
        )

        return result

    # =========================================
    # CREATE QR DETECTOR
    # =========================================

    try:

        detector = cv2.QRCodeDetector()

    except Exception as error:

        result["error"] = (
            "QR detector initialization failed: "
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

        # Multi-QR detection failure should not
        # prevent the single-QR fallback.
        pass

    # =========================================
    # SINGLE QR FALLBACK
    # =========================================

    if not payloads:

        try:

            decoded, points, _ = (
                detector.detectAndDecode(
                    image
                )
            )

            decoded = _clean_payload(
                decoded
            )

            if decoded:
                payloads.append(
                    decoded
                )

        except Exception as error:

            result["error"] = (
                "QR decoding failed: "
                f"{error}"
            )

            return result

    # =========================================
    # REMOVE DUPLICATES
    # =========================================

    payloads = list(
        dict.fromkeys(
            payloads
        )
    )

    # =========================================
    # NO QR FOUND
    # =========================================

    if not payloads:

        result["success"] = True
        result["found"] = False
        result["count"] = 0

        return result

    # =========================================
    # CLASSIFY PAYLOADS
    # =========================================

    urls: list[str] = []
    non_url_payloads: list[str] = []

    for payload in payloads:

        if _looks_like_url(
            payload
        ):

            urls.append(
                _normalize_url(
                    payload
                )
            )

        else:

            non_url_payloads.append(
                payload
            )

    # =========================================
    # UNIQUE RESULTS
    # =========================================

    urls = list(
        dict.fromkeys(
            urls
        )
    )

    non_url_payloads = list(
        dict.fromkeys(
            non_url_payloads
        )
    )

    # =========================================
    # INDICATORS
    # =========================================

    indicators: list[str] = []

    if urls:

        indicators.append(
            "QR code contains URL payload."
        )

    if len(urls) > 1:

        indicators.append(
            "Image contains multiple QR URL payloads."
        )

    if non_url_payloads:

        indicators.append(
            "QR code contains non-URL payload."
        )

    # =========================================
    # FINAL RESULT
    # =========================================

    result["success"] = True
    result["found"] = True
    result["count"] = len(payloads)
    result["payloads"] = payloads
    result["urls"] = urls
    result["non_url_payloads"] = (
        non_url_payloads
    )
    result["indicators"] = indicators

    return result

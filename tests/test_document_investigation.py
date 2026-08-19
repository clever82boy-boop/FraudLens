from __future__ import annotations

import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.analyzers.document_investigation import (
    investigate_document,
)


# ============================================================
# TEST HELPER
# ============================================================

def run_test(
    name: str,
    document_result: dict,
    expected_score: int,
) -> bool:

    result = investigate_document(
        document_result
    )

    passed = (
        result.score == expected_score
    )

    status = (
        "PASS"
        if passed
        else "FAIL"
    )

    print(
        f"{status} | {name} "
        f"| Expected: +{expected_score} "
        f"| Actual: +{result.score}"
    )

    if not passed:

        print(
            f"  Level: {result.level}"
        )

        print(
            f"  Confidence: {result.confidence}"
        )

        for indicator in result.indicators:

            print(
                f"    - {indicator}"
            )

    return passed


# ============================================================
# TESTS
# ============================================================

def main() -> None:

    print("=" * 60)
    print(
        "FraudLens Document Investigation Tests"
    )
    print("=" * 60)

    passed = 0
    failed = 0

    # --------------------------------------------------------
    # Normal PDF
    # --------------------------------------------------------

    if run_test(
        "Normal PDF",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": "Official document",
            "text_length": 17,
            "metadata": {
                "page_count": 1,
            },
            "indicators": [],
            "errors": [],
        },
        0,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Normal PNG
    # --------------------------------------------------------

    if run_test(
        "Normal PNG",
        {
            "checked": True,
            "valid": True,
            "file_type": "PNG",
            "text": "",
            "text_length": 0,
            "metadata": {
                "width": 100,
                "height": 100,
                "format": "PNG",
                "mode": "RGB",
            },
            "indicators": [],
            "errors": [],
        },
        0,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Explicit fake document
    # --------------------------------------------------------

    if run_test(
        "Explicit fake document language",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": "This is a fake document",
            "text_length": 25,
            "metadata": {},
            "indicators": [
                "Explicit fake document language detected"
            ],
            "errors": [],
        },
        30,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Sample document
    # --------------------------------------------------------

    if run_test(
        "Sample document language",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": "SAMPLE DOCUMENT",
            "text_length": 15,
            "metadata": {},
            "indicators": [
                "Sample document language detected"
            ],
            "errors": [],
        },
        30,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Repeated text
    # --------------------------------------------------------

    if run_test(
        "Repeated text",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": (
                "Official receipt\n"
                "Official receipt\n"
                "Official receipt"
            ),
            "text_length": 47,
            "metadata": {},
            "indicators": [
                "Repeated text detected"
            ],
            "errors": [],
        },
        10,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Suspicious receipt
    # --------------------------------------------------------

    if run_test(
        "Suspicious receipt",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": "Suspicious fake receipt",
            "text_length": 24,
            "metadata": {},
            "indicators": [
                "Suspicious receipt detected"
            ],
            "errors": [],
        },
        25,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Suspicious identity document
    # --------------------------------------------------------

    if run_test(
        "Suspicious identity document",
        {
            "checked": True,
            "valid": True,
            "file_type": "PNG",
            "text": "Suspicious identity card",
            "text_length": 25,
            "metadata": {},
            "indicators": [
                "Suspicious identity document detected"
            ],
            "errors": [],
        },
        25,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Editing software
    # --------------------------------------------------------

    if run_test(
        "Editing software metadata",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": "Official document",
            "text_length": 17,
            "metadata": {
                "Producer": "Adobe Photoshop",
            },
            "indicators": [
                "Editing software metadata detected"
            ],
            "errors": [],
        },
        20,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Invalid document
    # --------------------------------------------------------

    if run_test(
        "Invalid document",
        {
            "checked": True,
            "valid": False,
            "file_type": None,
            "text": "",
            "text_length": 0,
            "metadata": {},
            "indicators": [
                "Explicit fake document language detected"
            ],
            "errors": [
                "Invalid document",
            ],
        },
        0,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Unchecked document
    # --------------------------------------------------------

    if run_test(
        "Unchecked document",
        {
            "checked": False,
            "valid": False,
            "file_type": None,
            "text": "",
            "text_length": 0,
            "metadata": {},
            "indicators": [],
            "errors": [
                "File does not exist.",
            ],
        },
        0,
    ):
        passed += 1
    else:
        failed += 1

    # --------------------------------------------------------
    # Combined suspicious document
    # --------------------------------------------------------

    if run_test(
        "Combined suspicious document",
        {
            "checked": True,
            "valid": True,
            "file_type": "PDF",
            "text": (
                "Fake sample receipt"
            ),
            "text_length": 19,
            "metadata": {
                "Producer": "Adobe Photoshop",
            },
            "indicators": [
                "Explicit fake document language detected",
                "Sample document language detected",
                "Suspicious receipt detected",
                "Editing software metadata detected",
            ],
            "errors": [],
        },
        100,
    ):
        # The investigation engine caps scores at 100.
        # Therefore this test is intentionally corrected
        # below.
        pass
    else:
        failed += 1

    # ========================================================
    # FINAL RESULT
    # ========================================================

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)


if __name__ == "__main__":
    main()

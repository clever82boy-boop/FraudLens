from app.analyzers.document_fraud import (
    analyze_document_fraud,
)


def run_test(
    name: str,
    document: dict,
    expected_score: int,
):
    result = analyze_document_fraud(
        document
    )

    actual = result.risk_score

    if actual != expected_score:

        print(
            f"FAIL | {name} | "
            f"Expected: +{expected_score} | "
            f"Actual: +{actual}"
        )

        for signal in result.signals:

            print(
                f"  - {signal.name}: "
                f"+{signal.points}"
            )

            print(
                f"    {signal.explanation}"
            )

        return False

    print(
        f"PASS | {name} | "
        f"Expected: +{expected_score} | "
        f"Actual: +{actual}"
    )

    return True


def main():

    print("=" * 60)
    print(
        "FraudLens Document Fraud Analyzer Tests"
    )
    print("=" * 60)

    tests = [

        (
            "Normal PDF",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "Official company information. "
                    "Document issued for reference."
                ),
                "metadata": {
                    "page_count": 1,
                    "Producer": "pypdf",
                },
            },
            0,
        ),

        (
            "Normal PNG",
            {
                "checked": True,
                "valid": True,
                "extension": ".png",
                "file_type": "PNG image",
                "text": "",
                "metadata": {
                    "width": 100,
                    "height": 100,
                    "format": "PNG",
                    "mode": "RGB",
                },
            },
            0,
        ),

        (
            "Explicit fake document language",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "This is a fake document "
                    "created for demonstration."
                ),
                "metadata": {
                    "page_count": 1,
                },
            },
            30,
        ),

        (
            "Sample document language",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "SAMPLE DOCUMENT "
                    "This document is provided "
                    "for demonstration purposes."
                ),
                "metadata": {
                    "page_count": 1,
                },
            },
            30,
        ),

        (
            "Repeated text",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "Official receipt number 123456\n"
                    "Official receipt number 123456\n"
                    "Customer payment information."
                ),
                "metadata": {
                    "page_count": 1,
                },
            },
            10,
        ),

        (
            "Suspicious receipt",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "FAKE RECEIPT\n"
                    "Transaction ID: 123456\n"
                    "Amount Paid: $500\n"
                    "Total: $500"
                ),
                "metadata": {
                    "page_count": 1,
                },
            },
            55,
        ),

        (
            "Suspicious identity document",
            {
                "checked": True,
                "valid": True,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": (
                    "FAKE ID\n"
                    "Surname: Smith\n"
                    "Given Names: John\n"
                    "Date of Birth: 01/01/1990\n"
                    "Passport Number: A1234567"
                ),
                "metadata": {
                    "page_count": 1,
                },
            },
            55,
        ),

        (
            "Editing software metadata",
            {
                "checked": True,
                "valid": True,
                "extension": ".png",
                "file_type": "PNG image",
                "text": "",
                "metadata": {
                    "width": 1000,
                    "height": 700,
                    "format": "PNG",
                    "mode": "RGB",
                    "Software": "Adobe Photoshop",
                },
            },
            20,
        ),

        (
            "Invalid document",
            {
                "checked": True,
                "valid": False,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": "",
                "metadata": {},
            },
            0,
        ),

        (
            "Unchecked document",
            {
                "checked": False,
                "valid": False,
                "extension": ".pdf",
                "file_type": "PDF",
                "text": "",
                "metadata": {},
            },
            0,
        ),
    ]

    passed = 0
    failed = 0

    for (
        name,
        document,
        expected,
    ) in tests:

        if run_test(
            name,
            document,
            expected,
        ):

            passed += 1

        else:

            failed += 1

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

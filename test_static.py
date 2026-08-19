from pathlib import Path

from app.malware.static import analyze_file_static


TEST_FILE = Path("fraudlens_static_test.txt")


def main():
    print("=" * 60)
    print("FraudLens Static Malware Test")
    print("=" * 60)

    if not TEST_FILE.exists():
        print(f"ERROR: Test file not found: {TEST_FILE.resolve()}")
        print()
        print("Create the test file first:")
        print(f"    {TEST_FILE}")
        return

    result = analyze_file_static(TEST_FILE)

    print(f"Checked: {result.get('checked')}")
    print(f"Filename: {result.get('filename')}")
    print(f"Size: {result.get('size')}")
    print(f"File type: {result.get('file_type')}")
    print(f"Category: {result.get('category')}")
    print(f"Extension: {result.get('extension')}")
    print(f"Entropy: {result.get('entropy')}")
    print(f"URLs: {result.get('urls')}")
    print(f"Domains: {result.get('domains')}")
    print(f"IPv4: {result.get('ipv4_addresses')}")
    print(
        f"Suspicious strings: "
        f"{result.get('suspicious_strings')}"
    )
    print(f"Indicators: {result.get('indicators')}")
    print(f"Error: {result.get('error')}")


if __name__ == "__main__":
    main()

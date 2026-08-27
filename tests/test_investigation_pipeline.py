from __future__ import annotations

import sys
from pathlib import Path


# ============================================================
# PROJECT ROOT
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from app.investigation.pipeline import (
    detect_target_type,
    investigate_target,
)


# ============================================================
# TEST HELPER
# ============================================================

def print_result(
    name: str,
    passed: bool,
) -> None:

    status = "PASS" if passed else "FAIL"

    print(
        f"{status} | {name}"
    )


# ============================================================
# URL DETECTION
# ============================================================

def test_https_url() -> None:

    result = detect_target_type(
        "https://example.com"
    )

    assert result == "url"

    print_result(
        "HTTPS URL detected",
        True,
    )


def test_http_url() -> None:

    result = detect_target_type(
        "http://example.com"
    )

    assert result == "url"

    print_result(
        "HTTP URL detected",
        True,
    )


def test_domain() -> None:

    result = detect_target_type(
        "example.com"
    )

    assert result == "url"

    print_result(
        "Domain detected as URL target",
        True,
    )


# ============================================================
# DOCUMENT DETECTION
# ============================================================

def test_pdf() -> None:

    result = detect_target_type(
        "/tmp/invoice.pdf"
    )

    assert result == "document"

    print_result(
        "PDF detected as document",
        True,
    )


def test_docx() -> None:

    result = detect_target_type(
        "/tmp/report.docx"
    )

    assert result == "document"

    print_result(
        "DOCX detected as document",
        True,
    )


def test_png() -> None:

    result = detect_target_type(
        "/tmp/image.png"
    )

    assert result == "document"

    print_result(
        "PNG detected as document",
        True,
    )


def test_jpeg() -> None:

    result = detect_target_type(
        "/tmp/photo.jpeg"
    )

    assert result == "document"

    print_result(
        "JPEG detected as document",
        True,
    )


# ============================================================
# WHITESPACE
# ============================================================

def test_whitespace_url() -> None:

    result = detect_target_type(
        "  https://example.com  "
    )

    assert result == "url"

    print_result(
        "Whitespace around URL handled",
        True,
    )


# ============================================================
# UNSUPPORTED TARGET
# ============================================================

def test_unsupported_file() -> None:

    result = detect_target_type(
        "/tmp/test.txt"
    )

    assert result is None

    print_result(
        "Unsupported file rejected",
        True,
    )


# ============================================================
# EMPTY TARGET
# ============================================================

def test_empty_target() -> None:

    result = detect_target_type(
        ""
    )

    assert result is None

    print_result(
        "Empty target rejected",
        True,
    )


# ============================================================
# NONE TARGET
# ============================================================

def test_none_target() -> None:

    result = detect_target_type(
        None
    )

    assert result is None

    print_result(
        "None target rejected",
        True,
    )


# ============================================================
# CASE HANDLING
# ============================================================

def test_uppercase_extension() -> None:

    result = detect_target_type(
        "/tmp/document.PDF"
    )

    assert result == "document"

    print_result(
        "Uppercase document extension handled",
        True,
    )


# ============================================================
# TOP-LEVEL PIPELINE HARDENING
# ============================================================

def test_missing_target_does_not_crash() -> None:

    result = investigate_target(None)

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["score"] == 0
    assert len(result["errors"]) > 0

    print_result(
        "Missing target safely rejected",
        True,
    )


def test_empty_target_does_not_crash() -> None:

    result = investigate_target("")

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["score"] == 0
    assert len(result["errors"]) > 0

    print_result(
        "Empty target safely rejected",
        True,
    )


def test_whitespace_target_does_not_crash() -> None:

    result = investigate_target("   ")

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["score"] == 0
    assert len(result["errors"]) > 0

    print_result(
        "Whitespace target safely rejected",
        True,
    )


def test_unsupported_target_does_not_crash() -> None:

    result = investigate_target(
        "/tmp/fraudlens.unknown"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["score"] == 0
    assert len(result["errors"]) > 0

    print_result(
        "Unsupported target safely rejected",
        True,
    )


def test_missing_malware_file_does_not_crash() -> None:

    result = investigate_target(
        "/tmp/fraudlens_missing_123456.exe"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert len(result["errors"]) > 0

    print_result(
        "Missing malware file safely handled",
        True,
    )


def test_missing_document_file_does_not_crash() -> None:

    result = investigate_target(
        "/tmp/fraudlens_missing_123456.pdf"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert len(result["errors"]) > 0

    print_result(
        "Missing document file safely handled",
        True,
    )


# ============================================================
# URL PIPELINE HARDENING
# ============================================================

def test_url_pipeline_survives_malformed_analyzer_results(
    monkeypatch,
) -> None:

    from app.investigation import pipeline

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        lambda url: {},
    )

    class BadAnalyzer:

        def __call__(self, *args, **kwargs):
            return object()

    monkeypatch.setattr(
        "app.analyzers.url.analyze_url",
        BadAnalyzer(),
    )

    result = investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert "checked" in result
    assert "errors" in result

    print_result(
        "URL pipeline survives malformed analyzer result",
        True,
    )


def test_url_pipeline_survives_reputation_exception(
    monkeypatch,
) -> None:

    from app.investigation import pipeline

    def exploding_reputation(url):
        raise RuntimeError(
            "forced reputation failure"
        )

    monkeypatch.setattr(
        pipeline,
        "_get_reputation_result",
        exploding_reputation,
    )

    result = investigate_target(
        "https://example.com"
    )

    assert isinstance(result, dict)
    assert "checked" in result
    assert "errors" in result

    print_result(
        "URL pipeline survives reputation failure",
        True,
    )


# ============================================================
# DOCUMENT PIPELINE HARDENING
# ============================================================

def test_document_pipeline_survives_engine_exception(
    monkeypatch,
) -> None:

    def exploding_document_engine(target):
        raise RuntimeError(
            "forced document engine failure"
        )

    monkeypatch.setattr(
        "app.risk.document_engine.analyze_document_file",
        exploding_document_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.pdf"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "document"
    assert len(result["errors"]) > 0

    print_result(
        "Document pipeline survives engine failure",
        True,
    )


def test_document_pipeline_rejects_non_dict_result(
    monkeypatch,
) -> None:

    def invalid_document_engine(target):
        return object()

    monkeypatch.setattr(
        "app.risk.document_engine.analyze_document_file",
        invalid_document_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.pdf"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "document"
    assert len(result["errors"]) > 0

    print_result(
        "Document pipeline rejects invalid engine result",
        True,
    )


def test_document_pipeline_survives_malformed_result(
    monkeypatch,
) -> None:

    def malformed_document_engine(target):
        return {
            "checked": True,
            "valid": True,
            "score": "not-a-number",
            "level": object(),
            "confidence": object(),
            "indicators": object(),
            "explanations": object(),
            "errors": object(),
            "file_name": object(),
            "file_type": object(),
        }

    monkeypatch.setattr(
        "app.risk.document_engine.analyze_document_file",
        malformed_document_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.pdf"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "document"
    assert isinstance(result["score"], int)
    assert isinstance(result["indicators"], list)
    assert isinstance(result["explanations"], list)
    assert isinstance(result["errors"], list)

    print_result(
        "Document pipeline survives malformed engine result",
        True,
    )


# ============================================================
# MALWARE PIPELINE HARDENING
# ============================================================

def test_malware_pipeline_survives_engine_exception(
    monkeypatch,
) -> None:

    def exploding_malware_engine(target):
        raise RuntimeError(
            "forced malware engine failure"
        )

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        exploding_malware_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.exe"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "malware"
    assert len(result["errors"]) > 0

    print_result(
        "Malware pipeline survives engine failure",
        True,
    )


def test_malware_pipeline_rejects_non_dict_result(
    monkeypatch,
) -> None:

    def invalid_malware_engine(target):
        return object()

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        invalid_malware_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.exe"
    )

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] == "malware"
    assert len(result["errors"]) > 0

    print_result(
        "Malware pipeline rejects invalid engine result",
        True,
    )


def test_malware_pipeline_survives_malformed_result(
    monkeypatch,
) -> None:

    def malformed_malware_engine(target):
        return {
            "checked": True,
            "status": "MALICIOUS",
            "score": "not-a-number",
            "confidence": object(),
            "indicators": object(),
            "static_indicators": object(),
            "suspicious_strings": object(),
            "urls": object(),
            "domains": object(),
            "ipv4_addresses": object(),
            "errors": object(),
            "entropy": "not-a-float",
            "malicious_count": "bad",
            "suspicious_count": None,
            "harmless_count": object(),
            "undetected_count": "bad",
            "timeout_count": object(),
            "md5": object(),
            "sha1": object(),
            "sha256": object(),
            "filename": object(),
            "file_type": object(),
            "category": object(),
            "extension": object(),
            "verdict": object(),
            "hashes": object(),
        }

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        malformed_malware_engine,
    )

    result = investigate_target(
        "/tmp/fraudlens_test.exe"
    )

    assert isinstance(result, dict)
    assert result["target_type"] == "malware"
    assert isinstance(result["score"], int)
    assert isinstance(result["indicators"], list)
    assert isinstance(result["explanations"], list)
    assert isinstance(result["errors"], list)
    assert isinstance(result["entropy"], float)
    assert isinstance(result["malicious_count"], int)
    assert isinstance(result["suspicious_count"], int)

    print_result(
        "Malware pipeline survives malformed engine result",
        True,
    )


# ============================================================
# TEST RUNNER
# ============================================================

def run_tests() -> None:

    print("=" * 60)

    print(
        "FraudLens Investigation Pipeline Tests"
    )

    print("=" * 60)

    tests = [
        test_https_url,
        test_http_url,
        test_domain,
        test_pdf,
        test_docx,
        test_png,
        test_jpeg,
        test_whitespace_url,
        test_unsupported_file,
        test_empty_target,
        test_none_target,
        test_uppercase_extension,
        test_document_pipeline_survives_engine_exception,
        test_document_pipeline_rejects_non_dict_result,
        test_document_pipeline_survives_malformed_result,
        test_malware_pipeline_survives_engine_exception,
        test_malware_pipeline_rejects_non_dict_result,
        test_malware_pipeline_survives_malformed_result,
    ]

    passed = 0
    failed = 0

    for test in tests:

        try:

            test()

            passed += 1

        except Exception as exc:

            failed += 1

            print(
                f"FAIL | {test.__name__} "
                f"raised "
                f"{type(exc).__name__}: {exc}"
            )

    print("=" * 60)

    print(
        f"RESULT: {passed} passed, "
        f"{failed} failed"
    )

    print("=" * 60)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    run_tests()

# ============================================================
# MALWARE / EXECUTABLE DETECTION
# ============================================================

def test_exe_target() -> None:
    result = detect_target_type(
        "/tmp/sample.exe"
    )

    assert result == "malware"

    print_result(
        "EXE detected as malware target",
        True,
    )


def test_dll_target() -> None:
    result = detect_target_type(
        "/tmp/sample.dll"
    )

    assert result == "malware"

    print_result(
        "DLL detected as malware target",
        True,
    )


def test_powershell_target() -> None:
    result = detect_target_type(
        "/tmp/script.ps1"
    )

    assert result == "malware"

    print_result(
        "PowerShell script detected as malware target",
        True,
    )


def test_msi_target() -> None:
    result = detect_target_type(
        "/tmp/installer.msi"
    )

    assert result == "malware"

    print_result(
        "MSI detected as malware target",
        True,
    )


def test_compound_executable_extension_is_malware() -> None:
    result = detect_target_type(
        "/tmp/invoice.pdf.exe"
    )

    assert result == "malware"


def test_document_inside_text_extension_is_unsupported() -> None:
    result = detect_target_type(
        "/tmp/report.docx.txt"
    )

    assert result is None


def test_document_inside_backup_extension_is_unsupported() -> None:
    result = detect_target_type(
        "/tmp/photo.jpg.bak"
    )

    assert result is None


def test_script_inside_text_extension_is_unsupported() -> None:
    result = detect_target_type(
        "/tmp/script.ps1.txt"
    )

    assert result is None


def test_archive_extension_is_not_url() -> None:
    result = detect_target_type(
        "archive.zip"
    )

    assert result is None


# ============================================================
# .COM AMBIGUITY
# ============================================================

def test_com_domain_is_url() -> None:
    result = detect_target_type(
        "example.com"
    )

    assert result == "url"

    print_result(
        ".com domain detected as URL",
        True,
    )


def test_real_com_file_is_malware(
    tmp_path: Path,
) -> None:

    target = tmp_path / "sample.com"

    target.write_bytes(
        b"MZ"
    )

    result = detect_target_type(
        str(target)
    )

    assert result == "malware"

    print_result(
        "Real .com file detected as malware",
        True,
    )


# ============================================================
# CASE HANDLING
# ============================================================

def test_uppercase_executable_extension() -> None:
    result = detect_target_type(
        "/tmp/sample.EXE"
    )

    assert result == "malware"

    print_result(
        "Uppercase executable extension handled",
        True,
    )


# ============================================================
# DIRECTORY SAFETY
# ============================================================

def test_executable_directory_not_file(
    tmp_path: Path,
) -> None:

    target = tmp_path / "folder.exe"

    target.mkdir()

    result = detect_target_type(
        str(target)
    )

    assert result == "malware"

    print_result(
        "Executable directory classified by extension",
        True,
    )


# ============================================================
# SIGNATURE / EXTENSION MISMATCH TESTS
# ============================================================

def test_pdf_with_pdf_signature_is_document(
    tmp_path: Path,
) -> None:

    target = tmp_path / "invoice.pdf"

    target.write_bytes(
        b"%PDF-1.7\n"
    )

    result = detect_target_type(
        str(target)
    )

    assert result == "document"

    print_result(
        "Real PDF with PDF signature detected as document",
        True,
    )


def test_pdf_with_pe_signature_is_malware(
    tmp_path: Path,
) -> None:

    target = tmp_path / "invoice.pdf"

    target.write_bytes(
        b"MZ"
    )

    result = detect_target_type(
        str(target)
    )

    assert result == "malware"

    print_result(
        "PDF extension with PE signature detected as malware",
        True,
    )


def test_exe_with_pe_signature_is_malware(
    tmp_path: Path,
) -> None:

    target = tmp_path / "program.exe"

    target.write_bytes(
        b"MZ"
    )

    result = detect_target_type(
        str(target)
    )

    assert result == "malware"

    print_result(
        "EXE with PE signature detected as malware",
        True,
    )


def test_exe_with_pdf_signature_is_document(
    tmp_path: Path,
) -> None:

    target = tmp_path / "program.exe"

    target.write_bytes(
        b"%PDF-1.7\n"
    )

    result = detect_target_type(
        str(target)
    )

    assert result == "document"

    print_result(
        "EXE extension with PDF signature detected as document",
        True,
    )

def test_malware_pipeline_missing_file_does_not_crash():
    result = investigate_target(
        "/tmp/fraudlens_definitely_missing.exe"
    )

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"
    assert isinstance(result.get("errors"), list)


def test_malware_pipeline_directory_does_not_crash(
    tmp_path: Path,
):
    target = tmp_path / "malware.exe"
    target.mkdir()

    result = investigate_target(
        str(target)
    )

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"
    assert isinstance(result.get("errors"), list)

def test_malware_pipeline_invalid_engine_result_does_not_crash(
    monkeypatch,
    tmp_path: Path,
):
    target = tmp_path / "sample.exe"
    target.write_bytes(
        b"MZ" + b"\x00" * 64
    )

    def fake_investigate_malware_file(_target):
        return "invalid malware result"

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        fake_investigate_malware_file,
    )

    result = investigate_target(
        str(target)
    )

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"
    assert result.get("checked") is False
    assert isinstance(result.get("errors"), list)
    assert result["errors"]


def test_malware_pipeline_none_engine_result_does_not_crash(
    monkeypatch,
    tmp_path: Path,
):
    target = tmp_path / "sample.exe"
    target.write_bytes(
        b"MZ" + b"\x00" * 64
    )

    def fake_investigate_malware_file(_target):
        return None

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        fake_investigate_malware_file,
    )

    result = investigate_target(
        str(target)
    )

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"
    assert result.get("checked") is False
    assert isinstance(result.get("errors"), list)
    assert result["errors"]

def test_malware_pipeline_engine_exception_does_not_crash(
    monkeypatch,
    tmp_path: Path,
):
    target = tmp_path / "crash.exe"

    target.write_bytes(
        b"MZ" + b"\x00" * 64
    )

    def fake_investigate_malware_file(_target):
        raise RuntimeError(
            "forced malware engine failure"
        )

    monkeypatch.setattr(
        "app.malware.intelligence.investigate_malware_file",
        fake_investigate_malware_file,
    )

    result = investigate_target(
        str(target)
    )

    assert isinstance(result, dict)
    assert result.get("checked") is False
    assert result.get("target_type") == "malware"
    assert isinstance(result.get("errors"), list)
    assert result["errors"]
    assert "forced malware engine failure" in result["errors"][0]

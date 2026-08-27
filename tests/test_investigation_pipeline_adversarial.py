from __future__ import annotations

from pathlib import Path

import pytest

from app.investigation.pipeline import investigate_target


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        " ",
        "\t",
        "\n",
        "   \t\n   ",
    ],
)
def test_empty_and_whitespace_targets_are_safe(target):
    result = investigate_target(target)

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] is None
    assert isinstance(result["errors"], list)
    assert result["errors"]


@pytest.mark.parametrize(
    "target",
    [
        "not-a-supported-target",
        "/tmp/file.xyz",
        "document.txt",
        "archive.zip",
    ],
)
def test_unsupported_targets_return_structured_error(target):
    result = investigate_target(target)

    assert isinstance(result, dict)
    assert result["checked"] is False
    assert result["target_type"] is None
    assert isinstance(result["errors"], list)
    assert result["errors"]


@pytest.mark.parametrize(
    "target",
    [
        "/tmp/fraudlens_missing_file.pdf",
        "/tmp/fraudlens_missing_file.exe",
        "/tmp/fraudlens_missing_file.docx",
    ],
)
def test_missing_files_do_not_crash(target):
    result = investigate_target(target)

    assert isinstance(result, dict)
    assert "errors" in result
    assert isinstance(result["errors"], list)


def test_directory_does_not_crash(tmp_path: Path):
    directory = tmp_path / "fake.exe"
    directory.mkdir()

    result = investigate_target(str(directory))

    assert isinstance(result, dict)
    assert "errors" in result
    assert isinstance(result["errors"], list)


@pytest.mark.parametrize(
    "target",
    [
        "http://",
        "https://",
        "https://?",
        "https://#",
        "https://.",
        "https://..",
    ],
)
def test_malformed_urls_do_not_crash(target):
    result = investigate_target(target)

    assert isinstance(result, dict)
    assert "errors" in result or "target_type" in result


def test_domain_style_target_is_routed_as_url():
    result = investigate_target("example.com")

    assert isinstance(result, dict)
    assert result.get("target_type") == "url"


def test_http_target_is_routed_as_url():
    result = investigate_target("http://example.com")

    assert isinstance(result, dict)
    assert result.get("target_type") == "url"


def test_https_target_is_routed_as_url():
    result = investigate_target("https://example.com")

    assert isinstance(result, dict)
    assert result.get("target_type") == "url"


def test_pdf_signature_inside_exe_is_not_silently_treated_as_normal_exe(
    tmp_path: Path,
):
    target = tmp_path / "invoice.exe"
    target.write_bytes(b"%PDF-1.7\nFraudLens test")

    result = investigate_target(str(target))

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"


def test_pe_signature_inside_pdf_enters_malware_pipeline(
    tmp_path: Path,
):
    target = tmp_path / "invoice.pdf"
    target.write_bytes(b"MZ" + b"\x00" * 100)

    result = investigate_target(str(target))

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "   ",
        "example.com",
        "document.xyz",
    ],
)
def test_result_is_always_dictionary(target):
    result = investigate_target(target)

    assert isinstance(result, dict)


def test_result_contains_core_fields_for_invalid_target():
    result = investigate_target("definitely-not-a-supported-target")

    assert isinstance(result, dict)
    assert "checked" in result
    assert "target_type" in result
    assert "score" in result
    assert "level" in result
    assert "confidence" in result
    assert "indicators" in result
    assert "explanations" in result
    assert "errors" in result


def test_executable_file_is_only_analyzed_not_executed(
    tmp_path: Path,
):
    target = tmp_path / "test.exe"

    target.write_bytes(
        b"MZ" + b"\x00" * 128
    )

    result = investigate_target(str(target))

    assert isinstance(result, dict)
    assert result.get("target_type") == "malware"
    assert target.exists()


# ============================================================
# TOP-LEVEL SAFETY BOUNDARY
# ============================================================


def test_target_detection_unexpected_failure_is_contained(
    monkeypatch,
):
    """
    An unexpected exception from target detection must never
    escape investigate_target().
    """

    def exploding_detector(target):
        raise RuntimeError(
            "forced target detection failure"
        )

    monkeypatch.setattr(
        "app.investigation.pipeline.detect_target_type",
        exploding_detector,
    )

    result = investigate_target(
        "https://example.com"
    )

    assert isinstance(
        result,
        dict,
    )

    assert result["checked"] is False

    assert result["target_type"] is None

    assert isinstance(
        result["errors"],
        list,
    )

    assert result["errors"]

    assert any(
        "target detection failed" in error.lower()
        for error in result["errors"]
    )


def test_signature_validation_unexpected_failure_is_contained(
    monkeypatch,
):
    """
    An unexpected exception during signature validation must
    never escape investigate_target().
    """

    def exploding_signature_check(target):
        raise RuntimeError(
            "forced signature validation failure"
        )

    monkeypatch.setattr(
        (
            "app.investigation.pipeline."
            "_has_malware_extension_signature_mismatch"
        ),
        exploding_signature_check,
    )

    result = investigate_target(
        "https://example.com"
    )

    assert isinstance(
        result,
        dict,
    )

    assert result["checked"] is False

    assert result["target_type"] == "url"

    assert isinstance(
        result["errors"],
        list,
    )

    assert result["errors"]

    assert any(
        "signature validation failed" in error.lower()
        for error in result["errors"]
    )


def test_unexpected_pipeline_failure_is_contained(
    monkeypatch,
):
    """
    An unexpected exception from a selected investigation
    pipeline must never escape investigate_target().
    """

    def exploding_url_pipeline(target):
        raise RuntimeError(
            "forced URL pipeline failure"
        )

    monkeypatch.setattr(
        "app.investigation.pipeline._run_url_pipeline",
        exploding_url_pipeline,
    )

    result = investigate_target(
        "https://example.com"
    )

    assert isinstance(
        result,
        dict,
    )

    assert result["checked"] is False

    assert result["target_type"] is None

    assert isinstance(
        result["errors"],
        list,
    )

    assert result["errors"]

    assert any(
        "unexpected investigation pipeline failure"
        in error.lower()
        for error in result["errors"]
    )

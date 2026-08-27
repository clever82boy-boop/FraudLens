from pathlib import Path

from app.analyzers.qr import (
    MAX_QR_IMAGE_SIZE,
    decode_qr,
)


def test_oversized_qr_image_rejected(tmp_path: Path):
    path = tmp_path / "large.png"

    with path.open("wb") as file:
        file.truncate(
            MAX_QR_IMAGE_SIZE + 1
        )

    result = decode_qr(path)

    assert result["success"] is False
    assert result["found"] is False
    assert result["error"]

    assert "size limit" in (
        result["error"].lower()
    )

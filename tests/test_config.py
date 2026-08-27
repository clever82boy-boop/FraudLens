import importlib


def test_config_reads_telegram_token(monkeypatch):
    monkeypatch.setenv(
        "TELEGRAM_BOT_TOKEN",
        "test-token",
    )

    import app.config as config

    config = importlib.reload(config)

    assert config.TELEGRAM_BOT_TOKEN == "test-token"


def test_config_reads_virustotal_key(monkeypatch):
    monkeypatch.setenv(
        "VIRUSTOTAL_API_KEY",
        "test-vt-key",
    )

    import app.config as config

    config = importlib.reload(config)

    assert config.VIRUSTOTAL_API_KEY == "test-vt-key"


def test_config_reads_admin_user_id(monkeypatch):
    monkeypatch.setenv(
        "ADMIN_USER_ID",
        "123456789",
    )

    import app.config as config

    config = importlib.reload(config)

    assert config.ADMIN_USER_ID == 123456789


def test_invalid_admin_user_id_becomes_none(monkeypatch):
    monkeypatch.setenv(
        "ADMIN_USER_ID",
        "not-an-integer",
    )

    import app.config as config

    config = importlib.reload(config)

    assert config.ADMIN_USER_ID is None


def test_missing_virustotal_key_is_allowed(monkeypatch):
    monkeypatch.setenv(
        "VIRUSTOTAL_API_KEY",
        "",
    )

    import app.config as config

    config = importlib.reload(config)

    assert config.VIRUSTOTAL_API_KEY is None


def test_missing_telegram_token_fails_validation(monkeypatch):
    monkeypatch.setenv(
        "TELEGRAM_BOT_TOKEN",
        "",
    )

    import app.config as config

    config = importlib.reload(config)

    try:
        config.validate_required_configuration()

    except RuntimeError as exc:
        assert "TELEGRAM_BOT_TOKEN" in str(exc)

    else:
        raise AssertionError(
            "Expected missing Telegram token to fail validation"
        )

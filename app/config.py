"""
FraudLens application configuration.

All environment-backed configuration is centralized here.

Production secrets must be supplied through the environment.
A local .env file is supported for development only.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv


# ============================================================
# ENVIRONMENT LOADING
# ============================================================

load_dotenv()


# ============================================================
# HELPERS
# ============================================================

def _get_string(
    name: str,
    default: str = "",
) -> str:
    """Read and normalize a string environment variable."""

    return os.getenv(
        name,
        default,
    ).strip()


def _get_optional_string(
    name: str,
) -> str | None:
    """Read an optional string environment variable."""

    value = _get_string(name)

    return value or None


def _get_optional_int(
    name: str,
) -> int | None:
    """
    Read an optional integer environment variable.

    Invalid values become None rather than crashing
    application startup.
    """

    value = _get_string(name)

    if not value:
        return None

    try:
        return int(value)

    except ValueError:
        return None


# ============================================================
# TELEGRAM
# ============================================================

TELEGRAM_BOT_TOKEN = _get_string(
    "TELEGRAM_BOT_TOKEN"
)


# ============================================================
# VIRUSTOTAL
# ============================================================

VIRUSTOTAL_API_KEY = _get_optional_string(
    "VIRUSTOTAL_API_KEY"
)

VIRUSTOTAL_API_URL = (
    "https://www.virustotal.com/api/v3"
)


# ============================================================
# ADMIN
# ============================================================

ADMIN_USER_ID = _get_optional_int(
    "ADMIN_USER_ID"
)


# ============================================================
# HTTP
# ============================================================

REQUEST_TIMEOUT = 20.0


# ============================================================
# VALIDATION
# ============================================================

def validate_required_configuration() -> None:
    """
    Validate configuration required to start FraudLens.

    Optional integrations such as VirusTotal do not prevent
    startup when their credentials are missing.
    """

    if not TELEGRAM_BOT_TOKEN:
        raise RuntimeError(
            "TELEGRAM_BOT_TOKEN is required."
        )

"""
FraudLens Premium Access

Handles:
- Admin unlimited access
- Premium-user state
- Free-user daily investigation limits
- Premium activation and expiry

Payment processing is handled separately.
"""

from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone

from dotenv import load_dotenv

from app.premium.plans import (
    FREE_PLAN,
    PREMIUM_PLAN,
    Plan,
)


# =========================================
# LOAD ENVIRONMENT
# =========================================

load_dotenv()


# =========================================
# ADMIN CONFIGURATION
# =========================================

_ADMIN_USER_ID_RAW = os.getenv(
    "ADMIN_USER_ID",
    "",
).strip()


def _get_admin_user_id() -> int | None:
    """
    Safely convert ADMIN_USER_ID from .env
    into an integer Telegram user ID.
    """

    if not _ADMIN_USER_ID_RAW:
        return None

    try:
        return int(_ADMIN_USER_ID_RAW)

    except ValueError:
        return None


ADMIN_USER_ID = _get_admin_user_id()


# =========================================
# IN-MEMORY USER DATABASE
# =========================================

_premium_users: set[int] = set()

_usage: dict[int, dict] = {}

_premium_expiry: dict[int, datetime] = {}


# =========================================
# ADMIN STATUS
# =========================================

def is_admin(user_id: int) -> bool:
    """
    Determine whether a Telegram user is the
    configured FraudLens administrator.
    """

    if ADMIN_USER_ID is None:
        return False

    return user_id == ADMIN_USER_ID


# =========================================
# PREMIUM STATUS
# =========================================

def is_premium(user_id: int) -> bool:
    """
    Determine whether a Telegram user currently
    has Premium access.

    Admin accounts always have permanent Premium.
    """

    # Admin is permanently Premium.
    if is_admin(user_id):
        return True

    # User is not in the Premium set.
    if user_id not in _premium_users:
        return False

    # No expiry means manually activated Premium.
    expiry = _premium_expiry.get(user_id)

    if expiry is None:
        return True

    now = datetime.now(timezone.utc)

    # Still active.
    if now < expiry:
        return True

    # Expired.
    _premium_users.discard(user_id)

    _premium_expiry.pop(
        user_id,
        None,
    )

    return False


# =========================================
# SET PREMIUM
# =========================================

def set_premium(
    user_id: int,
    enabled: bool = True,
) -> None:
    """
    Enable or disable Premium access.

    This function is mainly useful for
    development/testing.

    Admin access cannot be disabled.
    """

    # Admin always has Premium.
    if is_admin(user_id):
        return

    if enabled:

        _premium_users.add(user_id)

        # Manual development activation has
        # no expiry.
        _premium_expiry.pop(
            user_id,
            None,
        )

    else:

        _premium_users.discard(user_id)

        _premium_expiry.pop(
            user_id,
            None,
        )


# =========================================
# ACTIVATE PREMIUM
# =========================================

def activate_premium(
    user_id: int,
    days: int = 30,
) -> datetime | None:
    """
    Activate Premium for a fixed number of days.

    If the user already has active Premium,
    the new period is added to the existing
    expiry date.

    Returns:
        datetime for normal users.
        None for admin users.
    """

    # Admin has permanent Premium.
    if is_admin(user_id):
        return None

    if days <= 0:
        raise ValueError(
            "Premium duration must be greater than zero."
        )

    now = datetime.now(timezone.utc)

    existing_expiry = _premium_expiry.get(
        user_id
    )

    # Extend an existing active subscription.
    if (
        existing_expiry is not None
        and existing_expiry > now
    ):

        expiry = (
            existing_expiry
            + timedelta(days=days)
        )

    else:

        expiry = (
            now
            + timedelta(days=days)
        )

    _premium_users.add(user_id)

    _premium_expiry[user_id] = expiry

    return expiry


# =========================================
# PREMIUM EXPIRY
# =========================================

def get_premium_expiry(
    user_id: int,
) -> datetime | None:
    """
    Return the Premium expiry datetime.

    Admin users return None because their
    Premium never expires.
    """

    if is_admin(user_id):
        return None

    if not is_premium(user_id):
        return None

    return _premium_expiry.get(user_id)


# =========================================
# PLAN
# =========================================

def get_user_plan(
    user_id: int,
) -> Plan:
    """
    Return the user's current plan.
    """

    if is_admin(user_id):
        return PREMIUM_PLAN

    if is_premium(user_id):
        return PREMIUM_PLAN

    return FREE_PLAN


# =========================================
# DAILY USAGE
# =========================================

def _get_usage_record(
    user_id: int,
) -> dict:
    """
    Get or create today's usage record.
    """

    today = date.today().isoformat()

    record = _usage.get(user_id)

    if (
        not record
        or record.get("date") != today
    ):

        record = {
            "date": today,
            "investigations": 0,
        }

        _usage[user_id] = record

    return record


# =========================================
# DAILY INVESTIGATIONS
# =========================================

def get_daily_investigations(
    user_id: int,
) -> int:
    """
    Return today's investigation count.
    """

    record = _get_usage_record(
        user_id
    )

    return int(
        record.get(
            "investigations",
            0,
        )
    )


# =========================================
# CAN INVESTIGATE
# =========================================

def can_investigate(
    user_id: int,
) -> bool:
    """
    Determine whether the user can perform
    another investigation.
    """

    # Admin bypass.
    if is_admin(user_id):
        return True

    plan = get_user_plan(
        user_id
    )

    # Premium has unlimited investigations.
    if plan.daily_investigations is None:
        return True

    used = get_daily_investigations(
        user_id
    )

    return (
        used
        < plan.daily_investigations
    )


# =========================================
# RECORD INVESTIGATION
# =========================================

def record_investigation(
    user_id: int,
) -> None:
    """
    Record one completed investigation.

    Admin investigations are not counted.
    """

    # Admin has unlimited investigations.
    if is_admin(user_id):
        return

    record = _get_usage_record(
        user_id
    )

    record["investigations"] = (
        int(
            record.get(
                "investigations",
                0,
            )
        )
        + 1
    )


# =========================================
# REMAINING INVESTIGATIONS
# =========================================

def get_remaining_investigations(
    user_id: int,
) -> int | None:
    """
    Return remaining daily investigations.

    Returns None for Admin and Premium users.
    """

    if is_admin(user_id):
        return None

    plan = get_user_plan(
        user_id
    )

    if plan.daily_investigations is None:
        return None

    used = get_daily_investigations(
        user_id
    )

    return max(
        plan.daily_investigations - used,
        0,
    )

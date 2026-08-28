"""
FraudLens Premium Access

Handles:
- Admin unlimited access
- Persistent Premium-user state
- Persistent Premium expiry
- Persistent free-user daily investigation limits
- Premium activation

Payment processing is handled separately.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

from app.config import ADMIN_USER_ID

from app.premium.plans import (
    FREE_PLAN,
    PREMIUM_PLAN,
    Plan,
)

from app.storage.database import (
    DEFAULT_DATABASE_PATH,
    get_premium_state,
    get_usage_count,
    increment_usage,
    set_premium_state,
)


# ============================================================
# ADMIN STATUS
# ============================================================

def is_admin(
    user_id: int,
) -> bool:
    """
    Determine whether a Telegram user is the
    configured FraudLens administrator.
    """

    if ADMIN_USER_ID is None:
        return False

    return user_id == ADMIN_USER_ID


# ============================================================
# PREMIUM STATUS
# ============================================================

def is_premium(
    user_id: int,
) -> bool:
    """
    Determine whether a Telegram user currently
    has Premium access.

    Admin accounts always have permanent Premium.
    """

    if is_admin(user_id):
        return True

    premium, expiry = get_premium_state(
        user_id,
        DEFAULT_DATABASE_PATH,
    )

    if not premium:
        return False

    if expiry is None:
        return True

    now = datetime.now(
        timezone.utc
    )

    if now < expiry:
        return True

    # Expired Premium is removed from persistent state.
    set_premium_state(
        user_id=user_id,
        premium=False,
        expiry=None,
        database_path=DEFAULT_DATABASE_PATH,
    )

    return False


# ============================================================
# SET PREMIUM
# ============================================================

def set_premium(
    user_id: int,
    enabled: bool = True,
) -> None:
    """
    Enable or disable Premium access.

    Manually enabled Premium has no expiry.
    """

    if is_admin(user_id):
        return

    if enabled:

        set_premium_state(
            user_id=user_id,
            premium=True,
            expiry=None,
            database_path=DEFAULT_DATABASE_PATH,
        )

    else:

        set_premium_state(
            user_id=user_id,
            premium=False,
            expiry=None,
            database_path=DEFAULT_DATABASE_PATH,
        )


# ============================================================
# PREMIUM EXPIRY
# ============================================================

def get_premium_expiry(
    user_id: int,
) -> datetime | None:
    """
    Return the user's Premium expiry time.

    Admin users return None because their access
    is permanent.
    """

    if is_admin(user_id):
        return None

    if not is_premium(user_id):
        return None

    _, expiry = get_premium_state(
        user_id,
        DEFAULT_DATABASE_PATH,
    )

    return expiry


# ============================================================
# ACTIVATE PREMIUM
# ============================================================

def activate_premium(
    user_id: int,
    days: int,
) -> datetime | None:
    """
    Activate Premium for a specified number of days.

    Admin users remain permanently Premium.

    Existing active Premium is extended rather
    than replaced.
    """

    if is_admin(user_id):
        return None

    if days <= 0:
        raise ValueError(
            "Premium duration must be greater than zero."
        )

    now = datetime.now(
        timezone.utc
    )

    current_premium, current_expiry = (
        get_premium_state(
            user_id,
            DEFAULT_DATABASE_PATH,
        )
    )

    if (
        current_premium
        and current_expiry is not None
        and current_expiry > now
    ):
        from datetime import timedelta

        expiry = (
            current_expiry
            + timedelta(days=days)
        )

    else:
        from datetime import timedelta

        expiry = (
            now
            + timedelta(days=days)
        )

    set_premium_state(
        user_id=user_id,
        premium=True,
        expiry=expiry,
        database_path=DEFAULT_DATABASE_PATH,
    )

    return expiry


# ============================================================
# DAILY USAGE
# ============================================================

def get_daily_investigations(
    user_id: int,
) -> int:
    """
    Return the number of investigations performed
    by the user today.
    """

    return get_usage_count(
        user_id=user_id,
        usage_date=date.today(),
        database_path=DEFAULT_DATABASE_PATH,
    )


# ============================================================
# RECORD INVESTIGATION
# ============================================================

def record_investigation(
    user_id: int,
) -> int:
    """
    Record one investigation for the user.

    Returns the current daily investigation count.
    """

    return increment_usage(
        user_id=user_id,
        usage_date=date.today(),
        database_path=DEFAULT_DATABASE_PATH,
    )


# ============================================================
# USER PLAN
# ============================================================

def get_user_plan(
    user_id: int,
) -> Plan:
    """
    Return the user's current plan.
    """

    if is_premium(user_id):
        return PREMIUM_PLAN

    return FREE_PLAN


# ============================================================
# REMAINING INVESTIGATIONS
# ============================================================

def get_remaining_investigations(
    user_id: int,
) -> int | None:
    """
    Return remaining investigations today.

    Premium users return None because they are unlimited.
    """

    if is_premium(user_id):
        return None

    used = get_daily_investigations(
        user_id
    )

    limit = getattr(
        FREE_PLAN,
        "daily_investigations",
        3,
    )

    return max(
        limit - used,
        0,
    )


# ============================================================
# INVESTIGATION PERMISSION
# ============================================================

def can_investigate(
    user_id: int,
) -> bool:
    """
    Determine whether the user may perform
    another investigation.
    """

    if is_premium(user_id):
        return True

    remaining = get_remaining_investigations(
        user_id
    )

    return (
        remaining is not None
        and remaining > 0
    )


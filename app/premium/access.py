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

from datetime import date, datetime, timedelta, timezone

from app.config import ADMIN_USER_ID

from app.premium.plans import (
    FREE_PLAN,
    PREMIUM_PLAN,
    Plan,
)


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

    if is_admin(user_id):
        return True

    if user_id not in _premium_users:
        return False

    expiry = _premium_expiry.get(user_id)

    if expiry is None:
        return True

    now = datetime.now(timezone.utc)

    if now < expiry:
        return True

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

    Manually enabled Premium has no expiry.
    """

    if enabled:

        _premium_users.add(
            user_id
        )

        _premium_expiry.pop(
            user_id,
            None,
        )

    else:

        _premium_users.discard(
            user_id
        )

        _premium_expiry.pop(
            user_id,
            None,
        )


# =========================================
# PREMIUM EXPIRY
# =========================================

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

    return _premium_expiry.get(
        user_id
    )


# =========================================
# ACTIVATE PREMIUM
# =========================================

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

    current_expiry = _premium_expiry.get(
        user_id
    )

    if (
        user_id in _premium_users
        and current_expiry is not None
        and current_expiry > now
    ):

        expiry = (
            current_expiry
            + timedelta(days=days)
        )

    else:

        expiry = (
            now
            + timedelta(days=days)
        )

    _premium_users.add(
        user_id
    )

    _premium_expiry[user_id] = expiry

    return expiry


# =========================================
# DAILY USAGE
# =========================================

def get_daily_investigations(
    user_id: int,
) -> int:
    """
    Return the number of investigations performed
    by the user today.
    """

    today = date.today()

    record = _usage.get(
        user_id
    )

    if not record:
        return 0

    if record.get("date") != today:
        return 0

    return int(
        record.get(
            "count",
            0,
        )
    )


# =========================================
# RECORD INVESTIGATION
# =========================================

def record_investigation(
    user_id: int,
) -> int:
    """
    Record one investigation for the user.

    Returns the current daily investigation count.
    """

    today = date.today()

    record = _usage.get(
        user_id
    )

    if (
        not record
        or record.get("date") != today
    ):

        _usage[user_id] = {
            "date": today,
            "count": 1,
        }

        return 1

    record["count"] = int(
        record.get(
            "count",
            0,
        )
    ) + 1

    return record["count"]


# =========================================
# USER PLAN
# =========================================

def get_user_plan(
    user_id: int,
) -> Plan:
    """
    Return the user's current plan.
    """

    if is_premium(user_id):
        return PREMIUM_PLAN

    return FREE_PLAN


# =========================================
# REMAINING INVESTIGATIONS
# =========================================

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
        "daily_limit",
        3,
    )

    return max(
        limit - used,
        0,
    )


# =========================================
# INVESTIGATION PERMISSION
# =========================================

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

"""
FraudLens Premium Plans

Defines the limits and features available to
Free and Premium users.

This module contains NO Telegram/payment logic.
"""

from dataclasses import dataclass


# =========================================
# PLAN DEFINITION
# =========================================

@dataclass(frozen=True)
class Plan:
    name: str
    daily_investigations: int | None
    qr_enabled: bool
    advanced_reputation: bool
    detailed_reports: bool


# =========================================
# FREE PLAN
# =========================================

FREE_PLAN = Plan(
    name="FREE",
    daily_investigations=3,
    qr_enabled=True,
    advanced_reputation=False,
    detailed_reports=False,
)


# =========================================
# PREMIUM PLAN
# =========================================

PREMIUM_PLAN = Plan(
    name="PREMIUM",
    daily_investigations=None,
    qr_enabled=True,
    advanced_reputation=True,
    detailed_reports=True,
)


# =========================================
# HELPERS
# =========================================

def get_plan(is_premium: bool) -> Plan:
    """
    Return the appropriate plan for a user.
    """

    if is_premium:
        return PREMIUM_PLAN

    return FREE_PLAN

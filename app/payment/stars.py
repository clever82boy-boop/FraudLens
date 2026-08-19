"""
FraudLens Telegram Stars Payments

Handles Telegram Stars Premium invoices.

Price:
    750 Telegram Stars

Duration:
    30 days

Currency:
    XTR
"""

from __future__ import annotations

from aiogram import Bot
from aiogram.types import LabeledPrice


# =========================================
# PREMIUM PRODUCT
# =========================================

PREMIUM_STARS = 750

PREMIUM_DAYS = 30

PREMIUM_TITLE = "FraudLens Premium"

PREMIUM_DESCRIPTION = (
    "30 days of FraudLens Premium access."
)


# =========================================
# SEND PREMIUM INVOICE
# =========================================

async def send_premium_invoice(
    bot: Bot,
    chat_id: int,
) -> None:
    """
    Send a Telegram Stars invoice for
    FraudLens Premium.
    """

    await bot.send_invoice(
        chat_id=chat_id,

        title=PREMIUM_TITLE,

        description=PREMIUM_DESCRIPTION,

        payload="fraudlens_premium_30_days",

        currency="XTR",

        prices=[
            LabeledPrice(
                label="FraudLens Premium — 30 days",
                amount=PREMIUM_STARS,
            )
        ],

        provider_token="",

        start_parameter="fraudlens-premium",

    )

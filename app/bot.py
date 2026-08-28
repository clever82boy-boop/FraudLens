import asyncio
import tempfile
from pathlib import Path
from datetime import datetime, timezone

from app.analyzers.qr import decode_qr
from app.storage.database import (
    initialize_database,
    process_premium_payment,
)

from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command, CommandStart
from app.reporting.investigation_report import generate_report
from app.investigation.pipeline import investigate_target
from aiogram.types import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
    PreCheckoutQuery,
)

from app.config import (
    TELEGRAM_BOT_TOKEN,
    validate_required_configuration,
)

from app.analyzers.url import analyze_url
from app.analyzers.domain import get_dns_records
from app.analyzers.rdap import get_rdap_data
from app.analyzers.website import analyze_website
from app.analyzers.impersonation import analyze_impersonation

from app.reputation.local import LocalReputationProvider
from app.reputation.virustotal import VirusTotalProvider
from app.reputation.aggregator import ReputationAggregator

from app.risk.engine import calculate_risk

from app.premium.access import (
    get_user_plan,
    get_daily_investigations,
    get_remaining_investigations,
    can_investigate,
    record_investigation,
    get_premium_expiry,
)

from app.payment.stars import (
    send_premium_invoice,
    PREMIUM_STARS,
    PREMIUM_DAYS,
)

from app.malware.intelligence import investigate_malware_file

# =========================================
# CONFIGURATION
# =========================================

validate_required_configuration()

initialize_database()

bot = Bot(
    token=TELEGRAM_BOT_TOKEN
)

dp = Dispatcher()

reputation_provider = ReputationAggregator(
    [
        LocalReputationProvider(),
        VirusTotalProvider(),
    ]
)


# =========================================
# HELPERS
# =========================================

def escape_html(text: str) -> str:
    """
    Escape text before inserting it into
    Telegram HTML messages.
    """

    if text is None:
        return ""

    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def format_list(
    items,
    empty_text="None detected",
):
    """
    Format a list for Telegram.
    """

    if not items:
        return f"• {empty_text}"

    return "\n".join(
        f"• <code>{escape_html(item)}</code>"
        for item in items
    )


def get_risk_display(level: str) -> str:
    """
    Convert risk level into Telegram display.
    """

    if level == "HIGH":
        return "🔴 HIGH RISK"

    if level == "MEDIUM":
        return "🟠 MEDIUM RISK"

    return "🟢 LOW RISK"


def calculate_domain_age(
    created: str | None,
) -> str:
    """
    Calculate domain age from RDAP creation date.
    """

    if not created:
        return "Unknown"

    try:

        created_dt = datetime.fromisoformat(
            created.replace("Z", "+00:00")
        )

        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(
                tzinfo=timezone.utc
            )

        age_days = (
            datetime.now(timezone.utc)
            - created_dt
        ).days

        return f"{max(age_days, 0):,} days"

    except (ValueError, TypeError):
        return "Unknown"


def get_reputation_value(
    reputation_result,
    attribute,
    default=None,
):
    """
    Safely read attributes from the reputation
    provider result.
    """

    return getattr(
        reputation_result,
        attribute,
        default,
    )


# =========================================
# HELP COMMAND
# =========================================

@dp.message(Command("help"))
async def help_handler(
    message: Message,
):
    """
    Explain how to use FraudLens.
    """

    await message.answer(
        "🛡️ <b>FraudLens Help</b>\n\n"

        "<b>What can I investigate?</b>\n\n"

        "🔎 <b>Suspicious links</b>\n"
        "Send:\n"
        "<code>/investigate https://example.com</code>\n\n"

        "🦠 <b>Files / possible malware</b>\n"
        "Send a file directly in this chat as a document.\n"
        "FraudLens performs static analysis and hash-based "
        "reputation checks.\n\n"

        "📱 <b>QR codes / Quishing</b>\n"
        "Send a QR-code image directly in the chat for analysis.\n\n"

        "📄 <b>Documents</b>\n"
        "Upload a supported document for investigation.\n\n"

        "💎 <b>Premium</b>\n"
        "Use <code>/premium</code> to view Premium options.\n\n"

        "<b>Available commands</b>\n"
        "• <code>/start</code> — Open FraudLens\n"
        "• <code>/help</code> — Show this help message\n"
        "• <code>/investigate URL</code> — Investigate a URL\n"
        "• <code>/premium</code> — Premium information\n\n"

        "⚠️ <i>FraudLens provides a preliminary "
        "automated security assessment. Results should "
        "not be treated as absolute proof of safety or malware.</i>",

        parse_mode="HTML",
    )


# =========================================
# PREMIUM KEYBOARD
# =========================================

def premium_keyboard() -> InlineKeyboardMarkup:
    """
    Create the Premium purchase button.
    """

    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=(
                        f"⭐ Buy Premium — "
                        f"{PREMIUM_STARS} Stars"
                    ),
                    callback_data="buy_premium",
                )
            ]
        ]
    )


# =========================================
# START COMMAND
# =========================================

@dp.message(CommandStart())
async def start_handler(
    message: Message,
):
    """
    Welcome message and usage guide.
    """

    await message.answer(
        "🛡️ <b>Welcome to FraudLens.</b>\n\n"

        "I help investigate suspicious links, files, "
        "QR codes, and potential scams.\n\n"

        "🔎 <b>Suspicious Links</b>\n"
        "Use:\n"
        "<code>/investigate https://example.com</code>\n\n"

        "🦠 <b>Malware / Files</b>\n"
        "Send a file directly to this chat.\n"
        "FraudLens will perform static analysis and "
        "hash-based reputation checks.\n\n"

        "📱 <b>QR / Quishing</b>\n"
        "Send a QR-code image directly to this chat.\n"
        "FraudLens can inspect the QR destination for "
        "potential threats.\n\n"

        "📄 <b>Documents</b>\n"
        "Upload a supported document directly to the chat "
        "for investigation.\n\n"

        "💎 <b>Premium</b>\n"
        "Use <code>/premium</code> to view Premium options.\n\n"

        "❓ <b>Need help?</b>\n"
        "Use <code>/help</code> for detailed instructions.\n\n"

        "<b>FraudLens analyzes:</b>\n"
        "• URL structure\n"
        "• DNS records\n"
        "• Domain registration\n"
        "• Website behavior\n"
        "• Reputation intelligence\n"
        "• Brand impersonation\n"
        "• QR / Quishing codes\n"
        "• Documents\n"
        "• Malware / suspicious files\n"
        "• Risk indicators\n\n"

        "⚠️ <i>FraudLens provides a preliminary "
        "automated assessment. Results are not absolute "
        "proof that a target is safe or malicious.</i>",

        parse_mode="HTML",
    )

# =========================================
# PREMIUM COMMAND
# =========================================

@dp.message(Command("premium"))
async def premium_handler(
    message: Message,
):
    """
    Show the user's current plan and
    Premium purchase option.
    """

    user = message.from_user

    if not user:
        return

    user_id = user.id

    plan = get_user_plan(user_id)

    used = get_daily_investigations(
        user_id
    )

    remaining = get_remaining_investigations(
        user_id
    )

    # =====================================
    # PREMIUM USER
    # =====================================

    if plan.name == "PREMIUM":

        expiry = get_premium_expiry(
            user_id
        )

        if expiry is None:

            expiry_text = "Never (Admin)"

        else:

            expiry_text = expiry.strftime(
                "%Y-%m-%d %H:%M UTC"
            )

        await message.answer(
            "💎 <b>FraudLens Premium</b>\n\n"

            "<b>Current plan:</b> 🟣 PREMIUM\n\n"

            "⭐ Unlimited investigations\n"
            "⭐ Advanced reputation intelligence\n"
            "⭐ Detailed reports\n"
            "⭐ QR / Quishing analysis\n\n"

            f"<b>Premium expires:</b>\n"
            f"<code>{escape_html(expiry_text)}</code>\n\n"

            "Your Premium access is active.",

            parse_mode="HTML",
        )

        return

    # =====================================
    # FREE USER
    # =====================================

    if remaining is None:

        remaining_text = "Unlimited"

    else:

        remaining_text = str(
            remaining
        )

    await message.answer(
        "💎 <b>FraudLens Premium</b>\n\n"

        "<b>Current plan:</b> 🟢 FREE\n\n"

        f"<b>Investigations today:</b> "
        f"{used}/3\n"

        f"<b>Remaining:</b> "
        f"{remaining_text}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "💎 <b>PREMIUM FEATURES</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        "⭐ Unlimited investigations\n"
        "⭐ Advanced reputation intelligence\n"
        "⭐ Detailed reports\n"
        "⭐ QR / Quishing analysis\n\n"

        f"<b>Premium:</b> "
        f"{PREMIUM_STARS} ⭐ / "
        f"{PREMIUM_DAYS} days\n\n"

        "Pay securely using Telegram Stars.",

        parse_mode="HTML",
        reply_markup=premium_keyboard(),
    )


# =========================================
# BUY PREMIUM BUTTON
# =========================================

@dp.callback_query(
    F.data == "buy_premium"
)
async def buy_premium_handler(
    callback,
):
    """
    Send the Telegram Stars invoice.
    """

    user = callback.from_user

    if not user:
        return

    user_id = user.id

    # =====================================
    # ALREADY PREMIUM
    # =====================================

    if get_user_plan(user_id).name == "PREMIUM":

        await callback.answer(
            "You already have Premium.",
            show_alert=True,
        )

        return

    # =====================================
    # ACKNOWLEDGE BUTTON
    # =====================================

    await callback.answer()

    # =====================================
    # SEND INVOICE
    # =====================================

    if not callback.message:
        return

    try:

        await send_premium_invoice(
            bot=bot,
            chat_id=callback.message.chat.id,
        )

    except Exception as error:

        await callback.message.answer(
            "❌ <b>Could not create the payment.</b>\n\n"
            f"<code>{escape_html(error)}</code>",

            parse_mode="HTML",
        )


# =========================================
# PRE-CHECKOUT
# =========================================

@dp.pre_checkout_query()
async def pre_checkout_handler(
    query: PreCheckoutQuery,
):
    """
    Verify the Premium invoice before
    Telegram completes the payment.
    """

    if query.invoice_payload != (
        "fraudlens_premium_30_days"
    ):

        await query.answer(
            ok=False,
            error_message=(
                "Invalid FraudLens payment."
            ),
        )

        return

    await query.answer(
        ok=True
    )


# =========================================
# SUCCESSFUL PAYMENT
# =========================================

@dp.message(
    F.successful_payment
)
async def successful_payment_handler(
    message: Message,
):
    """
    Activate Premium after Telegram confirms
    a successful Stars payment.
    """

    user = message.from_user

    payment = message.successful_payment

    if not user or not payment:
        return

    user_id = user.id

    # =====================================
    # VERIFY PAYMENT PAYLOAD
    # =====================================

    if payment.invoice_payload != (
        "fraudlens_premium_30_days"
    ):

        await message.answer(
            "⚠️ Payment received, but the "
            "payment reference is invalid.\n\n"
            "Please contact FraudLens support."
        )

        return

    # =====================================
    # VERIFY CURRENCY
    # =====================================

    if payment.currency != "XTR":

        await message.answer(
            "⚠️ Invalid payment currency detected.\n\n"
            "Please contact FraudLens support."
        )

        return

    # =====================================
    # VERIFY PRICE
    # =====================================

    if payment.total_amount != PREMIUM_STARS:

        await message.answer(
            "⚠️ Invalid payment amount detected.\n\n"
            "Please contact FraudLens support."
        )

        return


    # =====================================
    # ATOMIC PAYMENT PROCESSING
    # =====================================

    payment_id = str(
        payment.telegram_payment_charge_id
        or ""
    ).strip()

    if not payment_id:

        await message.answer(
            "❌ <b>Payment verification failed.</b>\n\n"
            "Telegram did not provide a valid payment ID.\n"
            "Please contact FraudLens support.",
            parse_mode="HTML",
        )

        return

    try:

        payment_processed, expiry = (
            process_premium_payment(
                telegram_payment_id=payment_id,
                user_id=user_id,
                payload=payment.invoice_payload,
                currency=payment.currency,
                amount=payment.total_amount,
                days=PREMIUM_DAYS,
            )
        )

    except Exception as error:

        await message.answer(
            "❌ <b>Payment was received, but "
            "Premium activation failed.</b>\n\n"
            "Please contact FraudLens support.\n\n"
            f"<code>{escape_html(error)}</code>",
            parse_mode="HTML",
        )

        return

    # =====================================
    # DUPLICATE PAYMENT
    # =====================================

    if not payment_processed:

        await message.answer(
            "ℹ️ <b>This payment has already been processed.</b>\n\n"
            "Your existing Premium access has not been "
            "extended a second time.",
            parse_mode="HTML",
        )

        return


    # =====================================
    # EXPIRY DISPLAY
    # =====================================

    if expiry is None:

        expiry_text = "Never (Admin)"

    else:

        expiry_text = expiry.strftime(
            "%Y-%m-%d %H:%M UTC"
        )

    # =====================================
    # SUCCESS MESSAGE
    # =====================================

    await message.answer(
        "🎉 <b>Payment successful!</b>\n\n"

        "💎 <b>FraudLens Premium is now active.</b>\n\n"

        f"⭐ Paid: <b>{PREMIUM_STARS} Stars</b>\n"
        f"📅 Duration: <b>{PREMIUM_DAYS} days</b>\n"

        f"⏳ Expires:\n"
        f"<code>{escape_html(expiry_text)}</code>\n\n"

        "You now have:\n"
        "• Unlimited investigations\n"
        "• Advanced reputation intelligence\n"
        "• Detailed reports\n"
        "• QR / Quishing analysis",

        parse_mode="HTML",
    )


# =========================================
# INVESTIGATE COMMAND
# =========================================

@dp.message(Command("investigate"))
async def investigate_handler(
    message: Message,
):
    """
    Main FraudLens investigation pipeline.
    """

    user = message.from_user

    if not user:
        return

    user_id = user.id

    # =====================================
    # PREMIUM / FREE LIMIT
    # =====================================

    if not can_investigate(user_id):

        await message.answer(
            "🚫 <b>Daily investigation limit reached.</b>\n\n"

            "Your Free plan allows "
            "<b>3 investigations per day</b>.\n\n"

            "💎 Premium provides "
            "<b>unlimited investigations</b>.\n\n"

            "Use <code>/premium</code> to upgrade.",

            parse_mode="HTML",
        )

        return

    # =====================================
    # GET COMMAND TEXT
    # =====================================

    text = message.text or ""

    parts = text.split(
        maxsplit=1
    )

    if len(parts) < 2:

        await message.answer(
            "🔎 <b>How to use FraudLens:</b>\n\n"
            "<code>/investigate https://example.com</code>",

            parse_mode="HTML",
        )

        return

    target = parts[1].strip()

    # =====================================
    # URL ANALYSIS
    # =====================================

    try:

        url_result = analyze_url(
            target
        )

    except Exception as error:

        await message.answer(
            "❌ <b>URL analysis failed.</b>\n\n"
            f"<code>{escape_html(error)}</code>",

            parse_mode="HTML",
        )

        return

    if not url_result.get(
        "valid",
        False,
    ):

        await message.answer(
            "❌ I couldn't recognize that as a valid URL.\n\n"
            "Try:\n"
            "<code>/investigate https://example.com</code>",

            parse_mode="HTML",
        )

        return

    domain = url_result.get(
        "domain"
    )

    if not domain:

        await message.answer(
            "❌ The URL does not contain a valid domain.",

            parse_mode="HTML",
        )

        return

    # =====================================
    # PROGRESS MESSAGE
    # =====================================

    progress = await message.answer(
        "🔎 <b>FraudLens Investigation</b>\n\n"

        f"<b>Target:</b> "
        f"<code>{escape_html(target)}</code>\n\n"

        "⏳ Collecting intelligence...",

        parse_mode="HTML",
    )

    # =====================================
    # DNS INTELLIGENCE
    # =====================================

    try:

        dns_result = get_dns_records(
            domain
        )

    except Exception as error:

        dns_result = {
            "domain": domain,
            "a": [],
            "aaaa": [],
            "mx": [],
            "ns": [],
            "txt": [],
            "errors": [
                f"DNS analysis failed: {error}"
            ],
        }

    # =====================================
    # RDAP / DOMAIN INTELLIGENCE
    # =====================================

    try:

        rdap_result = get_rdap_data(
            domain
        )

    except Exception as error:

        rdap_result = {
            "domain": domain,
            "found": False,
            "registrar": None,
            "created": None,
            "expires": None,
            "status": [],
            "nameservers": [],
            "error": (
                f"RDAP analysis failed: {error}"
            ),
        }

    # =====================================
    # WEBSITE INTELLIGENCE
    # =====================================

    try:

        website_result = analyze_website(
            target
        )

    except Exception as error:

        website_result = {
            "url": target,
            "reachable": False,
            "status_code": None,
            "final_url": None,
            "redirect_count": 0,
            "response_time_ms": None,
            "content_type": None,
            "title": None,
            "forms": 0,
            "password_fields": 0,
            "payment_keywords": [],
            "external_domains": [],
            "errors": [
                f"Website analysis failed: {error}"
            ],
        }

    # =====================================
    # IMPERSONATION INTELLIGENCE
    # =====================================

    try:

        impersonation_result = (
            analyze_impersonation(
                target
            )
        )

    except Exception as error:

        impersonation_result = {
            "checked": False,
            "suspicious": False,
            "brand": None,
            "domain": domain,
            "registered_domain": None,
            "score": 0,
            "indicators": [],
            "error": (
                f"Impersonation analysis failed: "
                f"{error}"
            ),
        }

    # =====================================
    # REPUTATION INTELLIGENCE
    # =====================================

    try:

        reputation_result = (
            reputation_provider.check_url(
                target
            )
        )

    except Exception as error:

        reputation_result = None

        reputation_error = (
            f"Reputation analysis failed: {error}"
        )

    else:

        reputation_error = None

    # =====================================
    # RISK ENGINE
    # =====================================

    try:

        risk = calculate_risk(
            url_result=url_result,
            dns_result=dns_result,
            rdap_result=rdap_result,
            website_result=website_result,
            reputation_result=reputation_result,
            impersonation_result=impersonation_result,
        )

    except Exception as error:

        await progress.edit_text(
            "❌ <b>Risk analysis failed.</b>\n\n"
            f"<code>{escape_html(error)}</code>",

            parse_mode="HTML",
        )

        return

    # =====================================
    # RECORD INVESTIGATION
    # =====================================

    record_investigation(
        user_id
    )

    # =====================================
    # BASIC RISK VALUES
    # =====================================

    risk_display = get_risk_display(
        risk.level
    )

    score = risk.score

    confidence = risk.confidence

    # =====================================
    # URL SECTION
    # =====================================

    url_indicators = (
        url_result.get(
            "indicators",
            [],
        )
        or []
    )

    if url_indicators:

        url_analysis_text = "\n".join(
            f"• {escape_html(indicator)}"
            for indicator in url_indicators
        )

    else:

        url_analysis_text = (
            "• No basic URL risk indicators detected."
        )

    https_text = (
        "Yes"
        if url_result.get(
            "uses_https"
        )
        else "No"
    )

    # =====================================
    # IMPERSONATION SECTION
    # =====================================

    impersonation_suspicious = (
        impersonation_result.get(
            "suspicious",
            False,
        )
    )

    impersonation_brand = (
        impersonation_result.get(
            "brand"
        )
        or "None"
    )

    impersonation_indicators = (
        impersonation_result.get(
            "indicators",
            [],
        )
        or []
    )

    if impersonation_suspicious:

        impersonation_status = (
            "🟠 Possible brand impersonation"
        )

    else:

        impersonation_status = (
            "🟢 No obvious brand impersonation"
        )

    impersonation_indicator_text = (
        format_list(
            impersonation_indicators
        )
    )

    # =====================================
    # DOMAIN SECTION
    # =====================================

    domain_age = calculate_domain_age(
        rdap_result.get(
            "created"
        )
    )

    registered = (
        rdap_result.get(
            "created"
        )
        or "Unknown"
    )

    registrar = (
        rdap_result.get(
            "registrar"
        )
        or "Unknown"
    )

    # =====================================
    # WEBSITE SECTION
    # =====================================

    website_reachable = (
        website_result.get(
            "reachable",
            False,
        )
    )

    if website_reachable:

        status_code = (
            website_result.get(
                "status_code"
            )
            or "Unknown"
        )

        website_status = (
            f"HTTP {escape_html(status_code)}"
        )

        final_url = (
            website_result.get(
                "final_url"
            )
            or "Unknown"
        )

        redirect_count = (
            website_result.get(
                "redirect_count",
                0,
            )
        )

        response_time = (
            website_result.get(
                "response_time_ms"
            )
        )

        if response_time is None:

            response_time_text = "Unknown"

        else:

            response_time_text = (
                f"{response_time} ms"
            )

        content_type = (
            website_result.get(
                "content_type"
            )
            or "Unknown"
        )

        title = (
            website_result.get(
                "title"
            )
            or "No title detected"
        )

    else:

        website_status = "⚠️ Unreachable"

        final_url = "Unknown"

        redirect_count = 0

        response_time_text = "Unknown"

        content_type = "Unknown"

        title = "No title detected"

    forms = website_result.get(
        "forms",
        0,
    )

    password_fields = website_result.get(
        "password_fields",
        0,
    )

    payment_keywords = (
        website_result.get(
            "payment_keywords",
            [],
        )
        or []
    )

    if payment_keywords:

        payment_text = ", ".join(
            str(keyword)
            for keyword in payment_keywords
        )

    else:

        payment_text = "None detected"

    # =====================================
    # REPUTATION SECTION
    # =====================================

    if reputation_result is not None:

        reputation_malicious = bool(
            get_reputation_value(
                reputation_result,
                "malicious",
                False,
            )
        )

        reputation_suspicious = bool(
            get_reputation_value(
                reputation_result,
                "suspicious",
                False,
            )
        )

        reputation_confidence = (
            get_reputation_value(
                reputation_result,
                "confidence",
                "LOW",
            )
            or "LOW"
        )

        reputation_sources = (
            get_reputation_value(
                reputation_result,
                "sources",
                [],
            )
            or []
        )

        reputation_detections = (
            get_reputation_value(
                reputation_result,
                "detections",
                [],
            )
            or []
        )

        malicious_count = int(
            get_reputation_value(
                reputation_result,
                "malicious_count",
                0,
            )
            or 0
        )

        suspicious_count = int(
            get_reputation_value(
                reputation_result,
                "suspicious_count",
                0,
            )
            or 0
        )

        # =================================
        # PROVIDER RESULT DISPLAY
        # =================================

        if reputation_malicious:

            reputation_status = (
                "🔴 Malicious result"
            )

            reputation_explanation = (
                "One or more reputation providers "
                "reported malicious or phishing activity."
            )

        elif reputation_suspicious:

            reputation_status = (
                "🟠 Suspicious result"
            )

            reputation_explanation = (
                "Reputation intelligence contains "
                "a suspicious detection. This does "
                "not by itself establish that the "
                "target is fraudulent."
            )

        else:

            reputation_status = (
                "🟢 No malicious result"
            )

            reputation_explanation = (
                "No malicious or suspicious reputation "
                "result was returned."
            )

        reputation_sources_text = (
            ", ".join(
                str(source)
                for source in reputation_sources
            )
            if reputation_sources
            else "None"
        )

        reputation_detections_text = (
            format_list(
                reputation_detections
            )
        )

        # =================================
        # PROVIDER SUMMARY
        # =================================

        if (
            malicious_count > 0
            or suspicious_count > 0
        ):

            reputation_summary = (
                f"Malicious engines: "
                f"{malicious_count}\n"
                f"Suspicious engines: "
                f"{suspicious_count}"
            )

        else:

            reputation_summary = (
                "No engine detections reported."
            )

    else:

        reputation_status = (
            "⚠️ Reputation unavailable"
        )

        reputation_confidence = "LOW"

        reputation_sources_text = "None"

        reputation_detections_text = (
            "• Reputation provider unavailable."
        )

        reputation_explanation = (
            "No reputation provider result was available."
        )

        reputation_summary = (
            "Reputation intelligence unavailable."
        )

    # =====================================
    # DNS SECTION
    # =====================================

    a_records = (
        dns_result.get(
            "a",
            [],
        )
        or []
    )

    mx_records = (
        dns_result.get(
            "mx",
            [],
        )
        or []
    )

    ns_records = (
        dns_result.get(
            "ns",
            [],
        )
        or []
    )

    # =====================================
    # WHY SECTION
    # =====================================

    if risk.signals:

        why_lines = []

        for signal in risk.signals:

            why_lines.append(
                f"• <b>"
                f"{escape_html(signal.name)} "
                f"+{signal.points}"
                f"</b>\n"
                f"  "
                f"{escape_html(signal.explanation)}"
            )

        why_text = "\n".join(
            why_lines
        )

    else:

        why_text = (
            "• No significant risk indicators "
            "detected by the current rules."
        )

    # =====================================
    # ANALYZER STATUS
    # =====================================

    analyzer_errors = []

    for error in (
        dns_result.get(
            "errors",
            [],
        )
        or []
    ):

        analyzer_errors.append(
            str(error)
        )

    rdap_error = rdap_result.get(
        "error"
    )

    if rdap_error:

        analyzer_errors.append(
            str(rdap_error)
        )

    for error in (
        website_result.get(
            "errors",
            [],
        )
        or []
    ):

        analyzer_errors.append(
            str(error)
        )

    impersonation_error = (
        impersonation_result.get(
            "error"
        )
    )

    if impersonation_error:

        analyzer_errors.append(
            str(impersonation_error)
        )

    if reputation_error:

        analyzer_errors.append(
            reputation_error
        )

    analyzer_errors = list(
        dict.fromkeys(
            analyzer_errors
        )
    )

    if analyzer_errors:

        analyzer_status_text = "\n".join(
            f"• {escape_html(error)}"
            for error in analyzer_errors
        )

    else:

        analyzer_status_text = "• None"

    # =====================================
    # FINAL REPORT
    # =====================================

    report = (
        "🔎 <b>FraudLens Investigation</b>\n\n"

        f"<b>Target:</b> "
        f"<code>{escape_html(target)}</code>\n"

        f"<b>Risk:</b> {risk_display}\n"

        f"<b>Score:</b> {score}/100\n"

        f"<b>Confidence:</b> "
        f"{escape_html(confidence)}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🔗 <b>URL ANALYSIS</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"{url_analysis_text}\n\n"

        f"<b>HTTPS:</b> "
        f"{https_text}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🕵️ <b>IMPERSONATION INTELLIGENCE</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"<b>Status:</b> "
        f"{impersonation_status}\n"

        f"<b>Brand:</b> "
        f"{escape_html(impersonation_brand)}\n\n"

        "<b>Indicators:</b>\n"
        f"{impersonation_indicator_text}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "📅 <b>DOMAIN INTELLIGENCE</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"<b>Domain age:</b> "
        f"{domain_age}\n"

        f"<b>Registered:</b> "
        f"{escape_html(registered)}\n"

        f"<b>Registrar:</b> "
        f"{escape_html(registrar)}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🌐 <b>WEBSITE INTELLIGENCE</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"<b>Status:</b> "
        f"{website_status}\n"

        f"<b>Final URL:</b> "
        f"<code>{escape_html(final_url)}</code>\n"

        f"<b>Redirects:</b> "
        f"{redirect_count}\n"

        f"<b>Response time:</b> "
        f"{escape_html(response_time_text)}\n"

        f"<b>Content type:</b> "
        f"{escape_html(content_type)}\n"

        f"<b>Page title:</b> "
        f"{escape_html(title)}\n"

        f"<b>Forms:</b> "
        f"{forms}\n"

        f"<b>Password fields:</b> "
        f"{password_fields}\n"

        f"<b>Payment keywords:</b> "
        f"{escape_html(payment_text)}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🛡️ <b>REPUTATION INTELLIGENCE</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"<b>Provider status:</b> "
        f"{reputation_status}\n"

        f"<b>Provider confidence:</b> "
        f"{escape_html(str(reputation_confidence).upper())}\n"

        f"<b>Sources:</b> "
        f"{escape_html(reputation_sources_text)}\n\n"

        f"<b>Engine summary:</b>\n"
        f"{escape_html(reputation_summary)}\n\n"

        f"<b>Assessment:</b>\n"
        f"{escape_html(reputation_explanation)}\n\n"

        "<b>Detections:</b>\n"
        f"{reputation_detections_text}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🌐 <b>DNS INTELLIGENCE</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        "<b>A Records:</b>\n"
        f"{format_list(a_records)}\n\n"

        "<b>MX Records:</b>\n"
        f"{format_list(mx_records)}\n\n"

        "<b>Name Servers:</b>\n"
        f"{format_list(ns_records)}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "🧠 <b>WHY?</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"{why_text}\n\n"

        "━━━━━━━━━━━━━━━━━━\n"
        "⚙️ <b>ANALYZER STATUS</b>\n"
        "━━━━━━━━━━━━━━━━━━\n\n"

        f"{analyzer_status_text}\n\n"

        "⚠️ <i>FraudLens provides a preliminary "
        "automated assessment. A risk score is not "
        "proof that a website is fraudulent or safe.</i>"
    )

    # =====================================
    # SEND FINAL REPORT
    # =====================================

    try:

        await progress.edit_text(
            report,
            parse_mode="HTML",
        )

    except Exception as error:

        try:

            await progress.edit_text(
                "❌ <b>Failed to generate report.</b>\n\n"
                f"<code>{escape_html(error)}</code>",

                parse_mode="HTML",
            )

        except Exception:

            await message.answer(
                "❌ <b>Failed to generate report.</b>\n\n"
                f"<code>{escape_html(error)}</code>",

                parse_mode="HTML",
            )


# =========================================
# QR / QUISHING INVESTIGATION
# =========================================

MAX_QR_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


@dp.message(F.photo)
async def qr_photo_handler(
    message: Message,
):
    """
    Analyze QR codes contained in Telegram photos.

    Workflow:

        Telegram photo
            ↓
        temporary file
            ↓
        decode_qr()
            ↓
        decoded URL
            ↓
        investigate_target()
            ↓
        generate_report()

    QR payloads are never executed.
    Decoded URLs are passed through the normal
    FraudLens investigation pipeline.
    """

    user = message.from_user

    if not user:
        return

    # =====================================
    # GET HIGHEST-RESOLUTION PHOTO
    # =====================================

    if not message.photo:
        return

    photo = message.photo[-1]

    # =====================================
    # SIZE CHECK
    # =====================================

    if (
        photo.file_size is not None
        and photo.file_size > MAX_QR_FILE_SIZE
    ):
        await message.answer(
            "🚫 <b>QR image is too large.</b>\n\n"
            "FraudLens currently accepts QR images up to "
            "<b>10 MB</b>.",
            parse_mode="HTML",
        )
        return

    progress = await message.answer(
        "📱 <b>FraudLens QR / Quishing Analysis</b>\n\n"
        "⏳ Downloading and decoding QR image...",
        parse_mode="HTML",
    )

    temp_path: Path | None = None

    try:

        # =================================
        # CREATE TEMPORARY FILE
        # =================================

        with tempfile.NamedTemporaryFile(
            prefix="fraudlens_qr_",
            suffix=".img",
            delete=False,
        ) as temp_file:

            temp_path = Path(
                temp_file.name
            )

        # =================================
        # DOWNLOAD TELEGRAM PHOTO
        # =================================

        telegram_file = await bot.get_file(
            photo.file_id
        )

        if not telegram_file.file_path:
            raise RuntimeError(
                "Telegram did not provide a file path."
            )

        await bot.download_file(
            telegram_file.file_path,
            destination=temp_path,
        )

        # =================================
        # DEFENSIVE SIZE CHECK
        # =================================

        actual_size = temp_path.stat().st_size

        if actual_size == 0:
            raise ValueError(
                "Downloaded image is empty."
            )

        if actual_size > MAX_QR_FILE_SIZE:
            raise ValueError(
                "Downloaded image exceeds the 10 MB limit."
            )

        # =================================
        # DECODE QR
        # =================================

        qr_result = decode_qr(
            str(temp_path)
        )

        if not isinstance(
            qr_result,
            dict,
        ):
            raise RuntimeError(
                "QR analyzer returned invalid data."
            )

        if not qr_result.get(
            "success",
            False,
        ):
            error = (
                qr_result.get(
                    "error"
                )
                or "QR decoding failed."
            )

            await progress.edit_text(
                "❌ <b>QR analysis failed.</b>\n\n"
                f"<code>{escape_html(error)}</code>",
                parse_mode="HTML",
            )

            return

        # =================================
        # NO QR FOUND
        # =================================

        if not qr_result.get(
            "found",
            False,
        ):
            await progress.edit_text(
                "📱 <b>No QR code detected.</b>\n\n"
                "Please send a clear image containing "
                "a visible QR code.",
                parse_mode="HTML",
            )

            return

        payloads = (
            qr_result.get(
                "payloads",
                [],
            )
            or []
        )

        urls = (
            qr_result.get(
                "urls",
                [],
            )
            or []
        )

        non_url_payloads = (
            qr_result.get(
                "non_url_payloads",
                [],
            )
            or []
        )

        # =================================
        # NON-URL QR PAYLOAD
        # =================================

        if not urls:

            payload_text = (
                "\n".join(
                    f"• <code>{escape_html(payload)}</code>"
                    for payload in payloads
                )
                if payloads
                else "• None"
            )

            await progress.edit_text(
                "📱 <b>QR code detected.</b>\n\n"
                "<b>Payload:</b>\n"
                f"{payload_text}\n\n"
                "⚠️ This QR code does not contain a "
                "URL, so there is no web destination "
                "to investigate.",
                parse_mode="HTML",
            )

            return

        # =================================
        # MULTIPLE URL PAYLOADS
        # =================================

        if len(urls) > 1:

            url_text = "\n".join(
                f"• <code>{escape_html(url)}</code>"
                for url in urls
            )

            await progress.edit_text(
                "📱 <b>Multiple QR URLs detected.</b>\n\n"
                f"{url_text}\n\n"
                "⚠️ FraudLens currently investigates "
                "one QR destination at a time.",
                parse_mode="HTML",
            )

            return

        # =================================
        # INVESTIGATE DECODED URL
        # =================================

        target = str(
            urls[0]
        ).strip()

        await progress.edit_text(
            "📱 <b>QR / Quishing Investigation</b>\n\n"
            f"<b>Decoded URL:</b>\n"
            f"<code>{escape_html(target)}</code>\n\n"
            "⏳ Investigating destination...",
            parse_mode="HTML",
        )

        investigation = investigate_target(
            target
        )

        if not isinstance(
            investigation,
            dict,
        ):
            raise RuntimeError(
                "Investigation pipeline returned invalid data."
            )

        # =================================
        # GENERATE UNIFIED REPORT
        # =================================

        report = generate_report(
            investigation,
            target=target,
        )

        if not report:
            raise RuntimeError(
                "Report generator returned an empty report."
            )

        # =================================
        # QR CONTEXT + REPORT
        # =================================

        final_report = (
            "📱 <b>QR / QUISHING INVESTIGATION</b>\n\n"
            f"<b>Decoded URL:</b>\n"
            f"<code>{escape_html(target)}</code>\n\n"
            f"{escape_html(report)}"
        )

        await progress.edit_text(
            final_report,
            parse_mode="HTML",
        )

    except Exception as error:

        try:

            await progress.edit_text(
                "❌ <b>QR investigation failed.</b>\n\n"
                f"<code>{escape_html(error)}</code>",
                parse_mode="HTML",
            )

        except Exception:

            await message.answer(
                "❌ <b>QR investigation failed.</b>\n\n"
                f"<code>{escape_html(error)}</code>",
                parse_mode="HTML",
            )

    finally:

        # =================================
        # DELETE TEMPORARY IMAGE
        # =================================

        if temp_path is not None:

            try:

                temp_path.unlink(
                    missing_ok=True
                )

            except Exception:
                pass


# =========================================
# MALWARE / FILE INVESTIGATION
# =========================================

MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB


@dp.message(F.document)
async def malware_file_handler(
    message: Message,
):
    """
    Safely analyze a user-uploaded file.

    Files are:
    - downloaded to a temporary directory
    - never executed
    - analyzed using static analysis and hash reputation
    - deleted after analysis
    """

    user = message.from_user

    if not user:
        return

    document = message.document

    if not document:
        return

    # =====================================
    # FILE SIZE CHECK
    # =====================================

    if (
        document.file_size is not None
        and document.file_size > MAX_FILE_SIZE
    ):
        await message.answer(
            "🚫 <b>File is too large.</b>\n\n"
            "FraudLens currently accepts files up to "
            "<b>20 MB</b> for malware analysis.",
            parse_mode="HTML",
        )
        return

    filename = (
        document.file_name
        or "uploaded_file"
    )

    progress = await message.answer(
        "🛡️ <b>FraudLens Malware Analysis</b>\n\n"
        f"<b>File:</b> "
        f"<code>{escape_html(filename)}</code>\n\n"
        "⏳ Downloading and analyzing file...\n\n"
        "The file will not be executed.",
        parse_mode="HTML",
    )

    temp_path: Path | None = None

    try:
        # =================================
        # CREATE TEMPORARY FILE
        # =================================

        with tempfile.NamedTemporaryFile(
            prefix="fraudlens_",
            suffix=".upload",
            delete=False,
        ) as temp_file:

            temp_path = Path(
                temp_file.name
            )

        # =================================
        # DOWNLOAD FROM TELEGRAM
        # =================================

        telegram_file = await bot.get_file(
            document.file_id
        )

        if not telegram_file.file_path:
            raise RuntimeError(
                "Telegram did not provide a file path."
            )

        await bot.download_file(
            telegram_file.file_path,
            destination=temp_path,
        )

        # =================================
        # DEFENSIVE SIZE CHECK
        # =================================

        actual_size = temp_path.stat().st_size

        if actual_size > MAX_FILE_SIZE:
            raise ValueError(
                "Downloaded file exceeds the 20 MB limit."
            )

        # =================================
        # MALWARE INTELLIGENCE
        # =================================

        result = investigate_malware_file(
            temp_path
        )

        if not isinstance(
            result,
            dict,
        ):
            raise RuntimeError(
                "Malware analyzer returned invalid data."
            )

        verdict = result.get(
            "verdict",
            {},
        )

        if not isinstance(
            verdict,
            dict,
        ):
            verdict = {}

        status = str(
            verdict.get(
                "status",
                result.get(
                    "status",
                    "UNKNOWN",
                ),
            )
            or "UNKNOWN"
        ).upper()

        confidence = str(
            verdict.get(
                "confidence",
                "LOW",
            )
            or "LOW"
        ).upper()

        score = verdict.get(
            "score",
            0,
        )

        reasons = verdict.get(
            "reasons",
            [],
        )

        if not isinstance(
            reasons,
            list,
        ):
            reasons = [str(reasons)]

        reasons = [
            str(reason).strip()
            for reason in reasons
            if str(reason).strip()
        ]

        sha256 = str(
            result.get(
                "sha256",
                result.get(
                    "hashes",
                    {}
                ).get(
                    "sha256",
                    "",
                )
                if isinstance(
                    result.get(
                        "hashes",
                        {},
                    ),
                    dict,
                )
                else "",
            )
            or ""
        )

        file_type = str(
            result.get(
                "file_type",
                "Unknown",
            )
            or "Unknown"
        )

        static_score = result.get(
            "static_score",
            verdict.get(
                "static_score",
                0,
            ),
        )

        malicious_count = verdict.get(
            "malicious_count",
            result.get(
                "reputation",
                {},
            ).get(
                "malicious_count",
                0,
            )
            if isinstance(
                result.get(
                    "reputation",
                    {},
                ),
                dict,
            )
            else 0,
        )

        suspicious_count = verdict.get(
            "suspicious_count",
            result.get(
                "reputation",
                {},
            ).get(
                "suspicious_count",
                0,
            )
            if isinstance(
                result.get(
                    "reputation",
                    {},
                ),
                dict,
            )
            else 0,
        )

        if status == "MALICIOUS":
            icon = "🔴"

        elif status == "SUSPICIOUS":
            icon = "🟠"

        elif status == "CLEAN":
            icon = "🟢"

        else:
            icon = "⚪"

        response = (
            f"{icon} <b>Malware Analysis Result</b>\n\n"
            f"<b>File:</b> "
            f"<code>{escape_html(filename)}</code>\n"
            f"<b>Type:</b> "
            f"<code>{escape_html(file_type)}</code>\n"
            f"<b>Status:</b> "
            f"<b>{escape_html(status)}</b>\n"
            f"<b>Confidence:</b> "
            f"{escape_html(confidence)}\n"
            f"<b>Score:</b> "
            f"<code>{escape_html(score)}</code>\n"
            f"<b>Static score:</b> "
            f"<code>{escape_html(static_score)}</code>\n\n"
            f"<b>Malicious detections:</b> "
            f"{escape_html(malicious_count)}\n"
            f"<b>Suspicious detections:</b> "
            f"{escape_html(suspicious_count)}\n"
        )

        if sha256:
            response += (
                "\n<b>SHA-256:</b>\n"
                f"<code>{escape_html(sha256)}</code>\n"
            )

        if reasons:
            response += "\n<b>Reasons:</b>\n"

            for reason in reasons[:8]:
                response += (
                    f"• {escape_html(reason)}\n"
                )

        response += (
            "\n⚠️ <i>This is an automated static "
            "assessment. The file was not executed.</i>"
        )

        await progress.edit_text(
            response,
            parse_mode="HTML",
        )

    except Exception as error:

        await progress.edit_text(
            "❌ <b>Malware analysis failed.</b>\n\n"
            f"<code>{escape_html(error)}</code>\n\n"
            "The uploaded file was not executed.",
            parse_mode="HTML",
        )

    finally:

        # =================================
        # ALWAYS DELETE TEMPORARY FILE
        # =================================

        if temp_path is not None:

            try:
                temp_path.unlink(
                    missing_ok=True
                )

            except OSError:
                pass


# =========================================
# START BOT
# =========================================

async def main():
    """
    Start the Telegram bot.
    """

    print(
        "========================================"
    )

    print(
        "FraudLens is starting..."
    )

    print(
        "========================================"
    )

    await dp.start_polling(
        bot
    )


if __name__ == "__main__":

    asyncio.run(
        main()
    )

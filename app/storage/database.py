"""
FraudLens SQLite persistence layer.

Provides durable storage for:
- Premium user state
- Premium expiry
- Daily investigation usage
- Processed Telegram Stars payments

This module contains persistence only.
Business logic remains in app.premium.access.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterator


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

DEFAULT_DATABASE_PATH = Path("data/fraudlens.db")


# ============================================================
# CONNECTION
# ============================================================

def _connect(
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> sqlite3.Connection:
    """
    Open a SQLite connection.

    Foreign keys are enabled for every connection.
    """

    path = Path(database_path)

    if path != Path(":memory:"):
        path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

    connection = sqlite3.connect(
        str(path),
        timeout=30,
    )

    connection.row_factory = sqlite3.Row

    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    return connection


@contextmanager
def connection(
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> Iterator[sqlite3.Connection]:
    """
    Provide a transactional SQLite connection.
    """

    conn = _connect(database_path)

    try:
        yield conn
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ============================================================
# INITIALIZATION
# ============================================================

def initialize_database(
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> None:
    """
    Create all FraudLens persistence tables if necessary.
    """

    with connection(database_path) as conn:

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                premium INTEGER NOT NULL DEFAULT 0,
                premium_expiry TEXT
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage (
                user_id INTEGER NOT NULL,
                usage_date TEXT NOT NULL,
                investigation_count INTEGER NOT NULL DEFAULT 0,

                PRIMARY KEY (
                    user_id,
                    usage_date
                ),

                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
                    ON DELETE CASCADE
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS payments (
                telegram_payment_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                payload TEXT NOT NULL,
                currency TEXT NOT NULL,
                amount INTEGER NOT NULL,
                created_at TEXT NOT NULL,

                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
                    ON DELETE CASCADE
            )
            """
        )


# ============================================================
# USER RECORD
# ============================================================

def ensure_user(
    user_id: int,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> None:
    """
    Ensure that a user record exists.
    """

    with connection(database_path) as conn:

        conn.execute(
            """
            INSERT OR IGNORE INTO users (
                user_id
            )
            VALUES (?)
            """,
            (user_id,),
        )


# ============================================================
# PREMIUM STATE
# ============================================================

def set_premium_state(
    user_id: int,
    premium: bool,
    expiry: datetime | None,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> None:
    """
    Persist Premium state and expiry.
    """

    ensure_user(
        user_id,
        database_path,
    )

    expiry_text = (
        expiry.astimezone(timezone.utc).isoformat()
        if expiry is not None
        else None
    )

    with connection(database_path) as conn:

        conn.execute(
            """
            UPDATE users
            SET
                premium = ?,
                premium_expiry = ?
            WHERE user_id = ?
            """,
            (
                1 if premium else 0,
                expiry_text,
                user_id,
            ),
        )


def get_premium_state(
    user_id: int,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> tuple[bool, datetime | None]:
    """
    Return:

        (premium_enabled, expiry)
    """

    with connection(database_path) as conn:

        row = conn.execute(
            """
            SELECT
                premium,
                premium_expiry
            FROM users
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

    if row is None:
        return False, None

    expiry = None

    if row["premium_expiry"]:

        expiry = datetime.fromisoformat(
            row["premium_expiry"]
        )

    return bool(row["premium"]), expiry


# ============================================================
# DAILY USAGE
# ============================================================

def get_usage_count(
    user_id: int,
    usage_date: date | None = None,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> int:
    """
    Return investigation count for a given date.
    """

    if usage_date is None:
        usage_date = date.today()

    with connection(database_path) as conn:

        row = conn.execute(
            """
            SELECT investigation_count
            FROM usage
            WHERE user_id = ?
              AND usage_date = ?
            """,
            (
                user_id,
                usage_date.isoformat(),
            ),
        ).fetchone()

    if row is None:
        return 0

    return int(
        row["investigation_count"]
    )


def increment_usage(
    user_id: int,
    usage_date: date | None = None,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> int:
    """
    Atomically increment daily investigation usage.

    Returns the new count.
    """

    if usage_date is None:
        usage_date = date.today()

    ensure_user(
        user_id,
        database_path,
    )

    with connection(database_path) as conn:

        conn.execute(
            """
            INSERT INTO usage (
                user_id,
                usage_date,
                investigation_count
            )
            VALUES (?, ?, 1)

            ON CONFLICT (
                user_id,
                usage_date
            )

            DO UPDATE SET
                investigation_count =
                    investigation_count + 1
            """,
            (
                user_id,
                usage_date.isoformat(),
            ),
        )

        row = conn.execute(
            """
            SELECT investigation_count
            FROM usage
            WHERE user_id = ?
              AND usage_date = ?
            """,
            (
                user_id,
                usage_date.isoformat(),
            ),
        ).fetchone()

    return int(
        row["investigation_count"]
    )


# ============================================================
# PAYMENT IDEMPOTENCY
# ============================================================

def record_payment(
    telegram_payment_id: str,
    user_id: int,
    payload: str,
    currency: str,
    amount: int,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> bool:
    """
    Record a Telegram payment.

    Returns:

        True  -> payment was newly recorded
        False -> payment was already recorded
    """

    if not telegram_payment_id:
        raise ValueError(
            "Telegram payment ID is required."
        )

    ensure_user(
        user_id,
        database_path,
    )

    created_at = datetime.now(
        timezone.utc
    ).isoformat()

    with connection(database_path) as conn:

        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO payments (
                telegram_payment_id,
                user_id,
                payload,
                currency,
                amount,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                telegram_payment_id,
                user_id,
                payload,
                currency,
                amount,
                created_at,
            ),
        )

    return cursor.rowcount == 1


def payment_exists(
    telegram_payment_id: str,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> bool:
    """
    Determine whether a Telegram payment has already
    been processed.
    """

    if not telegram_payment_id:
        return False

    with connection(database_path) as conn:

        row = conn.execute(
            """
            SELECT 1
            FROM payments
            WHERE telegram_payment_id = ?
            LIMIT 1
            """,
            (telegram_payment_id,),
        ).fetchone()

    return row is not None


def process_premium_payment(
    telegram_payment_id: str,
    user_id: int,
    payload: str,
    currency: str,
    amount: int,
    days: int,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> tuple[bool, datetime | None]:
    """
    Atomically record a Premium payment and activate Premium.

    Returns:

        (True, expiry)   -> payment processed successfully
        (False, None)    -> payment was already processed

    If an unexpected error occurs, the entire transaction
    is rolled back.
    """

    if not telegram_payment_id:
        raise ValueError(
            "Telegram payment ID is required."
        )

    if days <= 0:
        raise ValueError(
            "Premium duration must be greater than zero."
        )

    from datetime import timedelta

    now = datetime.now(
        timezone.utc
    )

    with connection(database_path) as conn:

        # Ensure the user exists inside the same transaction.
        conn.execute(
            """
            INSERT OR IGNORE INTO users (
                user_id
            )
            VALUES (?)
            """,
            (user_id,),
        )

        # A duplicate payment must never extend Premium again.
        existing = conn.execute(
            """
            SELECT 1
            FROM payments
            WHERE telegram_payment_id = ?
            LIMIT 1
            """,
            (telegram_payment_id,),
        ).fetchone()

        if existing is not None:
            return False, None

        # Read the user's current Premium state.
        row = conn.execute(
            """
            SELECT
                premium,
                premium_expiry
            FROM users
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        current_premium = bool(
            row["premium"]
        )

        current_expiry = None

        if row["premium_expiry"]:
            current_expiry = datetime.fromisoformat(
                row["premium_expiry"]
            )

        # Active timed Premium is extended.
        if (
            current_premium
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

        # Record the payment.
        conn.execute(
            """
            INSERT INTO payments (
                telegram_payment_id,
                user_id,
                payload,
                currency,
                amount,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                telegram_payment_id,
                user_id,
                payload,
                currency,
                amount,
                now.isoformat(),
            ),
        )

        # Activate Premium in the same transaction.
        conn.execute(
            """
            UPDATE users
            SET
                premium = 1,
                premium_expiry = ?
            WHERE user_id = ?
            """,
            (
                expiry.isoformat(),
                user_id,
            ),
        )

    return True, expiry


def test_process_premium_payment_rolls_back_on_failure(
    tmp_path,
):
    database_path = (
        tmp_path / "fraudlens.db"
    )

    initialize_database(
        database_path
    )

    user_id = 777777
    payment_id = "test-payment-rollback-001"

    # Force a database failure after the payment
    # transaction has started by passing an invalid
    # value that violates the payments schema.
    try:
        process_premium_payment(
            telegram_payment_id=payment_id,
            user_id=user_id,
            payload=None,
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    except Exception:
        pass
    else:
        raise AssertionError(
            "Expected payment processing to fail."
        )

    # The payment must NOT have been committed.
    assert payment_exists(
        payment_id,
        database_path=database_path,
    ) is False

    # Premium must NOT have been activated.
    premium, expiry = get_premium_state(
        user_id,
        database_path=database_path,
    )

    assert premium is False
    assert expiry is None

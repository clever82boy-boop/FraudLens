from datetime import datetime, timezone

from app.storage.database import (
    get_premium_state,
    initialize_database,
    payment_exists,
    process_premium_payment,
)


def test_process_premium_payment_is_idempotent(
    tmp_path,
):
    database_path = (
        tmp_path / "fraudlens.db"
    )

    initialize_database(
        database_path
    )

    payment_id = "test-payment-001"
    user_id = 123456

    processed, expiry = (
        process_premium_payment(
            telegram_payment_id=payment_id,
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert processed is True
    assert expiry is not None
    assert expiry > datetime.now(
        timezone.utc
    )

    assert payment_exists(
        payment_id,
        database_path=database_path,
    ) is True

    duplicate_processed, duplicate_expiry = (
        process_premium_payment(
            telegram_payment_id=payment_id,
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert duplicate_processed is False
    assert duplicate_expiry is None

    premium, stored_expiry = (
        get_premium_state(
            user_id,
            database_path=database_path,
        )
    )

    assert premium is True
    assert stored_expiry == expiry


def test_process_premium_payment_extends_active_premium(
    tmp_path,
):
    database_path = (
        tmp_path / "fraudlens.db"
    )

    initialize_database(
        database_path
    )

    user_id = 987654

    first_processed, first_expiry = (
        process_premium_payment(
            telegram_payment_id="test-payment-001",
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert first_processed is True
    assert first_expiry is not None

    second_processed, second_expiry = (
        process_premium_payment(
            telegram_payment_id="test-payment-002",
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert second_processed is True
    assert second_expiry is not None

    assert second_expiry > first_expiry

    premium, stored_expiry = (
        get_premium_state(
            user_id,
            database_path=database_path,
        )
    )

    assert premium is True
    assert stored_expiry == second_expiry


def test_process_premium_payment_restarts_expired_premium(
    tmp_path,
):
    database_path = (
        tmp_path / "fraudlens.db"
    )

    initialize_database(
        database_path
    )

    user_id = 555555

    first_processed, first_expiry = (
        process_premium_payment(
            telegram_payment_id="test-payment-expired-001",
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert first_processed is True
    assert first_expiry is not None

    # Simulate the user's Premium expiring.
    from datetime import timedelta

    expired_expiry = (
        datetime.now(timezone.utc)
        - timedelta(days=1)
    )

    from app.storage.database import set_premium_state

    set_premium_state(
        user_id=user_id,
        premium=True,
        expiry=expired_expiry,
        database_path=database_path,
    )

    second_processed, second_expiry = (
        process_premium_payment(
            telegram_payment_id="test-payment-expired-002",
            user_id=user_id,
            payload="fraudlens_premium_30_days",
            currency="XTR",
            amount=750,
            days=30,
            database_path=database_path,
        )
    )

    assert second_processed is True
    assert second_expiry is not None

    # It must start from now, not from the old expired date.
    assert second_expiry > datetime.now(
        timezone.utc
    )

    assert second_expiry > expired_expiry

    premium, stored_expiry = (
        get_premium_state(
            user_id,
            database_path=database_path,
        )
    )

    assert premium is True
    assert stored_expiry == second_expiry

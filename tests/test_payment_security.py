import asyncio

from app import bot as bot_module


class FakeUser:
    def __init__(self, user_id=123456):
        self.id = user_id


class FakePayment:
    def __init__(
        self,
        payload="fraudlens_premium_30_days",
        currency="XTR",
        total_amount=None,
        payment_id="telegram-charge-001",
    ):
        self.invoice_payload = payload
        self.currency = currency
        self.total_amount = (
            bot_module.PREMIUM_STARS
            if total_amount is None
            else total_amount
        )
        self.telegram_payment_charge_id = payment_id


class FakeMessage:
    def __init__(
        self,
        payment=None,
        user=None,
    ):
        self.from_user = (
            user
            if user is not None
            else FakeUser()
        )

        self.successful_payment = payment
        self.answers = []

    async def answer(
        self,
        text,
        **kwargs,
    ):
        self.answers.append(
            {
                "text": text,
                "kwargs": kwargs,
            }
        )


def test_successful_payment_rejects_invalid_payload(
    monkeypatch,
):
    called = False

    def fake_process(**kwargs):
        nonlocal called
        called = True
        return True, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment(
            payload="fraudlens_fake_payload"
        )
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert called is False
    assert len(message.answers) == 1
    assert "invalid" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_rejects_invalid_currency(
    monkeypatch,
):
    called = False

    def fake_process(**kwargs):
        nonlocal called
        called = True
        return True, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment(
            currency="USD"
        )
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert called is False
    assert len(message.answers) == 1
    assert "currency" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_rejects_invalid_amount(
    monkeypatch,
):
    called = False

    def fake_process(**kwargs):
        nonlocal called
        called = True
        return True, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment(
            total_amount=bot_module.PREMIUM_STARS + 1
        )
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert called is False
    assert len(message.answers) == 1
    assert "amount" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_rejects_missing_payment_id(
    monkeypatch,
):
    called = False

    def fake_process(**kwargs):
        nonlocal called
        called = True
        return True, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment(
            payment_id=""
        )
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert called is False
    assert len(message.answers) == 1
    assert "payment verification failed" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_processes_valid_payment(
    monkeypatch,
):
    captured = {}

    def fake_process(**kwargs):
        captured.update(kwargs)
        return True, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment()
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert captured["telegram_payment_id"] == (
        "telegram-charge-001"
    )

    assert captured["user_id"] == 123456

    assert captured["payload"] == (
        "fraudlens_premium_30_days"
    )

    assert captured["currency"] == "XTR"

    assert captured["amount"] == (
        bot_module.PREMIUM_STARS
    )

    assert captured["days"] == (
        bot_module.PREMIUM_DAYS
    )

    assert len(message.answers) == 1
    assert "payment successful" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_handles_duplicate(
    monkeypatch,
):
    def fake_process(**kwargs):
        return False, None

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment()
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert len(message.answers) == 1
    assert "already been processed" in (
        message.answers[0]["text"].lower()
    )


def test_successful_payment_handles_processing_failure(
    monkeypatch,
):
    def fake_process(**kwargs):
        raise RuntimeError(
            "database failure"
        )

    monkeypatch.setattr(
        bot_module,
        "process_premium_payment",
        fake_process,
    )

    message = FakeMessage(
        FakePayment()
    )

    asyncio.run(
        bot_module.successful_payment_handler(
            message
        )
    )

    assert len(message.answers) == 1

    response = message.answers[0]["text"]

    assert "activation failed" in (
        response.lower()
    )

    assert "database failure" in response

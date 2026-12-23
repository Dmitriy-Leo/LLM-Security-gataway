import asyncio
import os

import pytest
from dotenv import load_dotenv

from alerts import send_telegram


def test_send_real_telegram():
    """Реальная отправка сообщения в Telegram-бота через Bot API."""
    load_dotenv()

    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    assert bot_token, "Не задан TELEGRAM_BOT_TOKEN"
    assert chat_id, "Не задан TELEGRAM_CHAT_ID"

    notification = {
        "event_id": "test-123",
        "created_at": "2026-12-20T12:00:00+00:00",
        "request_id": 123,
        "user_id": "test-user",
        "event_type": "PASSWORD",
        "severity": "HIGH",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1,
    }
    print("TOKEN:", repr(bot_token[:12]), "...", "len=", len(bot_token))
    print("CHAT_ID:", repr(chat_id))
    ok = asyncio.run(send_telegram(notification, bot_token, chat_id))
    assert ok is True, "Telegram не принял сообщение — проверьте токен и chat_id"
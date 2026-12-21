import pytest
import os

from alerts import send_email
"""
def test_send_real_email():
    """
#Проверяет реальную отправку письма через SMTP.
"""

    # Адрес отправителя и пароль приложения берём из переменных окружения
    sender_email = os.getenv("EMAIL_ADDRESS")
    sender_password = os.getenv("EMAIL_PASSWORD")

    # Проверяем, что настройки указаны
    assert sender_email, "Не задан EMAIL_ADDRESS"
    assert sender_password, "Не задан EMAIL_PASSWORD"

    # Адрес, на который отправляем тестовое письмо
    recipient_email = "zuzuz86zu@gmail.com"

    # Тестовое уведомление
    notification = {
        "event_id": "test-123",
        "created_at": "2026-12-20T12:00:00+00:00",
        "request_id": 123,
        "event_type": "API_SECRET",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1
    }

    # Вызываем настоящую функцию отправки
    result = send_email(notification, recipient_email)

    # Проверяем, что отправка прошла успешно
    assert result is True, "Не удалось отправить письмо :("
    """
from unittest.mock import MagicMock, patch

@patch("smtplib.SMTP_SSL")
def test_send_email_calls_smtp(mock_smtp, monkeypatch):
    monkeypatch.setenv("EMAIL_ADDRESS", "a@b.c")
    monkeypatch.setenv("EMAIL_PASSWORD", "pwd")

    import importlib
    import alerts
    importlib.reload(alerts)

    # send_email делает `server = SMTP_SSL(...)` и потом вызывает login
    # на этом объекте (без `as` в `with`), поэтому проверяем mock_smtp.return_value.
    server = mock_smtp.return_value

    notification = {
        "event_id": "test-123",
        "created_at": "2026-12-20T12:00:00+00:00",
        "request_id": 123,
        "event_type": "API_SECRET",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1,
    }

    ok = alerts.send_email(notification, "zuzuz86zu@gmail.com")

    assert ok is True
    # SMTP_SSL вызван с нужными аргументами
    mock_smtp.assert_called_once_with("smtp.gmail.com", 465, timeout=10)
    # login и send_message — на объекте, который вернул SMTP_SSL
    server.login.assert_called_once_with("a@b.c", "pwd")
    server.send_message.assert_called_once()

@pytest.mark.parametrize(
    "recipient_email",
    [
        "zuzuz86zu@gmail.com",
    ],
)
def test_send_real_email(recipient_email):
    """Реальная отправка письма через Gmail SMTP на указанный адрес."""
    sender_email = os.getenv("EMAIL_ADDRESS")
    sender_password = os.getenv("EMAIL_PASSWORD")

    assert sender_email, "Не задан EMAIL_ADDRESS"
    assert sender_password, "Не задан EMAIL_PASSWORD"

    notification = {
        "event_id": "test-123",
        "created_at": "2026-12-20T12:00:00+00:00",
        "request_id": 123,
        "event_type": "API_SECRET",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1,
    }

    result = send_email(notification, recipient_email)

    assert result is True, f"Не удалось отправить письмо на {recipient_email}"
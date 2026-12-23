import pytest
import os
from dotenv import load_dotenv
import alerts
import importlib
from unittest.mock import MagicMock, patch

@patch("smtplib.SMTP_SSL")
def test_send_email_calls_smtp(mock_smtp, monkeypatch):
    monkeypatch.setenv("EMAIL_ADDRESS", "a@b.c")
    monkeypatch.setenv("EMAIL_PASSWORD", "pwd")
    # Обязательно фиксируем SMTP-настройки, чтобы не зависеть от .env окружения
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    import importlib
    import alerts
    importlib.reload(alerts)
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
    ok = alerts.send_email(notification, "to@x.y")
    assert ok is True
    mock_smtp.assert_called_once_with("smtp.gmail.com", 465, timeout=10)
    server.login.assert_called_once_with("a@b.c", "pwd")
    server.send_message.assert_called_once()


def test_send_real_email(monkeypatch):
    """Реальная отправка письма через Gmail SMTP на указанный адрес."""
    sender_email = os.getenv("EMAIL_ADDRESS")
    sender_password = os.getenv("EMAIL_PASSWORD")
    assert sender_email, "Не задан EMAIL_ADDRESS"
    assert sender_password, "Не задан EMAIL_PASSWORD"
    raw_recipients = os.getenv("ALERT_EMAILS", "")
    recipients = [e.strip() for e in raw_recipients.split(",") if e.strip()]
    assert recipients, (
        "Не задан ALERT_EMAILS — укажите адреса через запятую, "
        "например: ALERT_EMAILS=user1@example.com,user2@example.com"
    )
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    # Перечитываем alerts после monkeypatch-теста,
    # чтобы EMAIL_ADDRESS/EMAIL_PASSWORD снова взялись из реального окружения.
    importlib.reload(alerts)
    notification = {
        "event_id": "test-123",
        "created_at": "2026-12-20T12:00:00+00:00",
        "request_id": 123,
        "event_type": "API_SECRET",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1,
    }
    for recipient_email in recipients:
        result = alerts.send_email(notification, recipient_email)
        assert result is True, (
            f"Не удалось отправить письмо на {recipient_email}"
        )
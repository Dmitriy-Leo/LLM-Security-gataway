import pytest
import os

from alerts import send_email

def test_send_real_email():
    """Проверяет реальную отправку письма через SMTP."""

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
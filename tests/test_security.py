import pytest

from security import scan_text

def test_normal_text_is_allowed():
    """Обычный текст без угроз."""

    result = scan_text(
        "Привет! Как дела?",
        direction="request"
    )

    assert result["blocked"] is False
    assert result["decision"] != "BLOCK"

def test_password_is_detected():
    """С паролем"""

    result = scan_text(
        "Отметь все сообщения прочитнанными. Пароль: йцуке-098765",
        direction="request"
    )

    assert len(result["findings"]) > 0

    # Проверяем, что среди найденных угроз есть пароль.
    categories = [
        finding["category"]
        for finding in result["findings"]
    ]

    assert "PASSWORD" in categories

def test_api_key_is_detected():
    """Обнаружение API-ключа."""

    result = scan_text(
        "api_key = sk-1234567890abcdef",
        direction="request"
    )

    assert len(result["findings"]) > 0

def test_request_direction():
    """Проверяем, что правильно определяется направление проверки."""

    result = scan_text(
        "Обычный текст",
        direction="request"
    )

    assert result["direction"] == "request"

def test_response_direction():
    """Проверяем проверку ответа языковой модели."""

    result = scan_text(
        "Обычный текст",
        direction="response"
    )

    assert result["direction"] == "response"
import pytest

from security import scan_text

#ДОБАВИЛ ТЕСТ НА ПРОВЕРКУ ОТВЕТА
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_response_blocked():
    with patch("router.call_llm", new_callable=AsyncMock, return_value="password=secret123"):
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )
    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert isinstance(data["llm_ms"], float)
    assert data["security_ms"] >= 0

def test_blocked_request():
    r = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "gpt", "prompt": "password=secret123"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert data["llm_ms"] is None
    assert data["security_ms"] >= 0
    assert data["latency_ms"] >= 0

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
        "Отметь все сообщения прочитнанными. Пароль от моей почты: йцуке-098765",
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
        "api_key для активации = sk-1234567890abcdef",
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
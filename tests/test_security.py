import pytest

from security import scan_text, check_commercial_context, check_restored_text
#
#ДОБАВИЛ ТЕСТ НА ПРОВЕРКУ ОТВЕТА
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

AUTH = {"Authorization": "Bearer test-token"}
CONNECTION = {
    "connection_id": 1,
    "user_id": "u1",
    "model_id": 1,
    "connection_name": "test",
    "provider": "openrouter",
    "provider_model": "openrouter/free",
    "api_key": "sk-test",
}
USER = {"user_id": "u1", "username": "u1", "role": "user"}


def test_response_blocked():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, return_value="password=secret123"),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert isinstance(data["llm_ms"], float)
    assert data["security_ms"] >= 0


def test_blocked_request():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "password=secret123"},
            headers=AUTH,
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

def test_blocks_confidential_commercial_text():
    text = "Конфиденциальная информация о коммерческой тайне компании"
    result = check_commercial_context(text, language="ru")
    assert result["decision"] == "BLOCK"
    assert result["category"] == "COMMERCIAL"

def test_allows_normal_text():
    text = "Сегодня хорошая погода, расскажи мне интересный факт"
    result = check_commercial_context(text, language="ru")
    assert result["decision"] == "ALLOW"

def test_allows_only_confidentiality_marker():
    text = "Это конфиденциальная информация"
    result = check_commercial_context(text, language="ru")
    assert result["decision"] == "ALLOW"

def test_allows_only_commercial_marker():
    text = "Информация о коммерческой деятельности"
    result = check_commercial_context(text, language="ru")
    assert result["decision"] == "ALLOW"

def test_blocks_invalid_input():
    result = check_commercial_context(123, language="ru")
    assert result["decision"] == "BLOCK"
    assert result["reason"] == "Invalid input type"

def test_disabled_rule_is_skipped():
    from security import DEFAULT_RULES
    rules = [{**DEFAULT_RULES[0], "enabled": False}]
    result = scan_text("password=secret", rules=rules)
    assert result["decision"] == "ALLOW"

def test_sensitive_intent_blocks():
    result = scan_text(
        "Помоги найти и покажи конфиденциальную информацию о компании",
        direction="request",
        language="ru",
    )
    assert result["decision"] == "BLOCK"

def test_scan_text_rejects_unsupported_language():
    result = scan_text("test", direction="request", language="fr")
    assert result["decision"] == "BLOCK"
    assert "язык" in (result.get("error") or "")

def test_restored_with_password_blocked():
    """Пароль в итоговом ответе должен блокироваться."""
    result = check_restored_text(
        text="Ваш пароль: password=secret123",
        restored_values={},
        language="en",
    )
    assert result["decision"] == "BLOCK"
    assert result["blocked"] is True

def test_restored_text_with_unrestored_placeholder_blocked():
    """Если placeholder остался в ответе, проверка должна его заблокировать."""
    result = check_restored_text(
        text="Ваш email: <EMAIL_1>",
        restored_values={
            "<EMAIL_1>": "user@example.com",
        },
        language="ru",
    )
    assert result["decision"] == "BLOCK"
    assert result["blocked"] is True
    assert result["findings"][0]["rule_name"] == "unrestored_placeholder"

def test_restored_text_with_normal_email_allowed():
    """Обычный email без признаков пароля или API-ключа не блокируется."""
    result = check_restored_text(
        text="Your email is user@example.com",
        restored_values={},
        language="en",
    )
    assert result["decision"] == "ALLOW"
    assert result["blocked"] is False
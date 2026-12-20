from unittest.mock import AsyncMock, patch

import pytest

from fastapi.testclient import TestClient
from llm import LLMTimeout, LLMUnavailable, LLMConfigError
from main import app


client = TestClient(app)


def test_chat_success():
    with patch("router.call_llm", new_callable=AsyncMock, return_value="hello from mock"):
        response = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["answer"] == "hello from mock"
    assert data["model"] == "gpt"
    assert data["blocked"] is False
    assert data["latency_ms"] >= 0
    assert data["security_ms"] >= 0
    assert isinstance(data["llm_ms"], float)
    assert data["llm_ms"] >= 0
    assert data["latency_ms"] >= data["security_ms"] + data["llm_ms"] - 1e-6


def test_chat_empty_prompt():
    response = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "gpt", "prompt": ""},
    )
    assert response.status_code == 422


def test_chat_unknown_model():
    response = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "claude", "prompt": "hello"},
    )
    assert response.status_code == 422
def test_chat_routes_gpt():
    with patch("router.call_llm", new_callable=AsyncMock, return_value="ok") as mock_llm:
        r = client.post("/v1/chat", json={"user_id": "u1", "model": "gpt", "prompt": "hi"})
    assert r.status_code == 200
    mock_llm.assert_awaited_once_with("gpt", "hi")
def test_chat_routes_llama():
    with patch("router.call_llm", new_callable=AsyncMock, return_value="ok") as mock_llm:
        r = client.post("/v1/chat", json={"user_id": "u1", "model": "llama", "prompt": "hi"})
    assert r.status_code == 200
    mock_llm.assert_awaited_once_with("llama", "hi")

def test_unknown_model_returns_422():
    r = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "claude", "prompt": "hello"},
    )
    assert r.status_code == 422
def test_empty_prompt_returns_422():
    r = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "gpt", "prompt": ""},
    )
    assert r.status_code == 422
from llm import MODEL_MAP

def test_model_map_contains_both_keys():
    assert set(MODEL_MAP) >= {"gpt", "llama"}
def test_llm_config_error_returns_500():
    with patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMConfigError("no key")):
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )
    assert r.status_code == 500
def test_llm_unavailable_returns_502():
    with patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMUnavailable("down")):
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )
    assert r.status_code == 502
def test_llm_timeout_returns_504():
    with patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMTimeout()):
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )
    assert r.status_code == 504

def test_response_blocked():
    with patch("router.call_llm", new_callable=AsyncMock, return_value="password=secret123"):
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
        )

    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True

def test_blocked_request_does_not_call_llm():
    with patch("router.call_llm", new_callable=AsyncMock) as mock_llm:
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "password=secret123"},
        )

    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert data["llm_ms"] is None
    mock_llm.assert_not_called()
from unittest.mock import AsyncMock, patch

import pytest

from fastapi.testclient import TestClient

from main import app


client = TestClient(app)


def test_chat_success():
    response = client.post(
        "/v1/chat",
        json={"user_id": "u1", "model": "gpt", "prompt": "hello"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["answer"] == "stub"
    assert data["model"] == "gpt"
    assert data["blocked"] is False
    assert isinstance(data["latency_ms"], float)
    assert data["latency_ms"] >= 0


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
    r = client.post("/v1/chat", json={"user_id": "u1", "model": "claude", "prompt": "hi"})
    assert r.status_code == 422
from llm import MODEL_MAP

def test_model_map_contains_both_keys():
    assert set(MODEL_MAP) >= {"gpt", "llama"}
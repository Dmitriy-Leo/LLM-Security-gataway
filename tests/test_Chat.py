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
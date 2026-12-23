from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from llm import LLMTimeout, LLMUnavailable, LLMConfigError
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


def _patch_common(call_llm_mock):
    return (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, **call_llm_mock),
    )


def test_chat_success():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, return_value="hello from mock"),
    ):
        response = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )

    assert response.status_code == 200
    data = response.json()
    assert data["answer"] == "hello from mock"
    assert data["model"] == "openrouter/free"
    assert data["blocked"] is False
    assert data["latency_ms"] >= 0
    assert data["security_ms"] >= 0
    assert isinstance(data["llm_ms"], float)
    assert data["llm_ms"] >= 0


def test_chat_missing_auth_returns_401():
    r = client.post("/v1/chat", json={"connection_id": 1, "prompt": "hello"})
    assert r.status_code == 401


def test_chat_invalid_auth_returns_401():
    with patch("router.get_user_by_session", return_value=None):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 401


def test_chat_connection_not_found_returns_404():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=None),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 404


def test_chat_empty_prompt_returns_422():
    r = client.post(
        "/v1/chat",
        json={"connection_id": 1, "prompt": ""},
        headers=AUTH,
    )
    assert r.status_code == 422


def test_chat_invalid_connection_id_returns_422():
    r = client.post(
        "/v1/chat",
        json={"connection_id": 0, "prompt": "hello"},
        headers=AUTH,
    )
    assert r.status_code == 422


def test_chat_calls_llm_with_connection_data():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, return_value="ok") as mock_llm,
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hi"},
            headers=AUTH,
        )
    assert r.status_code == 200
    mock_llm.assert_awaited_once_with(
        "openrouter", "openrouter/free", "sk-test", "hi",
        file_bytes=None, filename=None,
    )


def test_llm_config_error_returns_500():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMConfigError("no key")),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 500


def test_llm_unavailable_returns_502():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMUnavailable("down")),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 502


def test_llm_timeout_returns_504():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock, side_effect=LLMTimeout()),
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hello"},
            headers=AUTH,
        )
    assert r.status_code == 504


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
    assert r.json()["blocked"] is True


def test_blocked_request_does_not_call_llm():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.call_llm", new_callable=AsyncMock) as mock_llm,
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
    mock_llm.assert_not_called()
def test_call_llm_gigachat_with_file():
    import asyncio
    from unittest.mock import AsyncMock, patch
    from llm import call_llm

    async def run():
        with (
            patch("llm._upload_gigachat_file", new_callable=AsyncMock, return_value="file-1") as mock_upload,
            patch("llm._call_gigachat", new_callable=AsyncMock, return_value="giga answer") as mock_chat,
        ):
            result = await call_llm(
                "gigachat", "GigaChat-2", "auth-key", "hi",
                file_bytes=b"masked-bytes", filename="test.pdf",
            )
        assert result == "giga answer"
        mock_upload.assert_awaited_once_with(b"masked-bytes", "test.pdf", "auth-key")
        mock_chat.assert_awaited_once_with("hi", "GigaChat-2", "auth-key", file_id="file-1")

    asyncio.run(run())
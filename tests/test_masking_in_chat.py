from types import SimpleNamespace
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


def test_masked_prompt_sent_to_llm():
    fake_result = SimpleNamespace(
        masked_text="hi [EMAIL_1]",
        mapping={"[EMAIL_1]": "a@b.com"},
        masked_count=1,
        masked_entities=[],
    )
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.masking", return_value=fake_result) as mock_mask,
        patch("router.restore_pii", side_effect=lambda t, m: t + " a@b.com") as mock_restore,
        patch("router.call_llm", new_callable=AsyncMock, return_value="ok") as mock_llm,
    ):
        r = client.post(
            "/v1/chat",
            json={"connection_id": 1, "prompt": "hi a@b.com"},
            headers=AUTH,
        )

    assert r.status_code == 200
    mock_mask.assert_called_once()
    mock_llm.assert_awaited_once_with(
        "openrouter", "openrouter/free", "sk-test", "hi [EMAIL_1]",
        file_bytes=None, filename=None,
    )
    mock_restore.assert_called_once_with("ok", {"[EMAIL_1]": "a@b.com"})
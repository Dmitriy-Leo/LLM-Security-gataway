from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_masked_prompt_sent_to_llm():
    fake_result = SimpleNamespace(
        masked_text="hi [EMAIL_1]",
        mapping={"[EMAIL_1]": "a@b.com"},
        masked_count=1,
    )
    with patch("router.masking", return_value=fake_result) as mock_mask, \
         patch("router.restore_pii", side_effect=lambda t, m: t + " a@b.com") as mock_restore, \
         patch("router.call_llm", new_callable=AsyncMock, return_value="ok") as mock_llm:
        r = client.post(
            "/v1/chat",
            json={"user_id": "u1", "model": "gpt", "prompt": "hi a@b.com"},
        )

    assert r.status_code == 200
    mock_mask.assert_called_once()
    mock_llm.assert_awaited_once_with("gpt", "hi [EMAIL_1]")
    mock_restore.assert_called_once_with("ok", {"[EMAIL_1]": "a@b.com"})
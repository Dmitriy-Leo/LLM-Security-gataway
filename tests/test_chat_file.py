from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from main import app
from file_masking import FileMaskingError
from router import MAX_FILE_SIZE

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


def _scan_allow(direction="request"):
    return {"decision": "ALLOW", "blocked": False, "findings": [], "direction": direction}


def _scan_blocked(direction="request"):
    return {
        "decision": "BLOCK",
        "blocked": True,
        "findings": [{
            "rule_id": 1, "rule_name": "pwd", "category": "PASSWORD",
            "severity": "HIGH", "action": "BLOCK",
        }],
        "direction": direction,
    }


def _mask_result(masked_text="combined [EMAIL_1]", mapping=None, masked_count=1):
    return SimpleNamespace(
        masked_text=masked_text,
        mapping=mapping if mapping is not None else {"[EMAIL_1]": "test@example.com"},
        masked_count=masked_count,
        masked_entities=[],
    )


def test_chat_file_success():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.scan_text", return_value=_scan_allow()),
        patch("router.FileMasking.prepare_file", return_value=("file text", None)),
        patch("router.FileMasking.combine_text", return_value=("prompt\n\nfile text", 7)),
        patch("router.FileMasking.split_entities", return_value=([], [])),
        patch("router.FileMasking.create_file", return_value=b"masked-bytes"),
        patch("router.masking", return_value=_mask_result()),
        patch("router.restore_pii", side_effect=lambda text, mapping: text),
        patch("router.call_llm", new_callable=AsyncMock, return_value="hello from mock"),
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "Что в файле?"},
            files={"file": ("test.txt", b"file text", "text/plain")},
            headers=AUTH,
        )

    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is False
    assert data["answer"] == "hello from mock"
    assert data["model"] == "openrouter/free"
    assert isinstance(data["llm_ms"], float)
    assert data["llm_ms"] >= 0


def test_chat_file_415_unsupported_format():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "hi"},
            files={"file": ("test.zip", b"dummy", "application/zip")},
            headers=AUTH,
        )
    assert r.status_code == 415
    assert "Unsupported file format" in r.json()["detail"]


def test_chat_file_413_too_large():
    big = b"x" * (MAX_FILE_SIZE + 1)
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "hi"},
            files={"file": ("big.txt", big, "text/plain")},
            headers=AUTH,
        )
    assert r.status_code == 413
    assert r.json()["detail"] == "File too large"


def test_chat_file_422_prepare_error():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.scan_text", return_value=_scan_allow()),
        patch("router.FileMasking.prepare_file", side_effect=FileMaskingError("bad file")),
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "hi"},
            files={"file": ("broken.pdf", b"not a pdf", "application/pdf")},
            headers=AUTH,
        )
    assert r.status_code == 422
    assert "bad file" in r.json()["detail"]


def test_chat_file_blocked_by_prompt_does_not_call_llm():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.scan_text", return_value=_scan_blocked()),
        patch("router.call_llm", new_callable=AsyncMock) as mock_llm,
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "password=secret123"},
            files={"file": ("test.txt", b"file text", "text/plain")},
            headers=AUTH,
        )
    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert data["llm_ms"] is None
    mock_llm.assert_not_called()


def test_chat_file_blocked_by_file_does_not_call_llm():
    def scan_side_effect(text, direction="request", **kwargs):
        if "password" in text:
            return _scan_blocked(direction)
        return _scan_allow(direction)

    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=CONNECTION),
        patch("router.save_request", return_value=1),
        patch("router.save_security_event"),
        patch("router.create_alert", return_value=[]),
        patch("router.save_alerts_to_database"),
        patch("router.scan_text", side_effect=scan_side_effect),
        patch("router.FileMasking.prepare_file", return_value=("password=secret123", None)),
        patch("router.call_llm", new_callable=AsyncMock) as mock_llm,
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "hi"},
            files={"file": ("test_secret.txt", b"password=secret123", "text/plain")},
            headers=AUTH,
        )
    assert r.status_code == 200
    data = r.json()
    assert data["blocked"] is True
    assert data["llm_ms"] is None
    mock_llm.assert_not_called()


def test_chat_file_connection_not_found_returns_404():
    with (
        patch("router.get_user_by_session", return_value=USER),
        patch("router.get_connection_for_llm", return_value=None),
    ):
        r = client.post(
            "/v1/chat/file",
            data={"connection_id": "1", "prompt": "hi"},
            files={"file": ("test.txt", b"file text", "text/plain")},
            headers=AUTH,
        )
    assert r.status_code == 404


def test_chat_file_missing_auth_returns_401():
    r = client.post(
        "/v1/chat/file",
        data={"connection_id": "1", "prompt": "hi"},
        files={"file": ("test.txt", b"file text", "text/plain")},
    )
    assert r.status_code == 401
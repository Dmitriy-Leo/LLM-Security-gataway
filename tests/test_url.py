def test_dispatch_alerts_sends_to_each_url(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock
    import alerts, asyncio

    events = [{
        "request_id": 1, "user_id": "u1", "event_type": "PASSWORD",
        "severity": "HIGH", "action": "blocked", "stage": "request",
        "rule_id": 1, "created_at": "2026-12-21T00:00:00+00:00",
    }]

    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_client.post.return_value = mock_response

    class FakeCtx:
        async def __aenter__(self): return mock_client
        async def __aexit__(self, *a): return False

    monkeypatch.setattr(alerts.httpx, "AsyncClient", lambda **kw: FakeCtx())

    result = asyncio.run(alerts.dispatch_alerts(
        events, ["https://a.example/h", "https://b.example/h"]
    ))
    assert result["sent"] == 2
    assert result["failed"] == 0
    assert mock_client.post.call_count == 2
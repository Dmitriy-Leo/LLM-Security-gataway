import pytest
from alerts import create_alert
import asyncio

def test_create_alert():
    """Проверяем формирование события безопасности."""
    # Имитируем результат, который мог бы вернуть security.py.
    scan_result = {
        "decision": "BLOCK",
        "blocked": True,
        "direction": "request",
        "findings": [
            {
                "rule_id": 1,
                "rule_name": "Password detection",
                "category": "PASSWORD",
                "severity": "HIGH",
                "action": "BLOCK"
            }
        ]
    }
    # Создаём событие.
    alerts = create_alert(scan_result, request_id=125, user_id="u1")
    # Проверяем, что событие создано.
    assert len(alerts) == 1
    # Получаем первое событие.
    alert = alerts[0]
    # Проверяем данные, которые пойдут в базу.
    assert alert["request_id"] == 125
    assert alert["user_id"] == "u1"
    assert alert["event_type"] == "PASSWORD"
    assert alert["action"] == "blocked"
    assert alert["stage"] == "request"
    assert alert["rule_id"] == 1
    assert "created_at" in alert

def test_create_alert_with_empty_findings():
    scan_result = {"decision": "ALLOW", "blocked": False,
                   "direction": "request", "findings": []}
    assert create_alert(scan_result, request_id=1, user_id="u1") == []

def test_create_alert_rejects_empty_user_id():
    scan_result = {
        "decision": "BLOCK", "blocked": True, "direction": "request",
        "findings": [{
            "rule_id": 1, "rule_name": "Password detection",
            "category": "PASSWORD", "severity": "HIGH", "action": "BLOCK",
        }]
    }
    assert create_alert(scan_result, request_id=1, user_id="") is None



def test_dispatch_email_accepts_list_not_str():
    """Регрессия: раньше передавали строку — молча возвращалось {sent:0, failed:0}."""
    from alerts import dispatch_email_alerts
    events = [{
        "request_id": 1, "user_id": "u1", "event_type": "PASSWORD",
        "severity": "HIGH", "action": "blocked", "stage": "request",
        "rule_id": 1, "created_at": "2026-12-21T00:00:00+00:00",
    }]
    # мок внутри: подменяем send_email
    import alerts
    orig = alerts.send_email
    alerts.send_email = lambda n, r: True
    try:
        result = asyncio.run(dispatch_email_alerts(events, ["a@b.c"]))
    finally:
        alerts.send_email = orig
    assert result["failed"] == 0
    assert result["sent"] == 1

def test_email_failure_does_not_break_pipeline(monkeypatch):
    """Сбой email не должен ронять notify_scan_result."""
    import alerts
    monkeypatch.setattr(alerts, "send_email", lambda *a, **k: False)

    scan_result = {
        "decision": "BLOCK", "direction": "request",
        "findings": [{
            "rule_id": 1, "rule_name": "Password detection",
            "category": "PASSWORD", "severity": "HIGH", "action": "BLOCK",
        }],
    }
    result = asyncio.run(alerts.notify_scan_result(
        scan_result=scan_result, request_id=1, user_id="u1",
        email_recipients=["x@y.z"],
    ))
    assert result["error"] is None
    assert result["notifications"][-1]["failed"] >= 1

def test_event_contains_user_id_and_severity():
    from alerts import create_alert
    scan_result = {
        "decision": "BLOCK", "direction": "request",
        "findings": [{
            "rule_id": 1, "rule_name": "Password detection",
            "category": "PASSWORD", "severity": "HIGH", "action": "BLOCK",
        }],
    }
    events = create_alert(scan_result, request_id=42, user_id="user-7")
    assert events[0]["user_id"] == "user-7"
    assert events[0]["severity"] == "HIGH"
    assert "created_at" in events[0]
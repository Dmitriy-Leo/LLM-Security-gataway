import pytest

from alerts import create_alert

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
    alerts = create_alert(scan_result, request_id=125)

    # Проверяем, что событие создано.
    assert len(alerts) == 1

    # Получаем первое событие.
    alert = alerts[0]

    # Проверяем данные, которые пойдут в базу.
    assert alert["request_id"] == 125
    assert alert["event_type"] == "PASSWORD"
    assert alert["action"] == "blocked"
    assert alert["stage"] == "request"
    assert alert["rule_id"] == 1

def test_create_alert_with_empty_findings():
    """Если угроз нет, события создаваться не должны."""

    scan_result = {
        "decision": "ALLOW",
        "blocked": False,
        "direction": "request",
        "findings": []
    }

    alerts = create_alert(scan_result, request_id=126)

    assert alerts == []
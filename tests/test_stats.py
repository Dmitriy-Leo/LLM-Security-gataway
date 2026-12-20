"""Автоматические тесты модуля статистики LLMPROXY."""

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import database
import stats


@pytest.fixture(autouse=True)
def test_db(tmp_path, monkeypatch):
    """Отдельная временная БД для каждого теста."""
    db_path = tmp_path / "test_stats.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    event.listen(engine, "connect", database.enable_foreign_keys)
    TestSessionLocal = sessionmaker(bind=engine)

    # stats.py импортирует SessionLocal напрямую, поэтому заменяем оба имени.
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(stats, "SessionLocal", TestSessionLocal)

    try:
        database.Base.metadata.create_all(bind=engine)
        yield
    finally:
        engine.dispose()


@pytest.fixture
def seed_data():
    """Фиксированные данные, чтобы каждый расчёт можно было проверить вручную."""
    with database.SessionLocal() as session:
        session.add_all([
            database.User(id="vadim", username="Vadim", role="admin"),
            database.User(id="alex", username="Alex", role="user"),
            database.User(id="idle", username="Idle", role="user"),
            database.Model(id=1, name="GPT", provider="OpenRouter", enabled=True),
            database.Model(id=2, name="GPT", provider="OpenAI", enabled=True),
            database.Model(id=3, name="Gemini", provider="Google", enabled=False),
            database.Model(id=4, name="Unused", provider="Demo", enabled=False),
            database.SecurityRule(id=1, name="pii", description="ПДн", enabled=True),
            database.SecurityRule(id=2, name="secret", description="Секреты", enabled=True),
            database.SecurityRule(id=3, name="disabled", description="Выключено", enabled=False),
        ])
        session.flush()

        # ID, пользователь, модель, статус, задержка, файл, день, час.
        requests = [
            (1, "vadim", 1, "allowed", 100, False, 16, 10),
            (2, "vadim", 1, "blocked", 40, True, 16, 15),
            (3, "vadim", 2, "error", 60, False, 17, 11),
            (4, "alex", 2, "allowed", 200, True, 17, 12),
            (5, "alex", 1, "allowed", 300, False, 18, 9),
            (6, "alex", 3, "blocked", 20, True, 18, 17),
        ]
        for request_id, user, model, status, latency, has_file, day, hour in requests:
            session.add(database.Request(
                id=request_id, user_id=user, model_id=model,
                status=status, latency_ms=latency, security_ms=10,
                llm_ms=latency - 10 if status == "allowed" else None,
                has_file=has_file,
                created_at=datetime(2026, 12, day, hour, tzinfo=timezone.utc),
            ))
        session.flush()

        events = [
            (1, 1, 1, "PHONE", "masked", "request"),
            (2, 2, 2, "PASSWORD", "blocked", "request"),
            (3, 2, 1, "PHONE", "masked", "request"),
            (4, 3, 2, "PASSWORD", "detected", "response"),
            (5, 4, None, "EMAIL", "masked", "response"),
            (6, 6, 2, "PASSWORD", "blocked", "request"),
        ]
        for event_id, request_id, rule_id, event_type, action, stage in events:
            session.add(database.SecurityEvent(
                id=event_id, request_id=request_id, rule_id=rule_id,
                event_type=event_type, action=action, stage=stage,
            ))
        session.commit()


# ==================== ПОДСЧЁТ ЗАПРОСОВ ====================

@pytest.mark.parametrize("filters, expected", [
    ({}, 6),
    ({"user_id": "vadim"}, 3),
    ({"user_id": "alex"}, 3),
    ({"user_id": "idle"}, 0),
    ({"user_id": "missing"}, 0),
    ({"model_id": 1}, 3),
    ({"model_id": 2}, 2),
    ({"model_id": 4}, 0),
    ({"status": "allowed"}, 3),
    ({"status": "blocked"}, 2),
    ({"status": "error"}, 1),
    ({"has_file": True}, 3),
    ({"has_file": False}, 3),
    ({"user_id": "vadim", "model_id": 1, "status": "blocked", "has_file": True}, 1),
    ({"user_id": "vadim", "model_id": 1, "status": "blocked", "has_file": False}, 0),
    ({"user_id": None, "model_id": None, "status": None, "has_file": None}, 6),
])
def test_request_count(seed_data, filters, expected):
    assert stats.get_request_count(**filters) == expected


# ==================== СРЕДНЯЯ ЗАДЕРЖКА ====================

@pytest.mark.parametrize("filters, expected", [
    ({}, 120.0),
    ({"user_id": "vadim"}, 200 / 3),
    ({"user_id": "alex"}, 520 / 3),
    ({"model_id": 1}, 440 / 3),
    ({"model_id": 2}, 130.0),
    ({"status": "blocked"}, 30.0),
    ({"status": "allowed"}, 200.0),
    ({"has_file": True}, 260 / 3),
    ({"has_file": False}, 460 / 3),
    ({"user_id": "vadim", "model_id": 1, "status": "blocked", "has_file": True}, 40.0),
    ({"user_id": "idle"}, None),
    ({"model_id": 4}, None),
    ({"user_id": "vadim", "status": "blocked", "has_file": False}, None),
])
def test_average_latency(seed_data, filters, expected):
    result = stats.get_average_latency(**filters)
    if expected is None:
        assert result is None
    else:
        assert result == pytest.approx(expected)


def test_zero_latency_is_not_missing():
    # Нулевая задержка отличается от отсутствия запросов.
    assert database.create_user("test", "Test")
    assert database.create_model("test", "test")
    model_id = database.get_models(name="test", enabled=None)[0].id
    database.save_request("test", model_id, "allowed", 0, 0, 0)
    assert stats.get_average_latency() == 0.0


# ==================== СОБЫТИЯ БЕЗОПАСНОСТИ ====================

@pytest.mark.parametrize("filters, expected", [
    ({}, 6),
    ({"request_id": 2}, 2),
    ({"request_id": 5}, 0),
    ({"rule_id": 1}, 2),
    ({"rule_id": 2}, 3),
    ({"rule_id": 3}, 0),
    ({"event_type": "PHONE"}, 2),
    ({"event_type": "EMAIL"}, 1),
    ({"event_type": "unknown"}, 0),
    ({"action": "masked"}, 3),
    ({"action": "blocked"}, 2),
    ({"action": "detected"}, 1),
    ({"stage": "request"}, 4),
    ({"stage": "response"}, 2),
    ({"user_id": "vadim"}, 4),
    ({"user_id": "alex"}, 2),
    ({"user_id": "idle"}, 0),
    ({"model_id": 1}, 3),
    ({"model_id": 2}, 2),
    ({"model_id": 3}, 1),
    ({"model_id": 4}, 0),
    ({"user_id": "vadim", "model_id": 1, "action": "masked"}, 2),
    ({"user_id": "alex", "model_id": 1}, 0),
    ({"request_id": 2, "rule_id": 2, "action": "blocked", "stage": "request"}, 1),
    ({"user_id": "alex", "event_type": "EMAIL", "stage": "response"}, 1),
])
def test_security_event_count(seed_data, filters, expected):
    assert stats.get_security_event_count(**filters) == expected


# ==================== РАСПРЕДЕЛЕНИЕ ПО МОДЕЛЯМ ====================

@pytest.mark.parametrize("filters, expected", [
    ({}, {1: 3, 2: 2, 3: 1}),
    ({"user_id": "vadim"}, {1: 2, 2: 1}),
    ({"user_id": "alex"}, {1: 1, 2: 1, 3: 1}),
    ({"status": "blocked"}, {1: 1, 3: 1}),
    ({"status": "allowed"}, {1: 2, 2: 1}),
    ({"user_id": "vadim", "status": "blocked"}, {1: 1}),
    ({"user_id": "idle"}, {}),
])
def test_model_distribution(seed_data, filters, expected):
    rows = stats.get_model_distribution(**filters)
    assert len(rows) == len(expected)
    # Порядок строк здесь не задан; сравниваем по ID.
    assert {row.id: row.request_count for row in rows} == expected


def test_model_distribution_metadata(seed_data):
    rows = {row.id: row for row in stats.get_model_distribution()}
    # Одинаковое название у двух разных провайдеров не объединяет модели.
    assert (rows[1].name, rows[1].provider) == ("GPT", "OpenRouter")
    assert (rows[2].name, rows[2].provider) == ("GPT", "OpenAI")
    assert 4 not in rows  # Модель без запросов отсутствует.


# ==================== ДИНАМИКА ПО ДАТАМ ====================

@pytest.mark.parametrize("filters, expected", [
    ({}, [("2026-12-16", 2), ("2026-12-17", 2), ("2026-12-18", 2)]),
    ({"user_id": "vadim"}, [("2026-12-16", 2), ("2026-12-17", 1)]),
    ({"user_id": "alex"}, [("2026-12-17", 1), ("2026-12-18", 2)]),
    ({"model_id": 1}, [("2026-12-16", 2), ("2026-12-18", 1)]),
    ({"status": "blocked"}, [("2026-12-16", 1), ("2026-12-18", 1)]),
    ({"user_id": "vadim", "model_id": 1, "status": "allowed"}, [("2026-12-16", 1)]),
    ({"user_id": "idle"}, []),
])
def test_requests_by_date(seed_data, filters, expected):
    rows = stats.get_request_by_date(**filters)
    # Даты должны уже быть отсортированы функцией по возрастанию.
    assert [(row.date, row.request_count) for row in rows] == expected


# ==================== СВОДНАЯ И ПЕРСОНАЛЬНАЯ СТАТИСТИКА ====================

def test_stats_by_user(seed_data):
    result = stats.get_stats_by_user("vadim")
    assert result == {
        "user_id": "vadim",
        "total_requests": 3,
        "allowed_requests": 1,
        "blocked_requests": 1,
        "error_requests": 1,
        "security_events": 4,
        "masked_events": 2,
        "average_latency_ms": pytest.approx(200 / 3),
        "blocked_percentage": pytest.approx(100 / 3),
    }


def test_stats_by_other_user(seed_data):
    result = stats.get_stats_by_user("alex")
    assert result == {
        "user_id": "alex",
        "total_requests": 3,
        "allowed_requests": 2,
        "blocked_requests": 1,
        "error_requests": 0,
        "security_events": 2,
        "masked_events": 1,
        "average_latency_ms": pytest.approx(520 / 3),
        "blocked_percentage": pytest.approx(100 / 3),
    }


@pytest.mark.parametrize("user_id", ["idle", "missing"])
def test_stats_by_user_without_requests(seed_data, user_id):
    assert stats.get_stats_by_user(user_id) == {
        "user_id": user_id,
        "total_requests": 0,
        "allowed_requests": 0,
        "blocked_requests": 0,
        "error_requests": 0,
        "security_events": 0,
        "masked_events": 0,
        "average_latency_ms": None,
        "blocked_percentage": 0,
    }


def test_system_stats(seed_data):
    assert stats.get_system_stats() == {
        "total_requests": 6,
        "allowed_requests": 3,
        "blocked_requests": 2,
        "error_requests": 1,
        "security_events": 6,
        "masked_events": 3,
        "average_latency_ms": pytest.approx(120.0),
        "blocked_percentage": pytest.approx(100 / 3),
        "total_users": 3,
        "total_models": 4,
        "enabled_models": 2,
        "enabled_rules": 2,
    }


def test_empty_database():
    assert stats.get_request_count() == 0
    assert stats.get_average_latency() is None
    assert stats.get_security_event_count() == 0
    assert stats.get_model_distribution() == []
    assert stats.get_request_by_date() == []


def test_empty_system_stats():
    assert stats.get_system_stats() == {
        "total_requests": 0,
        "allowed_requests": 0,
        "blocked_requests": 0,
        "error_requests": 0,
        "security_events": 0,
        "masked_events": 0,
        "average_latency_ms": None,
        "blocked_percentage": 0,
        "total_users": 0,
        "total_models": 0,
        "enabled_models": 0,
        "enabled_rules": 0,
    }


# ==================== ВАЛИДАЦИЯ ====================

@pytest.mark.parametrize("function_name, filters", [
    ("get_request_count", {"user_id": ""}),
    ("get_request_count", {"user_id": 123}),
    ("get_request_count", {"model_id": True}),
    ("get_request_count", {"model_id": -1}),
    ("get_request_count", {"status": "unknown"}),
    ("get_request_count", {"status": []}),
    ("get_request_count", {"has_file": 1}),
    ("get_average_latency", {"user_id": " "}),
    ("get_average_latency", {"model_id": 0}),
    ("get_average_latency", {"status": "unknown"}),
    ("get_average_latency", {"has_file": "true"}),
    ("get_model_distribution", {"user_id": 1}),
    ("get_model_distribution", {"status": {}}),
    ("get_request_by_date", {"user_id": ""}),
    ("get_request_by_date", {"model_id": -2}),
    ("get_request_by_date", {"status": "bad"}),
    ("get_security_event_count", {"request_id": 0}),
    ("get_security_event_count", {"request_id": True}),
    ("get_security_event_count", {"rule_id": -1}),
    ("get_security_event_count", {"rule_id": "1"}),
    ("get_security_event_count", {"event_type": " "}),
    ("get_security_event_count", {"event_type": 1}),
    ("get_security_event_count", {"action": "mask"}),
    ("get_security_event_count", {"action": []}),
    ("get_security_event_count", {"stage": "bad"}),
    ("get_security_event_count", {"stage": []}),
    ("get_security_event_count", {"model_id": True}),
    ("get_security_event_count", {"user_id": ""}),
])
def test_invalid_filters(function_name, filters):
    # Проверяем публичные функции, а не только внутренний валидатор:
    # это выявит случай, когда вызов _validate_filters() забыли добавить.
    function = getattr(stats, function_name)
    with pytest.raises(ValueError):
        function(**filters)


@pytest.mark.parametrize("user_id", [None, "", "   ", 123, True, []])
def test_invalid_user_stats_id(user_id):
    with pytest.raises(ValueError):
        stats.get_stats_by_user(user_id)

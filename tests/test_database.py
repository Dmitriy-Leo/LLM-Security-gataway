import pytest
import database

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker


# Каждый тест работает с отдельной временной базой.
@pytest.fixture(autouse=True)
def test_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_gateway.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    event.listen(engine, "connect", database.enable_foreign_keys)

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))

    try:
        database.init_db()
        yield engine
    finally:
        engine.dispose()


# Общие данные для тестов запросов и событий безопасности.
@pytest.fixture
def request_dependencies():
    assert database.create_user("1", "Vadim") is True
    assert database.create_model("gpt-test", "openrouter") is True
    model = database.get_models(name="gpt-test", provider="openrouter")[0]
    return "1", model.id


@pytest.fixture
def saved_request(request_dependencies):
    user_id, model_id = request_dependencies
    return database.save_request(
        user_id, model_id, "allowed", 150.0, 20.0, 130.0
    )


# ============================== ИНИЦИАЛИЗАЦИЯ ==============================

def test_init_db(test_db):
    expected = {
        "users", "models", "requests", "security_rules",
        "security_events", "masking_settings",
    }
    assert expected <= set(inspect(test_db).get_table_names())

    # Повторный запуск не должен удалять существующие записи.
    assert database.create_user("1", "Vadim") is True
    database.init_db()
    assert len(database.get_users(user_id="1")) == 1


def test_indexes(test_db):
    inspector = inspect(test_db)
    expected = {
        "requests": {"user_id", "model_id", "created_at"},
        "security_events": {"request_id", "rule_id", "created_at"},
    }
    for table, fields in expected.items():
        indexed = {
            index["column_names"][0]
            for index in inspector.get_indexes(table)
            if index["column_names"]
        }
        assert fields <= indexed


# ============================== ПОЛЬЗОВАТЕЛИ ==============================

def test_create_user():
    assert database.create_user("1", "Vadim") is True
    users = database.get_users(user_id="1")
    assert len(users) == 1
    assert users[0].username == "Vadim"
    assert users[0].role == "user"
    assert users[0].created_at is not None


def test_duplicate_user():
    assert database.create_user("1", "Vadim") is True
    assert database.create_user("1", "Other") is False
    assert len(database.get_users()) == 1
    assert database.get_users(user_id="1")[0].username == "Vadim"


def test_filter_users():
    database.create_user("1", "Vadim", "admin")
    database.create_user("2", "Alex", "user")
    database.create_user("3", "Alex", "admin")

    assert len(database.get_users()) == 3
    assert {u.id for u in database.get_users(role="admin")} == {"1", "3"}
    assert {u.id for u in database.get_users(username="Alex")} == {"2", "3"}
    assert [u.id for u in database.get_users(username="Alex", role="admin")] == ["3"]
    assert database.get_users(user_id="missing") == []


# ============================== МОДЕЛИ ==============================

def test_create_model():
    assert database.create_model("gpt-test", "openrouter") is True
    models = database.get_models(name="gpt-test", provider="openrouter")
    assert len(models) == 1
    assert models[0].name == "gpt-test"
    assert models[0].provider == "openrouter"
    assert models[0].enabled is True


def test_model_composite_uniqueness():
    assert database.create_model("gpt-test", "openrouter") is True
    assert database.create_model("gpt-test", "openai") is True
    assert database.create_model("gemini-test", "openrouter") is True
    assert database.create_model("gpt-test", "openrouter") is False
    assert len(database.get_models(enabled=None)) == 3


def test_model_unique_constraint():
    database.create_model("gpt-test", "openrouter")
    # Проверяем ограничение самой SQLite, обходя Python-проверку.
    with database.SessionLocal() as session:
        session.add(database.Model(name="gpt-test", provider="openrouter"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_update_model_status():
    database.create_model("gpt-test", "openrouter")
    model_id = database.get_models(name="gpt-test")[0].id

    assert database.update_model_status(model_id, False) is True
    assert database.get_models(model_id=model_id, enabled=True) == []
    assert database.get_models(model_id=model_id, enabled=False)[0].enabled is False
    assert database.get_models(model_id=model_id, enabled=None)[0].enabled is False

    assert database.update_model_status(model_id, True) is True
    assert database.get_models(model_id=model_id, enabled=True)[0].enabled is True
    assert database.update_model_status(999, False) is False


def test_filter_models():
    database.create_model("a", "provider1")
    database.create_model("b", "provider1", enabled=False)
    database.create_model("c", "provider2")

    assert len(database.get_models(enabled=None)) == 3
    assert len(database.get_models(provider="provider1", enabled=None)) == 2
    assert [m.name for m in database.get_models(provider="provider1", enabled=False)] == ["b"]
    assert database.get_models(name="missing", enabled=None) == []


# ============================== ЗАПРОСЫ ==============================

def test_save_request(request_dependencies):
    user_id, model_id = request_dependencies
    request_id = database.save_request(
        user_id, model_id, "allowed", 150.0, 20.0, 130.0, True
    )

    assert type(request_id) is int and request_id > 0
    rows = database.get_requests(user_id=user_id, model_id=model_id)
    assert len(rows) == 1
    request = rows[0]
    assert request.id == request_id
    assert request.user_id == user_id
    assert request.model_id == model_id
    assert request.status == "allowed"
    assert request.latency_ms == pytest.approx(150.0)
    assert request.security_ms == pytest.approx(20.0)
    assert request.llm_ms == pytest.approx(130.0)
    assert request.has_file is True
    assert request.created_at is not None


def test_save_blocked_request(request_dependencies):
    user_id, model_id = request_dependencies
    database.save_request(user_id, model_id, "blocked", 20.0, 20.0)
    request = database.get_requests(status="blocked")[0]
    assert request.llm_ms is None
    assert request.has_file is False


def test_filter_requests(request_dependencies):
    user_id, model_id = request_dependencies
    database.create_user("2", "Alex")
    database.create_model("second-model", "openrouter")
    second_model = database.get_models(name="second-model")[0].id

    first = database.save_request(user_id, model_id, "allowed", 100, 10, 90)
    second = database.save_request(user_id, second_model, "blocked", 15, 15, has_file=True)
    third = database.save_request("2", model_id, "error", 20, 10)

    assert len(database.get_requests()) == 3
    assert {r.id for r in database.get_requests(user_id=user_id)} == {first, second}
    assert {r.id for r in database.get_requests(model_id=model_id)} == {first, third}
    assert [r.id for r in database.get_requests(status="error")] == [third]
    assert [r.id for r in database.get_requests(user_id=user_id, status="blocked", has_file=True)] == [second]
    assert {r.id for r in database.get_requests(has_file=False)} == {first, third}
    assert database.get_requests(user_id="missing") == []


@pytest.mark.parametrize("bad_field", ["user_id", "model_id"])
def test_request_foreign_keys(request_dependencies, bad_field):
    user_id, model_id = request_dependencies
    args = dict(user_id=user_id, model_id=model_id, status="allowed",
                latency_ms=20, security_ms=5)
    args[bad_field] = "missing" if bad_field == "user_id" else 999

    with pytest.raises(ValueError) as error:
        database.save_request(**args)
    assert isinstance(error.value.__cause__, IntegrityError)
    assert database.get_requests() == []

    # После неудачной записи корректная запись должна пройти.
    assert database.save_request(user_id, model_id, "allowed", 20, 5) > 0


# ============================== ПРАВИЛА БЕЗОПАСНОСТИ ==============================

def test_create_security_rule():
    assert database.create_security_rule("password", "Пароли") is True
    rules = database.get_security_rule(name="password", enabled=None)
    assert len(rules) == 1
    assert rules[0].description == "Пароли"
    assert rules[0].enabled is True
    assert rules[0].parameters == {}
    assert rules[0].updated_at is not None


def test_duplicate_security_rule():
    assert database.create_security_rule("password", "Пароли") is True
    assert database.create_security_rule("password", "Другие данные") is False
    rules = database.get_security_rule(name="password", enabled=None)
    assert len(rules) == 1
    assert rules[0].description == "Пароли"


def test_update_security_rule():
    database.create_security_rule("password", "Пароли", parameters={"limit": 1})
    rule_id = database.get_security_rule(name="password")[0].id

    assert database.update_security_rule(rule_id, enabled=False) is True
    rule = database.get_security_rule(rule_id=rule_id, enabled=False)[0]
    assert rule.enabled is False
    assert rule.description == "Пароли"
    assert rule.parameters == {"limit": 1}

    params = {"limit": 2, "categories": ["password", "token"], "strict": True}
    assert database.update_security_rule(rule_id, description="Секреты", parameters=params) is True
    rule = database.get_security_rule(rule_id=rule_id, enabled=None)[0]
    assert rule.description == "Секреты"
    assert rule.parameters == params
    assert rule.enabled is False
    assert database.update_security_rule(999, enabled=True) is False


def test_filter_security_rules():
    database.create_security_rule("password", "Пароли")
    database.create_security_rule("token", "Токены", enabled=False)
    assert len(database.get_security_rule(enabled=None)) == 2
    assert [r.name for r in database.get_security_rule(enabled=True)] == ["password"]
    assert [r.name for r in database.get_security_rule(enabled=False)] == ["token"]
    assert database.get_security_rule(name="missing", enabled=None) == []


# ============================== СОБЫТИЯ БЕЗОПАСНОСТИ ==============================

def test_save_security_event(saved_request):
    database.create_security_rule("password", "Пароли")
    rule_id = database.get_security_rule(name="password")[0].id
    event_id = database.save_security_event(saved_request, "PASSWORD", "blocked", "request", rule_id)

    assert type(event_id) is int and event_id > 0
    rows = database.get_security_events(request_id=saved_request)
    assert len(rows) == 1
    security_event = rows[0]
    assert security_event.id == event_id
    assert security_event.request_id == saved_request
    assert security_event.rule_id == rule_id
    assert security_event.event_type == "PASSWORD"
    assert security_event.action == "blocked"
    assert security_event.stage == "request"
    assert security_event.created_at is not None


def test_security_event_without_rule(saved_request):
    database.save_security_event(saved_request, "EMAIL", "masked", "request")
    assert database.get_security_events(request_id=saved_request)[0].rule_id is None


def test_filter_security_events(saved_request, request_dependencies):
    user_id, model_id = request_dependencies
    second_request = database.save_request(user_id, model_id, "allowed", 40, 5, 35)
    database.create_security_rule("password", "Пароли")
    rule_id = database.get_security_rule(name="password")[0].id

    first = database.save_security_event(saved_request, "PASSWORD", "blocked", "request", rule_id)
    second = database.save_security_event(saved_request, "EMAIL", "masked", "request")
    third = database.save_security_event(second_request, "PASSWORD", "detected", "response", rule_id)

    assert len(database.get_security_events()) == 3
    assert {e.id for e in database.get_security_events(request_id=saved_request)} == {first, second}
    assert {e.id for e in database.get_security_events(event_type="PASSWORD", rule_id=rule_id)} == {first, third}
    assert [e.id for e in database.get_security_events(action="masked", stage="request")] == [second]
    assert [e.id for e in database.get_security_events(stage="response")] == [third]
    assert database.get_security_events(request_id=999) == []


@pytest.mark.parametrize("bad_field", ["request_id", "rule_id"])
def test_security_event_foreign_keys(saved_request, bad_field):
    args = dict(request_id=saved_request, event_type="EMAIL", action="masked",
                stage="request", rule_id=None)
    args[bad_field] = 999

    with pytest.raises(ValueError) as error:
        database.save_security_event(**args)
    assert isinstance(error.value.__cause__, IntegrityError)
    assert database.get_security_events() == []
    assert database.save_security_event(saved_request, "EMAIL", "masked", "request") > 0


# ============================== МАСКИРОВАНИЕ ==============================

def test_create_masking_setting():
    assert database.create_masking_setting("phone_number", country="RU") is True
    rows = database.get_masking_settings(category="phone_number")
    assert len(rows) == 1
    assert rows[0].country == "RU"
    assert rows[0].enabled is True
    assert rows[0].method == "replace"
    assert rows[0].updated_at is not None


def test_masking_composite_uniqueness():
    assert database.create_masking_setting("phone_number", country="RU") is True
    assert database.create_masking_setting("phone_number", country="US") is True
    assert database.create_masking_setting("phone_number", country="RU") is False
    assert database.create_masking_setting("email", country="RU") is True
    assert database.create_masking_setting("phone_number") is True
    assert database.create_masking_setting("phone_number") is False
    rows = database.get_masking_settings(category="phone_number")
    assert {r.country for r in rows} == {"RU", "US", None}
    assert len(rows) == 3


@pytest.mark.parametrize("country", ["RU", None])
def test_masking_unique_constraint(country):
    database.create_masking_setting("phone_number", country=country)

    # Проверяем в том числе частичный индекс для NULL.
    with database.SessionLocal() as session:
        session.add(database.MaskingSetting(category="phone_number", country=country))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_filter_masking_settings():
    database.create_masking_setting("phone_number", country="RU")
    database.create_masking_setting("phone_number", country="US", enabled=False)
    database.create_masking_setting("email")

    assert len(database.get_masking_settings()) == 3
    assert len(database.get_masking_settings(category="phone_number")) == 2
    assert [r.country for r in database.get_masking_settings(category="phone_number", enabled=False)] == ["US"]
    assert [r.country for r in database.get_masking_settings(category="phone_number", country="RU")] == ["RU"]
    assert len(database.get_masking_settings(method="replace")) == 3
    assert database.get_masking_settings(category="missing") == []


def test_update_masking_setting():
    database.create_masking_setting("phone_number", country="RU")
    setting_id = database.get_masking_settings(category="phone_number")[0].id

    assert database.update_masking_setting(setting_id, enabled=False) is True
    setting = database.get_masking_settings(setting_id=setting_id)[0]
    assert setting.enabled is False
    assert setting.method == "replace"

    assert database.update_masking_setting(setting_id, method="redact") is True
    setting = database.get_masking_settings(setting_id=setting_id)[0]
    assert setting.method == "redact"
    assert setting.enabled is False
    assert setting.country == "RU"
    assert setting.category == "phone_number"
    assert database.update_masking_setting(999, enabled=True) is False


# ============================== ВАЛИДАЦИЯ ==============================
# Один параметризованный тест запускается отдельно для каждого набора данных.

@pytest.mark.parametrize(
    "function_name, args, kwargs",
    [
        ("create_user", ("", "Vadim"), {}),
        ("create_user", (123, "Vadim"), {}),
        ("create_user", ("1", " "), {}),
        ("create_user", ("1", "Vadim"), {"role": "unknown"}),
        ("create_model", ("", "openrouter"), {}),
        ("create_model", ("gpt-test", ""), {}),
        ("create_model", ("gpt-test", "openrouter"), {"enabled": 1}),
        ("update_model_status", (0, True), {}),
        ("update_model_status", (True, False), {}),
        ("update_model_status", (1, "true"), {}),
        ("create_security_rule", (" ", "Описание"), {}),
        ("create_security_rule", ("rule", 123), {}),
        ("create_security_rule", ("rule", "Описание"), {"enabled": 1}),
        ("create_security_rule", ("rule", "Описание"), {"parameters": []}),
        ("create_security_rule", ("rule", "Описание"), {"parameters": {"x": {1, 2}}}),
        ("update_security_rule", (-1,), {}),
        ("update_security_rule", (1,), {"description": 123}),
        ("update_security_rule", (1,), {"enabled": 1}),
        ("update_security_rule", (1,), {"parameters": {"x": float("nan")}}),
        ("save_security_event", (0, "EMAIL", "masked", "request"), {}),
        ("save_security_event", (1, "", "masked", "request"), {}),
        ("save_security_event", (1, "EMAIL", "unknown", "request"), {}),
        ("save_security_event", (1, "EMAIL", "masked", "unknown"), {}),
        ("save_security_event", (1, "EMAIL", "masked", "request"), {"rule_id": 0}),
        ("create_masking_setting", (" ",), {}),
        ("create_masking_setting", ("email",), {"enabled": 1}),
        ("create_masking_setting", ("email",), {"method": ""}),
        ("create_masking_setting", ("email",), {"country": " "}),
        ("create_masking_setting", ("email",), {"country": 123}),
        ("update_masking_setting", (True,), {}),
        ("update_masking_setting", (1,), {"enabled": 1}),
        ("update_masking_setting", (1,), {"method": " "}),
    ],
)
def test_invalid_arguments(function_name, args, kwargs):
    function = getattr(database, function_name)
    with pytest.raises(ValueError) as error:
        function(*args, **kwargs)
    # Ошибка валидации должна возникнуть до нарушения ограничений SQLite.
    assert not isinstance(error.value.__cause__, IntegrityError)


@pytest.mark.parametrize(
    "field, value",
    [
        ("user_id", ""),
        ("user_id", 123),
        ("model_id", 0),
        ("model_id", True),
        ("status", "unknown"),
        ("latency_ms", -1),
        ("latency_ms", True),
        ("latency_ms", float("inf")),
        ("latency_ms", float("nan")),
        ("security_ms", -1),
        ("security_ms", "10"),
        ("llm_ms", -1),
        ("llm_ms", float("inf")),
        ("has_file", 1),
    ],
)
def test_invalid_request_arguments(request_dependencies, field, value):
    user_id, model_id = request_dependencies
    args = dict(user_id=user_id, model_id=model_id, status="allowed",
                latency_ms=20, security_ms=5, llm_ms=15, has_file=False)
    args[field] = value

    with pytest.raises(ValueError) as error:
        database.save_request(**args)
    assert not isinstance(error.value.__cause__, IntegrityError)
    assert database.get_requests() == []

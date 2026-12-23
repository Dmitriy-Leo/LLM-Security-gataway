import os
import tempfile
from pathlib import Path
from cryptography.fernet import Fernet

temp_dir = tempfile.TemporaryDirectory()

os.environ["VEIL_DB_PATH"] = str(Path(temp_dir.name) / "test.db")
os.environ["FERNET_KEY"] = Fernet.generate_key().decode()

from database import (
    engine,
    init_db,
    register_user,
    login_user,
    get_user_by_session,
    revoke_session,
    create_user_connection,
    get_user_connections,
    update_user_connection,
    get_connection_for_llm,
    update_model_status
)

try:
    init_db()

    user1 = register_user("Vadim", "TestPassword123")
    user2 = register_user("Dmitry", "TestPassword456")

    assert user1 != user2
    print("OK: регистрация пользователей")

    token1 = login_user("Vadim", "TestPassword123")
    token2 = login_user("Dmitry", "TestPassword456")

    assert token1 is not None
    assert token2 is not None
    assert login_user("Vadim", "wrong_password") is None
    print("OK: авторизация")

    assert get_user_by_session(token1)["user_id"] == user1
    assert get_user_by_session(token2)["user_id"] == user2
    assert get_user_by_session("invalid_token") is None
    print("OK: проверка сессий")

    connection1 = create_user_connection(
        user1, "Модель Вадима",
        "openrouter", "openrouter/free", "test-key-1"
    )

    connection2 = create_user_connection(
        user2, "Модель Димы",
        "openrouter", "openrouter/free", "test-key-2"
    )

    assert connection1 != connection2
    print("OK: создание подключений")

    models1 = get_user_connections(user1)
    models2 = get_user_connections(user2)

    assert len(models1) == 1
    assert len(models2) == 1
    assert models1[0]["connection_id"] == connection1
    assert models2[0]["connection_id"] == connection2
    assert models1[0]["model_id"] == models2[0]["model_id"]
    assert "api_key" not in models1[0]
    assert "encrypted_api_key" not in models1[0]
    print("OK: список личных подключений")

    assert get_connection_for_llm(
        user1, connection1
    )["api_key"] == "test-key-1"

    assert get_connection_for_llm(
        user2, connection2
    )["api_key"] == "test-key-2"

    print("OK: шифрование и расшифровка ключей")

    assert get_connection_for_llm(user1, connection2) is None
    assert get_connection_for_llm(user2, connection1) is None

    assert update_user_connection(
        user1, connection2, enabled=False
    ) is False

    print("OK: изоляция пользователей")

    assert update_user_connection(
        user1, connection1,
        connection_name="New name",
        api_key="new-test-key"
    )

    result = get_connection_for_llm(user1, connection1)

    assert result["connection_name"] == "New name"
    assert result["api_key"] == "new-test-key"
    print("OK: обновление подключения")

    assert update_user_connection(
        user1, connection1, enabled=False
    )

    assert get_connection_for_llm(user1, connection1) is None

    assert get_connection_for_llm(user2, connection2) is not None
    print("OK: отключение личного подключения")

    model_id = models1[0]["model_id"]

    assert update_model_status(model_id, False)
    assert get_connection_for_llm(user2, connection2) is None
    print("OK: глобальное отключение модели")

    assert revoke_session(token1)
    assert get_user_by_session(token1) is None
    assert get_user_by_session(token2) is not None
    print("OK: отзыв сессии")

    print("\nВСЕ ТЕСТЫ ПРОЙДЕНЫ")

finally:
    engine.dispose()
    temp_dir.cleanup()
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import database


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    """Каждый тест получает свою временную SQLite-БД."""
    db_file = tmp_path / "test_gateway.db"
    url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(url)

    # Включаем FK как в database.py
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _fk(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    TestSession = sessionmaker(bind=engine)

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", TestSession)

    database.init_db()

    # Создаём модели, чтобы router мог получить model_id
    database.create_model("gpt", "openrouter")
    database.create_model("llama", "openrouter")

    yield

    engine.dispose()
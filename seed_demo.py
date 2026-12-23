from datetime import datetime, timedelta, timezone
from random import Random

from database import (
    DB_PATH,
    init_db,
    create_user,
    create_model,
    get_models,
    SessionLocal,
    Request,
    SecurityEvent
)


def seed_demo():
    if DB_PATH.name != "gateway_demo.db":
        raise RuntimeError(
            "Заполнение разрешено только для демонстрационной БД"
        )

    init_db()

    with SessionLocal() as session:
        if session.query(Request).first() is not None:
            print("Демонстрационная база уже заполнена")
            return

    create_user("1", "Вадим", "admin")
    create_user("2", "Дмитрий")
    create_user("3", "Вера")

    create_model("gpt", "openrouter")
    create_model("llama", "openrouter")

    models = get_models()
    random = Random(42)

    with SessionLocal() as session:

        for i in range(150):
            user_id = random.choice(["1", "2", "3"])
            model = random.choice(models)

            status = random.choices(
                ["allowed", "blocked", "error"],
                weights=[85, 10, 5]
            )[0]

            security_ms = random.uniform(5, 50)
            llm_ms = None

            if status == "allowed":
                llm_ms = random.uniform(300, 2000)

            latency_ms = security_ms

            if llm_ms is not None:
                latency_ms += llm_ms

            request = Request(
                user_id=user_id,
                model_id=model.id,
                status=status,
                latency_ms=latency_ms,
                security_ms=security_ms,
                llm_ms=llm_ms,
                has_file=random.choice([True, False]),
                created_at=datetime.now(timezone.utc) - timedelta(
                    days=random.randint(0, 6),
                    hours=random.randint(0, 12)
                )
            )

            session.add(request)
            session.flush()

            if status == "blocked":
                event = SecurityEvent(
                    request_id=request.id,
                    event_type="PASSWORD",
                    action="blocked",
                    stage="request",
                    created_at=request.created_at
                )

                session.add(event)

            elif status == "allowed" and random.random() < 0.4:
                event = SecurityEvent(
                    request_id=request.id,
                    event_type="EMAIL",
                    action="masked",
                    stage="request",
                    created_at=request.created_at
                )

                session.add(event)

        session.commit()

    print("Демонстрационная база успешно заполнена")


if __name__ == "__main__":
    seed_demo()
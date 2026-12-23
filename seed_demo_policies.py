from database import (
    DB_PATH,
    init_db,
    create_security_rule,
    create_masking_setting
)

if DB_PATH.name != "gateway_demo.db":
    raise RuntimeError("Необходимо подключить демонстрационную БД")

init_db()

# Правила безопасности

create_security_rule(
    "PASSWORD",
    "Обнаружение паролей"
)

create_security_rule(
    "API_KEY",
    "Обнаружение ключей API"
)

create_security_rule(
    "TOKEN",
    "Обнаружение токенов авторизации"
)

create_security_rule(
    "CONFIDENTIAL",
    "Обнаружение конфиденциальных маркеров"
)

# Номера телефонов

create_masking_setting("phone_number", country="RU")
create_masking_setting("phone_number", country="US")
create_masking_setting("phone_number", country="DE")
create_masking_setting("phone_number", country="GB")

# Паспортные данные

create_masking_setting("passport", country="RU")
create_masking_setting("passport", country="BY")
create_masking_setting("passport", country="KZ")

# Остальные категории

create_masking_setting("email")
create_masking_setting("person")
create_masking_setting("bank_card")
create_masking_setting("inn", country="RU")
create_masking_setting("snils", country="RU")
create_masking_setting("address")

print("Демонстрационные настройки добавлены")
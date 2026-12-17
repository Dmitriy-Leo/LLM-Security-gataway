# LLMPROXY — документация database.py

**Статус:** предварительная версия для интеграции. Python 3.10+, SQLAlchemy 2.x, SQLite.

## 1. Подключение

Из корня проекта установите зависимость (если она ещё не установлена):

```bash
python -m pip install "SQLAlchemy>=2,<3"
python database.py
```

Либо при запуске приложения:

```python
from database import init_db

init_db()
```

`init_db()` создаёт отсутствующие таблицы, не удаляет данные и возвращает `None`. Файл `gateway.db` создаётся в текущей рабочей директории. Пока запускайте FastAPI и Streamlit из одного корня проекта. Сам файл БД не следует отправлять в Git. Каждый разработчик может создать собственную локальную БД. Внешние ключи включаются автоматически при подключении.

## 2. Структура БД

| Таблица / ORM-класс | Поля (тип, особенности) |
|---|---|
| `users` / `User` | `id` str PK; `username` str; `role` str = `user`; `created_at` datetime |
| `models` / `Model` | `id` int PK; `name` str; `provider` str; `enabled` bool = True |
| `requests` / `Request` | `id` int PK; `user_id` str FK; `model_id` int FK; `status` str; `latency_ms` float; `security_ms` float; `llm_ms` float или None; `has_file` bool = False; `created_at` datetime |
| `security_rules` / `SecurityRule` | `id` int PK; `name` str unique; `description` str; `enabled` bool = True; `parameters` dict (JSON), по умолчанию {}; `updated_at` datetime |
| `security_events` / `SecurityEvent` | `id` int PK; `request_id` int FK; `rule_id` int FK или None; `event_type` str; `action` str; `stage` str; `created_at` datetime |
| `masking_settings` / `MaskingSetting` | `id` int PK; `category` str unique; `enabled` bool = True; `method` str = `replace`; `updated_at` datetime |

PK — первичный ключ, FK — внешний ключ. Целочисленные ID создаются автоматически. ID пользователя передаёт вызывающий модуль. Все поля обязательны, кроме явно допускающих None; поля со значением по умолчанию можно не передавать при создании. Даты формируются автоматически в UTC; SQLite может возвращать их без информации о часовом поясе. `updated_at` обновляется при фактическом изменении записи.

Связи:

```text
users  1 ─── N requests N ─── 1 models
                  1
                  │
                  N
            security_events N ─── 0..1 security_rules

masking_settings — независимая таблица
```

## 3. Публичные функции

Импортируйте необходимые функции из `database`. `create_*` возвращают True при создании и False при обнаружении дубликата; `update_*` — True при существующей записи и успешном завершении, False при отсутствии записи; `save_*` — ID сохранённой записи. Эти значения не заменяют обработку исключений. `get_*` возвращают ORM-объекты, списки объектов или None (для поиска одной записи). Списки при отсутствии результатов пустые. Сессии открываются и закрываются внутри функций.

### Пользователи

| Сигнатура | Назначение и результат |
|---|---|
| `create_user(user_id, username, role="user")` | Создать пользователя. ID и имя — строки, роль — строка. Дубликат проверяется по ID. Возвращает bool. |
| `get_user(user_id)` | Найти пользователя по строковому ID. User или None. |

### Модели

| Сигнатура | Назначение и результат |
|---|---|
| `create_model(name, provider, enabled=True)` | Создать модель. Название и поставщик — строки, enabled — bool. Дубликат проверяется по паре name/provider. Возвращает bool. |
| `get_model(model_id)` | Найти модель по int ID. Model или None. |
| `get_all_models()` | Все модели: list[Model]. |
| `get_enabled_models()` | Только включённые модели: list[Model]. |
| `update_model_status(model_id, enabled)` | Изменить enabled (bool) модели по int ID. Возвращает bool. |

### Запросы

| Сигнатура | Назначение и результат |
|---|---|
| `save_request(user_id, model_id, status, latency_ms, security_ms, llm_ms=None, has_file=False)` | Записать метаданные запроса. Возвращает int ID. Пользователь и модель должны существовать. |
| `get_requests(user_id=None, model_id=None, status=None)` | Получить list[Request], фильтры необязательны и объединяются через AND. Сортировка по created_at от новых к старым. |

Параметры `save_request`:

| Параметр | Тип | Значение |
|---|---|---|
| user_id | str | ID пользователя |
| model_id | int | ID модели из таблицы models, не её название |
| status | str | Итоговый статус запроса |
| latency_ms | float | Полная задержка в миллисекундах |
| security_ms | float | Время обработки защитой в миллисекундах |
| llm_ms | float / None | Время обращения к LLM; None, если обращения не было |
| has_file | bool | Наличие файла в запросе |

### Правила безопасности

| Сигнатура | Назначение и результат |
|---|---|
| `create_security_rule(name, description, enabled=True, parameters=None)` | Создать правило с уникальным именем. name/description — str, enabled — bool, parameters — dict или None (заменяется на {}). Возвращает bool. |
| `get_security_rule(rule_id)` | Найти правило по int ID. SecurityRule или None. |
| `get_all_security_rules()` | Все правила: list[SecurityRule]. |
| `get_enabled_security_rules()` | Активные правила: list[SecurityRule]. |
| `update_security_rule(rule_id, description=None, enabled=None, parameters=None)` | Изменить переданные поля правила по int ID. None означает не менять поле; {} очищает параметры. Возвращает bool. |

### События безопасности

| Сигнатура | Назначение и результат |
|---|---|
| `save_security_event(request_id, event_type, action, stage, rule_id=None)` | Записать событие, связанное с существующим запросом. request_id — int; event_type, action, stage — str; rule_id — int существующего правила или None. Возвращает int ID события. |
| `get_security_events(request_id=None, event_type=None, action=None, stage=None, rule_id=None)` | list[SecurityEvent]. Фильтры объединяются через AND, сортировка от новых к старым. None означает отсутствие фильтра, а не поиск SQL NULL. |

### Настройки маскирования

| Сигнатура | Назначение и результат |
|---|---|
| `create_masking_setting(category, enabled=True, method="replace")` | Создать настройку уникальной категории. category/method — str, enabled — bool. Возвращает bool. |
| `get_all_masking_settings()` | Все настройки: list[MaskingSetting]. |
| `get_enabled_masking_settings()` | Активные настройки: list[MaskingSetting]. |
| `update_masking_setting(setting_id, enabled=None, method=None)` | Изменить переданные поля настройки по int ID. None означает не менять поле. Возвращает bool. |

## 4. Примеры интеграции

Примеры предназначены для локальной тестовой БД; значения условные. Не запускайте демонстрационное заполнение при каждом реальном запросе.

### Участник 1 — FastAPI и маршрутизация

```python
from database import (
    init_db, create_user, create_model, get_enabled_models,
    save_request, save_security_event,
)

init_db()
create_user("demo-user", "Demo")
create_model("demo-model", "demo-provider")
model = next(m for m in get_enabled_models()
             if m.name == "demo-model" and m.provider == "demo-provider")

# После завершения обработки запроса; задержки здесь демонстрационные.
request_id = save_request(
    user_id="demo-user", model_id=model.id, status="allowed",
    latency_ms=350.0, security_ms=20.0, llm_ms=300.0,
    has_file=False,
)
save_security_event(request_id, "email", "masked", "request")
```

В рабочем коде ID пользователя берётся из доверенного механизма авторизации, модель — из выбранного маршрута, задержки — из измерений. Для заблокированного до обращения к LLM запроса используйте `llm_ms=None`. Сначала сохраняется запрос, затем связанные события. Не передавайте содержимое запроса, ответа или файла в поля журнала.

### Участник 2 — маскирование и обработка файлов

```python
from database import create_masking_setting, get_enabled_masking_settings

# Пример первоначальной настройки
create_masking_setting("email")
create_masking_setting("phone_number")

settings = {s.category: s.method for s in get_enabled_masking_settings()}
if "email" in settings:
    print(settings["email"])
```

Модуль маскирования сам реализует обработку категорий и методов. БД только хранит настройки. Сведения о срабатываниях передаются оркестратору для записи после получения request_id. Исходные персональные данные и таблицы восстановления масок (якоря) в журнал не записываются.

### Участник 3 — правила и события безопасности

```python
from database import create_security_rule, get_enabled_security_rules

create_security_rule(
    "prompt_injection", "Проверка попыток подмены инструкций",
    parameters={"threshold": 0.8},
)
for rule in get_enabled_security_rules():
    print(rule.id, rule.name, rule.parameters)
```

Параметр threshold — только пример JSON, не реализованный алгоритм проверки. Модуль защиты применяет правила самостоятельно и передаёт оркестратору тип события, действие, этап и при наличии ID правила. Сохранение выполняется через `save_security_event` после создания записи запроса.

### Участник 4 — статистика и интерфейс

```python
from database import get_requests, get_security_events, update_masking_setting

requests = get_requests(status="blocked")
print("Заблокировано:", len(requests))
for request in requests:
    print(request.id, request.latency_ms)

masked_events = get_security_events(action="masked")
print("Событий маскирования:", len(masked_events))

# Пример изменения существующей настройки с ID 1
updated = update_masking_setting(1, enabled=False)
```

## 5. Предлагаемые соглашения команды

Следующие значения предложены для согласования; текущая БД не проверяет их автоматически.

| Поле | Предлагаемые значения |
|---|---|
| role | `user`, `admin` |
| status | `allowed` — разрешён; `blocked` — заблокирован; `error` — ошибка обработки |
| action | `masked`, `blocked`, `detected` |
| stage | `request`, `response` |
| event_type | Например `email`, `phone_number`, `prompt_injection` |
| category | Например `full_name`, `phone_number`, `email`, `passport`, `address`, `inn` |
| method | `replace` — текущий метод по умолчанию; остальные согласовать с участником 2 |

Задержки — конечные неотрицательные числа в миллисекундах. JSON-параметры правил — словари с сериализуемыми значениями. Не хранить секреты, исходные тексты, персональные данные или якоря в параметрах и полях событий. Отдельно согласовать использование ID и имени пользователя с требованиями защиты персональных данных.

## 6. Ограничения текущей версии

- Нет автоматической проверки перечисленных статусов, ролей, методов и задержек.
- Ошибки SQLAlchemy (включая IntegrityError при нарушении внешних ключей) могут передаваться вызывающему коду; False не означает любую ошибку БД.
- Проверка уникальности пары name/provider выполняется функцией, но пока не обеспечена ограничением таблицы.
- Запрос и события сохраняются отдельными транзакциями: возможна частичная запись.
- Путь к SQLite относительный; рабочая директория должна совпадать.
- Дополнительные индексы, миграции и автоматические тесты ещё не готовы. `init_db()` не обновляет структуру существующих таблиц.
- БД не выполняет авторизацию, маршрутизацию, маскирование или анализ угроз; это ответственность соответствующих модулей.

Документация составлена по предоставленной версии database.py. Примеры не являются результатами выполненных автоматических тестов. Перед интеграцией согласовать контракты раздела 5 и проверить вызовы в локальном окружении.

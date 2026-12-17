# LLMPROXY — руководство по database.py

Актуальная версия интерфейса базы данных. Python 3.10+, SQLAlchemy 2.x, SQLite.

## 1. Подключение

```bash
pip install "sqlalchemy>=2,<3" anyio
python database.py
```

Либо из Python:

```python
from database import init_db
init_db()
```

`init_db()` создаёт отсутствующие таблицы, но не изменяет структуру существующих. Файл `gateway.db` создаётся в рабочей директории процесса. FastAPI и Streamlit необходимо запускать из одной рабочей директории. Внешние ключи включаются автоматически при подключении. Импорты `anyio.streams.file` и `cgitb.reset` в текущем коде не используются; первый требует anyio, второй доступен в Python 3.10, но удалён в Python 3.13.

## 2. Структура БД

PK — первичный ключ, FK — внешний ключ. Поля без отметки NULL обязательны при сохранении, если нет значения по умолчанию.

| Таблица | Поля (тип Python) |
|---|---|
| `users` | `id` str PK, `username` str, `role` str (user), `created_at` datetime |
| `models` | `id` int PK, `name` str, `provider` str, `enabled` bool (True) |
| `requests` | `id` int PK, `user_id` str FK, `model_id` int FK, `status` str, `latency_ms` float, `security_ms` float, `llm_ms` float или NULL, `has_file` bool (False), `created_at` datetime |
| `security_rules` | `id` int PK, `name` str unique, `description` str, `enabled` bool (True), `parameters` dict (JSON, пустой словарь по умолчанию), `updated_at` datetime |
| `security_events` | `id` int PK, `request_id` int FK, `rule_id` int FK или NULL, `event_type` str, `action` str, `stage` str, `created_at` datetime |
| `masking_settings` | `id` int PK, `category` str unique, `enabled` bool (True), `method` str (replace), `updated_at` datetime |

Целочисленные ID генерируются БД; ID пользователя передаётся вызывающим кодом. Даты заполняются автоматически в UTC; SQLite может возвращать их без информации о часовом поясе. `updated_at` обновляется при изменении записи.

Связи: `users.id → requests.user_id`, `models.id → requests.model_id`, `requests.id → security_events.request_id`, `security_rules.id → security_events.rule_id` (необязательная). Все связи один-ко-многим. Настройки маскирования независимы.

## 3. Общие правила вызова

- `create_*` возвращает True при создании, False при обнаружении дубликата.
- `update_*` возвращает True при наличии записи и успешном commit, False при отсутствии записи.
- `save_*` возвращает целочисленный ID созданной записи.
- Все текущие `get_*` возвращают список ORM-объектов; если совпадений нет — `[]`. Доступ к полям через точку (`row.id`).
- Фильтры объединяются через AND, сравнение точное. `None` пропускает фильтр, `False` является полноценным значением. Исключение по умолчанию: `get_models` и `get_security_rule` фильтруют активные записи (`enabled=True`).
- Ошибки БД могут распространяться как исключения; False не означает обработку любой ошибки.

## 4. Справочник функций

### Пользователи

| Сигнатура | Назначение |
|---|---|
| `create_user(user_id, username, role="user")` | Создать пользователя; проверка дубликата по ID |
| `get_users(user_id=None, username=None, role=None)` | Найти пользователей по ID, имени, роли; без параметров — все |

```python
from database import create_user, get_users
create_user("u1", "Demo")
for user in get_users(role="user"):
    print(user.id, user.username, user.role, user.created_at)
```

### Модели

| Сигнатура | Назначение |
|---|---|
| `create_model(name, provider, enabled=True)` | Создать модель; проверка дубликата по паре name/provider |
| `get_models(model_id=None, name=None, provider=None, enabled=True)` | Поиск моделей по ID, названию, поставщику, активности |
| `update_model_status(model_id, enabled)` | Изменить активность модели |

```python
from database import create_model, get_models, update_model_status
create_model("demo-model", "demo-provider")
models = get_models(name="demo-model", provider="demo-provider", enabled=None)
if models:
    print(models[0].id)
    update_model_status(models[0].id, True)
```

`get_models()` — только активные; `get_models(enabled=False)` — выключенные; `get_models(enabled=None)` — все, включая выключенные.

### Запросы

| Сигнатура | Назначение |
|---|---|
| `save_request(user_id, model_id, status, latency_ms, security_ms, llm_ms=None, has_file=False)` | Сохранить метаданные запроса, вернуть ID |
| `get_requests(user_id=None, model_id=None, status=None, has_file=None)` | Получить историю по пользователю, модели, статусу, наличию файла; новые записи первыми |

`latency_ms` — общая задержка; `security_ms` — время проверок безопасности; `llm_ms` — время обращения к модели (None, если не измерено или вызова не было). Все значения времени предполагаются в миллисекундах. `has_file` — наличие файла в запросе. Пользователь и модель должны существовать.

```python
from database import get_requests
for request in get_requests(status="blocked", has_file=True):
    print(request.id, request.user_id, request.latency_ms)
```

### Правила безопасности

| Сигнатура | Назначение |
|---|---|
| `create_security_rule(name, description, enabled=True, parameters=None)` | Создать правило с уникальным именем; None преобразуется в {} |
| `get_security_rule(rule_id=None, name=None, description=None, enabled=True, parameters=None)` | Получить список правил по указанным полям |
| `update_security_rule(rule_id, description=None, enabled=None, parameters=None)` | Изменить переданные поля; None оставляет прежнее значение |

```python
from database import create_security_rule, get_security_rule, update_security_rule
create_security_rule("prompt_injection", "Проверка запроса", parameters={})
rules = get_security_rule(name="prompt_injection", enabled=None)
if rules:
    update_security_rule(rules[0].id, enabled=True)
```

Несмотря на единственное число в названии, `get_security_rule` возвращает список. По умолчанию только активные правила; `enabled=None` — все. Фильтр `parameters` сравнивает JSON целиком, не ищет отдельные ключи; в SQLite результат может зависеть от сериализации и порядка ключей.

### События безопасности

| Сигнатура | Назначение |
|---|---|
| `save_security_event(request_id, event_type, action, stage, rule_id=None)` | Сохранить событие, вернуть ID |
| `get_security_events(request_id=None, event_type=None, action=None, stage=None, rule_id=None)` | Поиск событий по запросу, типу, действию, этапу и правилу; новые первыми |

Запрос должен существовать; правило должно существовать, если указан `rule_id`. `rule_id=None` при поиске не означает поиск только событий без правила.

### Настройки маскирования

| Сигнатура | Назначение |
|---|---|
| `create_masking_setting(category, enabled=True, method="replace")` | Создать настройку уникальной категории |
| `get_masking_settings(setting_id=None, category=None, enabled=None, method=None)` | Поиск настроек по ID, категории, активности и методу |
| `update_masking_setting(setting_id, enabled=None, method=None)` | Изменить активность и/или метод |

```python
from database import create_masking_setting, get_masking_settings, update_masking_setting
create_masking_setting("email")
for setting in get_masking_settings(enabled=True):
    print(setting.category, setting.method)
settings = get_masking_settings(category="email")
if settings:
    update_masking_setting(settings[0].id, enabled=False)
```

Поля `pattern` и `country` в текущей версии отсутствуют. Таблица хранит политику маскирования, а не регулярные выражения. Одна запись на категорию.

## 5. Интеграция участников

### Участник 1 — main.py / router.py

Пример регистрации метаданных после обработки запроса (демонстрационные данные):

```python
from database import init_db, create_user, create_model, get_models, save_request, save_security_event
init_db()
create_user("u1", "Demo")
create_model("demo-model", "demo-provider")
models = get_models(name="demo-model", provider="demo-provider")
if models:
    request_id = save_request("u1", models[0].id, "allowed", 120.0, 20.0, 100.0)
    save_security_event(request_id, "email", "masked", "request")
```

В реальном шлюзе ID пользователя должен поступать из доверенного механизма идентификации; времена и статус — из фактической обработки. Запись запроса и событий пока выполняется отдельными транзакциями.

### Участник 2 — masking.py / file_parser.py

```python
from database import get_masking_settings
for setting in get_masking_settings(enabled=True):
    category = setting.category
    method = setting.method
    # Передать категорию и метод в собственную логику маскирования.
```

БД не реализует обнаружение или маскирование самостоятельно. Не сохранять исходные ПДн, содержимое файлов или таблицы соответствия якорей в журнале.

### Участник 3 — security.py / alerts.py

```python
from database import get_security_rule, get_security_events
for rule in get_security_rule(enabled=True):
    print(rule.name, rule.parameters)
events = get_security_events(action="blocked")
```

Модуль безопасности реализует проверки; события записываются после получения ID запроса.

### Участник 4 — stats.py / dashboard.py

```python
from database import get_requests, get_users, get_models, get_masking_settings
blocked = len(get_requests(status="blocked"))
users = get_users()
models = get_models(enabled=None)
settings = get_masking_settings()
```

Для больших объёмов данных предпочтительны SQL-агрегации и пагинация (пока не реализованы).

## 6. Изменения относительно предыдущего руководства

| Старый вызов | Новый вызов |
|---|---|
| `get_user(id)` | `get_users(user_id=id)` |
| `get_model(id)` | `get_models(model_id=id, enabled=None)` |
| `get_all_models()` | `get_models(enabled=None)` |
| `get_enabled_models()` | `get_models()` |
| `get_security_rule(id)` (один объект) | `get_security_rule(rule_id=id, enabled=None)` (список) |
| `get_all_security_rules()` | `get_security_rule(enabled=None)` |
| `get_enabled_security_rules()` | `get_security_rule()` |
| `get_all_masking_settings()` | `get_masking_settings()` |
| `get_enabled_masking_settings()` | `get_masking_settings(enabled=True)` |

В `get_requests()` добавлен фильтр `has_file`. Старые функции из левой колонки, кроме изменённой `get_security_rule`, отсутствуют в текущем коде. Для получения одного объекта из списка используйте `rows[0] if rows else None`. Обновите импорты и места вызова.

## 7. Предлагаемые соглашения команды

Не являются ограничениями, реализованными в БД:

- Роли: `user`, `admin`.
- Статусы запросов: `allowed`, `blocked`, `error`.
- Действия событий: `masked`, `blocked`, `detected`.
- Этапы: `request`, `response`.
- Категории: `email`, `phone_number`, `full_name`, `passport`, `address`, `inn`.
- Метод `replace` — значение по умолчанию; остальные методы согласуются с модулем маскирования.

## 8. Текущие ограничения

Нет полной валидации входных данных, обработки исключений, дополнительных индексов, атомарной записи запроса со всеми событиями и миграций. Уникальность пары name/provider проверяется приложением, но не ограничением БД. Автоматические тесты и проверка интеграционных примеров ещё необходимы. Руководство составлено по исходному коду без запуска функций. Не добавляйте `gateway.db` с реальными данными в Git.

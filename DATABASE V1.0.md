# LLMPROXY — руководство по database.py

**Версия 1.0 · 19.12.2026**

Python 3.10+, SQLAlchemy 2.x, SQLite. Руководство для разработчиков прокси-шлюза безопасности LLM.

## 1. Подключение и запуск

Из корневой директории проекта, в активированном виртуальном окружении:

```bash
python -m pip install "sqlalchemy>=2,<3" pytest
python database.py
```

Или из Python:

```python
from database import init_db

init_db()
```

`init_db()` создаёт отсутствующие таблицы. В SQLite при подключении автоматически включается проверка внешних ключей (`PRAGMA foreign_keys=ON`). Приложения FastAPI и Streamlit должны использовать один и тот же файл `gateway.db`; фактический путь определён в `database.py`.

**Внимание:** `init_db()` не мигрирует существующие таблицы. При переходе со старой схемы на 1.0 требуется миграция либо пересоздание тестовой БД.

Если данные тестовые, остановите сервер, закройте программы, работающие с БД, и в PowerShell выполните:

```powershell
Rename-Item gateway.db gateway_backup.db
python database.py
```

Не пересоздавайте базу с важными данными без резервной копии и плана миграции. Не добавляйте файлы БД и резервных копий в Git.

## 2. Структура БД

PK — первичный ключ; FK — внешний ключ. Типы указаны в терминах Python. Целочисленные ID создаются автоматически; ID пользователя передаёт вызывающий код.

| Таблица / ORM-класс | Поле | Тип | Назначение |
|---|---|---|---|
| users / User | id | str, PK | ID пользователя |
| | username | str | Имя пользователя |
| | role | str | Роль; по умолчанию user |
| | created_at | datetime | Дата создания |
| models / Model | id | int, PK | ID модели |
| | name | str | Название модели |
| | provider | str | Поставщик |
| | enabled | bool | Доступность; по умолчанию True |
| requests / Request | id | int, PK | ID запроса |
| | user_id | str, FK | Ссылка на users.id |
| | model_id | int, FK | Ссылка на models.id |
| | status | str | Итоговый статус |
| | latency_ms | float | Общая задержка, мс |
| | security_ms | float | Время проверок безопасности, мс |
| | llm_ms | float или None | Время обращения к LLM, мс |
| | has_file | bool | Наличие файла; по умолчанию False |
| | created_at | datetime | Дата записи запроса |
| security_rules / SecurityRule | id | int, PK | ID правила |
| | name | str, unique | Уникальное название |
| | description | str | Описание |
| | enabled | bool | Активность; по умолчанию True |
| | parameters | dict / JSON | Параметры; по умолчанию {} |
| | updated_at | datetime | Дата создания или изменения |
| security_events / SecurityEvent | id | int, PK | ID события |
| | request_id | int, FK | Ссылка на requests.id |
| | rule_id | int или None, FK | Ссылка на security_rules.id (необязательно) |
| | event_type | str | Тип обнаруженного события |
| | action | str | Действие системы |
| | stage | str | Этап проверки |
| | created_at | datetime | Дата события |
| masking_settings / MaskingSetting | id | int, PK | ID настройки |
| | category | str | Категория маскирования |
| | enabled | bool | Активность; по умолчанию True |
| | method | str | Метод; по умолчанию replace |
| | country | str или None | Страна; None — общая настройка |
| | updated_at | datetime | Дата создания или изменения |

Временные метки формируются в UTC; SQLite может возвращать их без информации о часовом поясе. `updated_at` обновляется при изменении записи через ORM.

### 2.1. Связи

```mermaid
erDiagram
    USERS ||--o{ REQUESTS : "user_id"
    MODELS ||--o{ REQUESTS : "model_id"
    REQUESTS ||--o{ SECURITY_EVENTS : "request_id"
    SECURITY_RULES o|--o{ SECURITY_EVENTS : "rule_id"
    MASKING_SETTINGS {
        int id PK
        string category
        string country
    }
```

Каждый запрос принадлежит одному пользователю и одной модели. К запросу может относиться несколько событий. Привязка события к конкретному правилу необязательна. Таблица настроек маскирования независима от остальных таблиц.

### 2.2. Уникальность

| Таблица | Ограничение |
|---|---|
| users | id |
| models | Сочетание name и provider |
| security_rules | name |
| masking_settings | Сочетание category и country; не более одной общей настройки без страны для каждой категории |

Для `masking_settings` дополнительно используется частичный уникальный индекс по `category` с условием `country IS NULL`. Обычное составное ограничение SQLite само по себе допускает несколько NULL, поэтому отдельный индекс необходим.

Пример (на пустой базе):

```python
create_masking_setting("phone_number", country="RU")  # True
create_masking_setting("phone_number", country="US")  # True
create_masking_setting("phone_number", country="RU")  # False
create_masking_setting("phone_number")                # True
create_masking_setting("phone_number")                # False
```

Строковые значения сравниваются точно: согласуйте единый регистр и названия категорий, стран, моделей и поставщиков.

### 2.3. Индексы

| Таблица | Индексируемые поля | Назначение |
|---|---|---|
| requests | user_id, model_id, created_at | История и статистика запросов |
| security_events | request_id, rule_id, created_at | История и статистика срабатываний |

Каждому полю соответствует отдельный индекс. Дополнительно первичные ключи и ограничения уникальности обеспечивают собственные механизмы поиска. Индексы повышают эффективность выборок, но требуют дополнительных затрат на запись.

## 3. Общие правила вызова

| Функции | Возвращаемый результат |
|---|---|
| create_* | True — новая запись создана; False — запись с такой уникальной комбинацией уже существует |
| update_* | True — запись найдена и транзакция успешно завершена; False — запись с указанным ID не найдена |
| save_* | int — ID новой записи |
| get_* | Список ORM-объектов; [] — нет совпадений |

- Поля результата доступны через точку: `row.id`, `row.enabled`.
- Фильтры объединяются через AND. Значение None пропускает фильтр, False является полноценным значением.
- В вызовах поиска моделей и правил явно указывайте `enabled=True` (активные), `enabled=False` (отключённые), `enabled=None` (все), чтобы не зависеть от значения по умолчанию.
- При обновлении необязательный аргумент None означает «не менять поле».
- `create_*` не заменяют существующую запись: для изменения используйте соответствующую `update_*`.
- Фильтр None не позволяет выбрать только SQL NULL. Например, для общей настройки маскирования среди результатов можно проверить `row.country is None`.
- Методы поиска пока не имеют пагинации и возвращают все совпадения.

### 3.1. Валидация

В функциях создания, сохранения и обновления проверяются типы и допустимые значения:

| Поле | Допустимые значения |
|---|---|
| ID пользователя | Непустая строка |
| Целочисленный ID | int > 0, bool не принимается |
| role | user, admin |
| status | allowed, blocked, error |
| action | blocked, masked, detected |
| stage | request, response |
| enabled, has_file | True или False |
| latency_ms, security_ms | Конечное неотрицательное число (int/float) |
| llm_ms | Такое же число либо None |
| parameters | Словарь, сериализуемый в JSON без NaN и бесконечности |
| country | Непустая строка либо None |

Названия, категория, провайдер, тип события и метод маскирования — непустые строки. Описание правила — строка; пустое описание допустимо. Категории, страны и методы не ограничены фиксированным перечнем: согласуйте значения с модулем маскирования.

### 3.2. Обработка исключений

Некорректные аргументы приводят к `ValueError`. При нарушении ограничений БД (`IntegrityError`) выполняется откат транзакции (`session.rollback()`); исключение преобразуется в `ValueError` с сохранением причины через `from error`. Для функций создания обнаруженный дубликат возвращает False.

```python
try:
    event_id = save_security_event(
        request_id=1,
        event_type="EMAIL",
        action="masked",
        stage="request",
    )
except ValueError:
    # Обработать ошибку данных или ограничения БД.
    # Не записывать содержимое запроса и необработанный traceback в публичный журнал.
    pass
```

Другие исключения SQLAlchemy (например, недоступность файла БД) могут распространяться вызывающему коду: False не означает любую ошибку. Не подменяйте системные сбои результатом «запись не найдена».

## 4. Справочник функций

### 4.1. Пользователи

| Сигнатура | Назначение |
|---|---|
| `create_user(user_id, username, role="user")` | Добавить пользователя; дубликат определяется по ID |
| `get_users(user_id=None, username=None, role=None)` | Поиск по ID, имени, роли |

```python
from database import create_user, get_users

create_user("u1", "Demo")
for user in get_users(role="user"):
    print(user.id, user.username, user.role)
```

### 4.2. Модели

| Функция | Параметры | Назначение |
|---|---|---|
| create_model | name, provider, enabled=True | Создать модель |
| get_models | model_id, name, provider, enabled (необязательные) | Поиск по модели и активности |
| update_model_status | model_id, enabled | Изменить активность |

```python
from database import create_model, get_models, update_model_status

create_model("demo-model", "demo-provider")
models = get_models(name="demo-model", provider="demo-provider", enabled=None)
if models:
    update_model_status(models[0].id, True)
```

Для маршрутизации запрашивайте `get_models(enabled=True)`, для панели администратора — `get_models(enabled=None)`.

### 4.3. Запросы

| Сигнатура | Назначение |
|---|---|
| `save_request(user_id, model_id, status, latency_ms, security_ms, llm_ms=None, has_file=False)` | Сохранить метаданные запроса, вернуть ID |
| `get_requests(user_id=None, model_id=None, status=None, has_file=None)` | Получить историю; новые записи первыми |

Пользователь и модель должны существовать. Если обращения к LLM не было или время не измерено, используйте `llm_ms=None`. Общая задержка включает обработку запроса; не путайте миллисекунды и секунды.

```python
from database import get_requests

for request in get_requests(status="blocked", has_file=True):
    print(request.id, request.user_id, request.latency_ms)
```

### 4.4. Правила безопасности

| Функция | Параметры | Назначение |
|---|---|---|
| create_security_rule | name, description, enabled=True, parameters=None | Создать правило с уникальным именем |
| get_security_rule | rule_id, name, description, enabled, parameters (необязательные) | Поиск правил |
| update_security_rule | rule_id, description=None, enabled=None, parameters=None | Изменить переданные поля |

```python
from database import create_security_rule, get_security_rule, update_security_rule

create_security_rule("prompt_injection", "Проверка запроса", parameters={})
rules = get_security_rule(name="prompt_injection", enabled=None)
if rules:
    update_security_rule(rules[0].id, enabled=False)
```

`get_security_rule` возвращает список, несмотря на название в единственном числе. Фильтр `parameters` сравнивает JSON целиком, не ищет отдельные ключи. Результат сравнения может зависеть от сериализации и порядка ключей. При обновлении `parameters={}` очищает параметры, а None сохраняет прежние.

### 4.5. События безопасности

| Сигнатура | Назначение |
|---|---|
| `save_security_event(request_id, event_type, action, stage, rule_id=None)` | Сохранить событие, вернуть ID |
| `get_security_events(request_id=None, event_type=None, action=None, stage=None, rule_id=None)` | Получить события; новые записи первыми |

Запрос уже должен быть записан в БД. Если передан `rule_id`, такое правило должно существовать.

```python
from database import get_security_events

events = get_security_events(action="blocked", stage="request")
```

### 4.6. Настройки маскирования

| Сигнатура | Назначение |
|---|---|
| `create_masking_setting(category, enabled=True, method="replace", country=None)` | Создать общую или страновую настройку |
| `get_masking_settings(setting_id=None, category=None, enabled=None, method=None, country=None)` | Найти настройки по указанным параметрам |
| `update_masking_setting(setting_id, enabled=None, method=None)` | Изменить активность и метод |

```python
from database import create_masking_setting, get_masking_settings, update_masking_setting

create_masking_setting("phone_number", country="RU")
create_masking_setting("phone_number", country="US")
create_masking_setting("email")

settings = get_masking_settings(category="phone_number", country="RU")
if settings:
    update_masking_setting(settings[0].id, enabled=False)

# Общие настройки без указания страны:
common = [s for s in get_masking_settings() if s.country is None]
```

Категория и страна при обновлении не изменяются. Таблица не хранит регулярные выражения (`pattern`), оригинальные данные или содержимое файлов. Порядок применения общих и страновых настроек должен быть согласован с модулем маскирования; база данных сама его не определяет.

## 5. Интеграция участников

### Участник 1 — main.py / router.py / llm.py

1. При запуске обеспечить инициализацию БД.
2. Получить авторизованного пользователя и зарегистрированную модель.
3. Маршрутизировать запрос только в доступную модель.
4. Выполнить обработку запроса, измерить задержки и определить итоговый статус.
5. Сохранить метаданные через `save_request()`.
6. Передать полученный ID для записи событий безопасности.

Демонстрационный пример (в реальном шлюзе используются фактические ID и измерения):

```python
from database import init_db, create_user, create_model, get_models, save_request

init_db()
create_user("demo", "Demo")
create_model("demo-model", "demo-provider")
models = get_models(name="demo-model", provider="demo-provider", enabled=True)

if models:
    request_id = save_request(
        user_id="demo",
        model_id=models[0].id,
        status="allowed",
        latency_ms=120.0,
        security_ms=20.0,
        llm_ms=100.0,
    )
    # Передать request_id модулю alerts.
```

ID пользователя должен поступать из доверенного механизма идентификации. БД не реализует авторизацию автоматически.

### Участник 2 — masking.py / file_parser.py

```python
from database import get_masking_settings

settings = get_masking_settings(enabled=True)
for setting in settings:
    category = setting.category
    method = setting.method
    country = setting.country
    # Передать параметры собственной логике маскирования.
```

БД хранит настройки, а не осуществляет обнаружение и маскирование. Не сохраняйте исходные персональные данные, файлы и таблицы восстановления якорей в журнале.

### Участник 3 — security.py / alerts.py

```python
from database import get_security_rule, save_security_event

rules = get_security_rule(enabled=True)

# После сохранения запроса, с действительным request_id:
# event_id = save_security_event(request_id, "EMAIL", "masked", "request")
```

Сигнатура `save_security_event()` совместима с передачей именованных аргументов в `alerts.py`. При некорректных данных или нарушении целостности вызывающий модуль получит `ValueError`, который можно обработать. Не сохраняйте обнаруженные секреты в поле `event_type` — только название типа события.

### Участник 4 — stats.py / dashboard.py

```python
from database import get_requests, get_users, get_models, get_security_rule, get_masking_settings

blocked = len(get_requests(status="blocked"))
users = get_users()
models = get_models(enabled=None)
rules = get_security_rule(enabled=None)
settings = get_masking_settings()
```

Для дальнейшей аналитики предпочтительны SQL-агрегации и пагинация. Административные операции должны быть доступны только после проверки полномочий в интерфейсе/сервисе, а не по произвольно введённому ID пользователя.

## 6. Тестирование

Тесты расположены в `tests/test_database.py`. Запуск из корня проекта:

```powershell
python -m pytest tests/test_database.py -v
```

Проверяются все шесть таблиц, инициализация, индексы, дубликаты, составная уникальность (включая NULL), сохранение и получение данных, фильтры, обновления, валидация, внешние ключи и восстановление работоспособности после неудачной записи.

Каждый тест использует собственную временную SQLite БД через pytest fixture, tmp_path и monkeypatch. Рабочий файл `gateway.db` не используется тестовыми операциями.

**Результат:** по сообщению разработчика все 76 сценариев прошли на локальной версии модуля после добавления фильтра country.

## 7. Изменения относительно V0.9

- Реализована валидация аргументов функций записи и обновления.
- Во всех девяти функциях создания, сохранения и обновления обработан IntegrityError.
- Уникальность модели обеспечивается непосредственно схемой БД по name + provider.
- Добавлено необязательное поле country в masking_settings; уникальность определяется категорией и страной, включая отдельный случай NULL.
- Создание и поиск настроек маскирования поддерживают country.
- Добавлены шесть индексов для истории запросов и событий.
- Подготовлены автоматические тесты.

### Совместимость с более ранними версиями

| Старый вызов | Актуальный вызов |
|---|---|
| get_user(id) | get_users(user_id=id) |
| get_model(id) | get_models(model_id=id, enabled=None) |
| get_all_models() | get_models(enabled=None) |
| get_enabled_models() | get_models(enabled=True) |
| get_all_security_rules() | get_security_rule(enabled=None) |
| get_enabled_security_rules() | get_security_rule(enabled=True) |
| get_all_masking_settings() | get_masking_settings() |
| get_enabled_masking_settings() | get_masking_settings(enabled=True) |

Все методы поиска возвращают список. Для получения одного объекта используйте `rows[0] if rows else None`, если критерий действительно уникален.

## 8. Текущие ограничения и дальнейшая работа

- Миграции существующих файлов БД не автоматизированы.
- Запрос и связанные события сохраняются отдельными транзакциями; атомарная запись всего набора пока не реализована.
- Нет отдельной фильтрации по SQL NULL и пагинации.
- Модуль БД не реализует идентификацию, авторизацию, шифрование, политику хранения данных или маскирование самостоятельно.
- Полноценные интеграционные тесты всех модулей проекта ещё предстоят.
- Статистика и панель администратора разрабатываются отдельно в stats.py и dashboard.py.

Руководство отражает согласованные изменения в ходе разработки V1.0. Для проверки конкретного локального API используйте актуальный database.py.

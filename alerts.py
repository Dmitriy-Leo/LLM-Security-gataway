from datetime import datetime, timezone
from uuid import uuid4

# to_thread позволяет выполнить синхронную функцию в отдельном потоке,
# чтобы не блокировать event loop FastAPI.
from asyncio import to_thread
import httpx
import smtplib
from email.message import EmailMessage
import os
from database import save_security_event
from security import ALLOWED_DIRECTIONS, ALLOWED_SEVERITIES

# ДОПУСТИМЫЕ ЗНАЧЕНИЯ
ALLOWED_DECISIONS = {
    "ALLOW",
    "WARN",
    "BLOCK",
}
DB_ACTIONS = {
    "BLOCK": "blocked",
    "WARN": "detected",
}

# СОЗДАНИЕ СОБЫТИЙ ДЛЯ БАЗЫ ДАННЫХ
def create_alert(scan_result, request_id):
    """
    Преобразует результат security.py в события,
    которые принимает функция save_security_event()
    из нашего database.py.
    Формат результата:
    {
        "request_id": 1,
        "event_type": "PASSWORD",
        "action": "blocked",
        "stage": "request",
        "rule_id": 1
    }
    """
    # Проверяем результат сканирования.
    if not isinstance(scan_result, dict):
        return None
    # Проверяем ID запроса.
    if type(request_id) is not int or request_id <= 0:
        return None
    # Проверяем обязательные поля результата.
    required_fields = [
        "decision",
        "direction",
        "findings",
    ]
    for field in required_fields:
        if field not in scan_result:
            return None
    # Проверяем итоговое решение.
    if scan_result["decision"] not in ALLOWED_DECISIONS:
        return None
    # Проверяем направление проверки.
    if scan_result["direction"] not in ALLOWED_DIRECTIONS:
        return None
    # Проверяем список обнаруженных угроз.
    if not isinstance(scan_result["findings"], list):
        return None
    # Если угроз нет, события создавать не нужно.
    if scan_result["decision"] == "ALLOW":
        return []

    events = []
    for finding in scan_result["findings"]:
        if not isinstance(finding, dict):
            return None
        required_finding_fields = [
            "rule_name",
            "category",
            "severity",
            "action",
        ]
        for field in required_finding_fields:
            if field not in finding:
                return None
        # Проверяем категорию угрозы.
        if not isinstance(finding["category"], str):
            return None
        if not finding["category"].strip():
            return None
        # Проверяем уровень опасности.
        if finding["severity"] not in ALLOWED_SEVERITIES:
            return None
        # Проверяем действие правила.
        if finding["action"] not in ALLOWED_DECISIONS:
            return None
        # Правило с действием ALLOW не создаёт событие.
        if finding["action"] == "ALLOW":
            continue
        # Преобразуем действие в формат базы данных.
        db_action = DB_ACTIONS[finding["action"]]
        # Получаем ID правила.
        rule_id = finding.get("rule_id")
        if rule_id is not None:
            if type(rule_id) is not int or rule_id <= 0:
                return None
        # Создаём событие в формате database.py.
        event = {
            "request_id": request_id,
            "event_type": finding["category"],
            "action": db_action,
            "stage": scan_result["direction"],
            "rule_id": rule_id,
        }
        events.append(event)
    return events

# СОХРАНЕНИЕ СОБЫТИЙ В БАЗУ ДАННЫХ
def save_alerts_to_database(events):
    """
    Сохраняет события через существующую функцию
    save_security_event() из database.py.
    """
    if not isinstance(events, list):
        return []
    saved_event_ids = []
    for event in events:
        if not isinstance(event, dict):
            continue
        try:
            event_id = save_security_event(
                request_id=event["request_id"],
                event_type=event["event_type"],
                action=event["action"],
                stage=event["stage"],
                rule_id=event["rule_id"],
            )
            saved_event_ids.append(event_id)
        except (ValueError, KeyError) as error:
            # Ошибка одного события не должна мешать обработке остальных событий.
            print(f"Не удалось сохранить событие безопасности: {error}")
        except Exception as error:
            # Например, ошибка подключения к базе
            print(f"Ошибка базы данных при сохранении события: {error}")
    return saved_event_ids

# СОЗДАНИЕ БЕЗОПАСНОГО УВЕДОМЛЕНИЯ
def create_notification(event):
    #Создаёт данные для отправки уведомления.
    if not isinstance(event, dict):
        return None
    required_fields = [
        "request_id",
        "event_type",
        "action",
        "stage",
        "rule_id",
    ]
    for field in required_fields:
        if field not in event:
            return None
    return {
        "event_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "request_id": event["request_id"],
        "event_type": event["event_type"],
        "action": event["action"],
        "stage": event["stage"],
        "rule_id": event["rule_id"],
    }

# ОТПРАВКА УВЕДОМЛЕНИЯ ЧЕРЕЗ WEBHOOK
async def send_webhook(webhook_url, notification, timeout=5.0):
    """
    Отправляет уведомление на внешний webhook через HTTPX.
    При ошибке отправки возвращается False.
    """
    if not isinstance(webhook_url, str):
        return False
    if not webhook_url.startswith("https://"):
        return False
    if not isinstance(notification, dict):
        return False
    # Создаем HTTP клиент
    try:
        async with httpx.AsyncClient(
            timeout=timeout, # Ограничивает время ожидания
            follow_redirects=False, # Запрещает автоматически переходить по перенаправлениям
        ) as client:
            response = await client.post(
                webhook_url,
                json=notification,
            )
            response.raise_for_status() # Проверяем ответ сервера
        return True
    except httpx.HTTPError as error:
        print(f"Ошибка отправки уведомления: {error}")
        return False
    except Exception as error:
        print(f"Неожиданная ошибка уведомления: {error}")
        return False

# ОТПРАВКА НЕСКОЛЬКИМ ПОЛУЧАТЕЛЯМ ЧЕРЕЗ WEBHOOK
async def dispatch_alerts(events, webhook_urls):
    """
    Отправляет уведомления по списку webhook-адресов.
    Ошибка отправки одному получателю
    не мешает отправке остальным.
    """
    if not isinstance(events, list):
        return {
            "sent": 0,
            "failed": 0,
        }
    if not isinstance(webhook_urls, (list, tuple)):
        return {
            "sent": 0,
            "failed": 0,
        }
    sent = 0
    failed = 0
    for event in events:
        notification = create_notification(event)
        if notification is None:
            failed += len(webhook_urls)
            continue
        for webhook_url in webhook_urls:
            success = await send_webhook(webhook_url=webhook_url,notification=notification)
            if success:
                sent += 1
            else:
                failed += 1
    return {
        "sent": sent,
        "failed": failed,
    }

# ОТПРАВКА УВЕДОМЛЕНИЯ ЧЕРЕЗ ПОЧТУ
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
def send_email(notification, recipient_email):
    try:
        # Создаём электронное письмо.
        message = EmailMessage()
        message["Subject"] = "Предупреждение системы безопасности"
        message["From"] = EMAIL_ADDRESS
        message["To"] = recipient_email
        # Формируем текст письма.
        message.set_content(f"""Обнаружено событие безопасности!
        ID события: {notification["event_id"]}
        ID запроса: {notification["request_id"]}
        Тип угрозы: {notification["event_type"]}
        Действие: {notification["action"]}
        Этап: {notification["stage"]}
        ID правила: {notification["rule_id"]}
        Время: {notification["created_at"]}""")
        # Подключаемся к почтовому серверу Gmail.
        with smtplib.SMTP_SSL(
            "smtp.gmail.com",
            465,
            timeout=10,) as server:
            # Авторизуемся.
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            # Отправляем письмо.
            server.send_message(message)
        return True
    except Exception as error:
        print(f"Ошибка отправки письма: {error}")
        return False

#ОТПРАВКА НЕСКОЛЬКИМ ПОЛУЧАТЕЛЯМ ЧЕРЕЗ ПОЧТУ
async def dispatch_email_alerts(events, recipient_emails):
    if not isinstance(events, list):
        return {"sent": 0, "failed": 0}
    if not isinstance(recipient_emails, (list, tuple)):
        return {"sent": 0, "failed": 0}
    sent = 0
    failed = 0
    for event in events:
        # Создаём уведомление.
        notification = create_notification(event)
        if notification is None:
            failed += len(recipient_emails)
            continue
        for recipient_email in recipient_emails:
            # Отправляем письмо в отдельном потоке,
            # чтобы не блокировать асинхронный сервер.
            success = await to_thread(
                send_email,
                notification,
                recipient_email,
            )
            if success:
                sent += 1
            else:
                failed += 1
    return {
        "sent": sent,
        "failed": failed,
    }

# ОБЩАЯ ФУНКЦИЯ ОБРАБОТКИ СОБЫТИЙ
async def notify_scan_result(scan_result, request_id, webhook_urls=None):
    """
    Полный процесс обработки результата проверки:
    1. Формирует события.
    2. Сохраняет их в базу.
    3. При необходимости отправляет уведомления.
    Ошибка отправки уведомления не отменяет
    уже сохранённые события.
    """
    events = create_alert(
        scan_result=scan_result,
        request_id=request_id,
    )
    if events is None:
        return {
            "events": [],
            "saved_event_ids": [],
            "notifications": {
                "sent": 0,
                "failed": 0,
            },
            "error": "Некорректный результат проверки",
        }
    # Сохраняем события в базу.
    # save_alerts_to_database() синхронная, поэтому вызываю её через to_thread.
    # Иначе на время записи в SQLite остановится обработка других запросов.
    saved_event_ids = await to_thread(save_alerts_to_database,events)
    # Если получателей нет, ограничиваемся сохранением.
    if not webhook_urls:
        return {
            "events": events,
            "saved_event_ids": saved_event_ids,
            "notifications": {
                "sent": 0,
                "failed": 0,
            },
            "error": None,
        }
    # Отправляем уведомления.
    notification_result = await dispatch_alerts(
        events=events,
        webhook_urls=webhook_urls,
    )
    not_result = await dispatch_email_alerts(
        events=events,
    recipient_emails="zuzuz86zu@gmail.com",)
    return {
        "events": events,
        "saved_event_ids": saved_event_ids,
        "notifications":[ notification_result, not_result ],
        "error": None,
    }
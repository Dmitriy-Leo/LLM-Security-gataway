from datetime import datetime, timezone
from uuid import uuid4
from dotenv import load_dotenv
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
load_dotenv()
# to_thread позволяет выполнить синхронную функцию в отдельном потоке,
# чтобы не блокировать event loop FastAPI

import httpx
import smtplib
from email.message import EmailMessage
import os
from typing import Iterable

import asyncio
from asyncio import to_thread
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

def format_alert_time(value) -> str:
    """ Преобразует UTC-время (datetime или ISO-строку) в локальное """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    else:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    tz_name = os.getenv("ALERT_TIMEZONE", "").strip()
    if tz_name:
        try:
            dt = dt.astimezone(ZoneInfo(tz_name))
        except ZoneInfoNotFoundError:
            dt = dt.astimezone()
    else:
        dt = dt.astimezone()  # системный часовой пояс (на Windows — часовой пояс ПК)
    return dt.strftime("%d.%m.%Y %H:%M:%S %Z")

# СОЗДАНИЕ СОБЫТИЙ ДЛЯ БАЗЫ ДАННЫХ
def create_alert(scan_result: dict, request_id: int, user_id: str):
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
    if not isinstance(user_id, str) or not user_id.strip():
        return None
    # Проверяем обязательные поля результата.
    required_fields = [ "decision", "direction", "findings"]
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

    now=datetime.now(timezone.utc)
    events = []
    for finding in scan_result["findings"]:
        if not isinstance(finding, dict):
            return None
        for field in ("rule_name", "category", "severity", "action"):
            if field not in finding:
                return None
        # Проверяем категорию угрозы.
        if not isinstance(finding["category"], str) or not finding["category"].strip():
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
        # Получаем ID правила.
        rule_id = finding.get("rule_id")
        if rule_id is not None:
            if type(rule_id) is not int or rule_id <= 0:
                return None
        events.append({
            "request_id": request_id,
            "user_id": user_id,  # ← новое
            "event_type": finding["category"],
            "severity": finding["severity"],  # ← новое
            "action": DB_ACTIONS[finding["action"]],
            "stage": scan_result["direction"],
            "rule_id": rule_id,
            "created_at": now,  # ← новое
        })
    return events

# СОХРАНЕНИЕ СОБЫТИЙ В БАЗУ ДАННЫХ
def save_alerts_to_database(events):
    """
    Сохраняет события через существующую функцию
    save_security_event() в database.py.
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
    raw_created_at = event.get("created_at")
    if isinstance(raw_created_at, datetime):
        created_at_iso = raw_created_at.isoformat()
    elif isinstance(raw_created_at, str) and raw_created_at.strip():
        created_at_iso = raw_created_at
    else:
        created_at_iso = datetime.now(timezone.utc).isoformat()
    return {
        "event_id": str(uuid4()),
        "created_at": created_at_iso,
        "request_id": event["request_id"],
        "user_id": event.get("user_id"),
        "event_type": event["event_type"],
        "severity": event.get("severity"),
        "action": event["action"],
        "stage": event["stage"],
        "rule_id": event["rule_id"],
    }

# ОТПРАВКА НЕСКОЛЬКИМ ПОЛУЧАТЕЛЯМ ЧЕРЕЗ WEBHOOK
async def dispatch_alerts(events: list[dict], webhook_urls: list[str]) -> dict[str, int]:
    """
    Отправляет уведомления по списку webhook-адресов.
    Ошибка отправки одному получателю
    не мешает отправке остальным.
    """
    if not events or not webhook_urls:
        return {
            "sent": 0,
            "failed": 0,
        }
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(5.0),
        follow_redirects=False,
    ) as client:
        async def send_one(notification: dict, url: str) -> bool:
            try:
                response = await client.post(url, json=notification)
                response.raise_for_status()
                return True
            except httpx.HTTPError as error:
                print(f"Webhook {url} failed: {error}")
                return False
        tasks = []
        for event in events:
            notification = create_notification(event)
            if notification is None:
                continue
            for url in webhook_urls:
                tasks.append(send_one(notification, url))
        if not tasks:
            return {"sent": 0, "failed": 0}
        results = await asyncio.gather(*tasks)
        sent = sum(1 for r in results if r)
        return {"sent": sent, "failed": len(results) - sent}

# ОТПРАВКА УВЕДОМЛЕНИЯ ЧЕРЕЗ ПОЧТУ
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
def send_email(notification: dict, recipient_email: str) -> bool:
    if not EMAIL_ADDRESS or not EMAIL_PASSWORD:
        print("SMTP не настроен: EMAIL_ADDRESS / EMAIL_PASSWORD")
        return False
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
        Пользователь: {notification.get("user_id")}
        Тип угрозы: {notification["event_type"]}
        Уровень опасности: {notification.get("severity")}
        Действие: {notification["action"]}
        Этап: {notification["stage"]}
        ID правила: {notification["rule_id"]}
        Время: {format_alert_time(notification.get("created_at"))}""")
        # Подключаемся к почтовому серверу Gmail.
        if SMTP_USE_TLS:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
        with server:
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            server.send_message(message)
        return True
    except Exception as error:
        print(f"Ошибка отправки письма: {error}")
        return False

#ОТПРАВКА НЕСКОЛЬКИМ ПОЛУЧАТЕЛЯМ ЧЕРЕЗ ПОЧТУ
async def dispatch_email_alerts(events: list[dict], recipient_emails: list[str]) -> dict[str, int]:
    if not events or not recipient_emails:
        return {"sent": 0, "failed": 0}
    if not isinstance(recipient_emails, (list, tuple)):
        return {"sent": 0, "failed": 0}
    tasks = []
    for event in events:
        notification = create_notification(event)
        if notification is None:
            continue
        for email_addr in recipient_emails:
            tasks.append(to_thread(send_email, notification, email_addr))
    if not tasks:
        return {"sent": 0, "failed": 0}
    results = await asyncio.gather(*tasks)
    sent = sum(1 for r in results if r)
    return {"sent": sent, "failed": len(results) - sent}

# ОБЩАЯ ФУНКЦИЯ ОБРАБОТКИ СОБЫТИЙ
async def notify_scan_result(scan_result: dict,
    request_id: int,
    user_id: str,
    webhook_urls: Iterable[str] | None = None,
    email_recipients: Iterable[str] | None = None,
) -> dict:
    """
    Полный процесс обработки результата проверки:
    1. Формирует события.
    2. Сохраняет их в базу.
    3. При необходимости отправляет уведомления.
    Ошибка отправки уведомления не отменяет
    уже сохранённые события.
    """
    try:
        events = create_alert( scan_result, request_id, user_id)
    except Exception as error:
        print(f"Не удалось создать событие: {error}")
        events = None
    if events is None:
        return {
            "events": [],
            "saved_event_ids": [],
            "notifications": [],
            "error": "Некорректный результат проверки",
        }
    # Сохраняем события в базу.
    # save_alerts_to_database() синхронная, поэтому вызываю её через to_thread.
    # Иначе на время записи в SQLite остановится обработка других запросов.
    try:
        saved_event_ids = await to_thread(save_alerts_to_database,events)
    except Exception as error:
        print(f"Не работает созранения событий в базу данных: {error}")
        saved_event_ids = []
    notifications=[]
    # Если получателей нет, ограничиваемся сохранением.
    if webhook_urls:
        try:
            notifications.append(
                await dispatch_alerts(events, list(webhook_urls))
            )
        except Exception as error:
            print(f"dispatch_alerts упал: {error}")
            notifications.append({"sent": 0, "failed": len(events)})
    if email_recipients:
        try:
            notifications.append(
                await dispatch_email_alerts(events, list(email_recipients))
            )
        except Exception as error:
            print(f"dispatch_email_alerts упал: {error}")
            notifications.append({"sent": 0, "failed": len(events)})

    return {
        "events": events,
        "saved_event_ids": saved_event_ids,
        "notifications": notifications,
        "error": None,
    }
def get_telegram_config() -> tuple[str, str]:
    """Читает токен и chat_id из окружения."""
    return (
        os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        os.getenv("TELEGRAM_CHAT_ID", "").strip(),
    )

async def send_telegram(notification: dict, bot_token: str, chat_id: str) -> bool:
    """Отправляет одно уведомление в Telegram через Bot API."""
    text = (
        f"🚨 Событие безопасности\n"
        f"ID запроса: {notification['request_id']}\n"
        f"Пользователь: {notification.get('user_id') or '—'}\n"
        f"Тип: {notification['event_type']}\n"
        f"Уровень: {notification.get('severity') or '—'}\n"
        f"Действие: {notification['action']}\n"
        f"Этап: {notification['stage']}\n"
        f"Время: {format_alert_time(notification.get('created_at'))}"
    )
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(url, json={
                "chat_id": chat_id,
                "text": text,
            })
            response.raise_for_status()
        return True
    except httpx.HTTPError as error:
        print(f"Telegram failed: {error}")
        return False


async def dispatch_telegram_alerts(events: list[dict], bot_token: str, chat_id: str) -> dict[str, int]:
    """Отправляет все события в один Telegram чат (параллельно)."""
    if not events or not bot_token or not chat_id:
        return {"sent": 0, "failed": 0}
    tasks = []
    for event in events:
        notification = create_notification(event)
        if notification is None:
            continue
        tasks.append(send_telegram(notification, bot_token, chat_id))
    if not tasks:
        return {"sent": 0, "failed": 0}
    results = await asyncio.gather(*tasks)
    sent = sum(1 for r in results if r)
    return {"sent": sent, "failed": len(results) - sent}


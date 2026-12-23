import logging
import os
from time import perf_counter
from pathlib import Path

from fastapi import APIRouter, HTTPException, UploadFile, File, Form
from file_masking import FileMasking, FileMaskingError
from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable, LLMConfigError
from security import scan_text
from masking import masking, restore_pii, PATTERNS, build_patterns, build_settings
from database import (
    create_user,
    get_models,
    save_request,
    save_security_event,
    get_masking_settings,
    get_security_rule,
)
from alerts import (
    create_alert,
    save_alerts_to_database,
    notify_scan_result,
    dispatch_telegram_alerts,
    get_telegram_config,
)

logger = logging.getLogger(__name__)

api_router = APIRouter()

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB

SUPPORTED_EXTENSIONS = {
    ".txt", ".csv", ".docx", ".xlsx", ".pdf",
    ".png", ".jpg", ".jpeg",
}


@api_router.get("/health")
async def health_check():
    return {"status": "ok"}


def _db_save_events(scan_result: dict | None, request_id: int, user_id: str) -> None:
    """Сохранить события безопасности по результату scan_text (без уведомлений)."""
    if not scan_result or request_id is None:
        return
    try:
        events = create_alert(scan_result, request_id, user_id)
        if events:
            save_alerts_to_database(events)
    except Exception:
        logger.exception("Не удалось сохранить события безопасности")


def _db_save_request(
    user_id: str,
    model_id: int | None,
    status: str,
    latency_ms: float,
    security_ms: float,
    llm_ms: float | None,
    has_file: bool,
) -> int | None:
    """Сохранить запрос в БД. Возвращает request_id или None при ошибке."""
    if model_id is None:
        return None
    try:
        return save_request(
            user_id=user_id,
            model_id=model_id,
            status=status,
            latency_ms=latency_ms,
            security_ms=security_ms,
            llm_ms=llm_ms,
            has_file=has_file,
        )
    except Exception:
        logger.exception("Не удалось сохранить запрос в БД")
        return None


def _db_save_masking_event(request_id: int | None, masked_count: int) -> None:
    """Сохранить событие маскирования, если что-то было замаскировано."""
    if request_id is None or masked_count <= 0:
        return
    try:
        save_security_event(
            request_id=request_id,
            event_type="MASKING",
            action="masked",
            stage="request",
            rule_id=None,
        )
    except Exception:
        logger.exception("Не удалось сохранить событие маскирования")

def _get_masking_config():
    """
    Загружает настройки и паттерны маскирования из БД.
    При ошибке/пустой БД возвращает fallback: settings={}, patterns=PATTERNS.
    ner_settings пока пустой (build_ner_settings в masking.py обращается к row.pattern,
    которого нет в MaskingSetting — нужна правка участника 2).
    """
    settings = {}
    patterns = PATTERNS
    try:
        masking_rows = get_masking_settings(enabled=None)
        settings = build_settings(masking_rows)
    except Exception:
        logger.exception("Не удалось загрузить настройки маскирования из БД")
        settings = {}

    try:
        security_rows = get_security_rule(enabled=None)
        db_patterns = build_patterns(security_rows)
        if db_patterns:
            patterns = db_patterns
    except Exception:
        logger.exception("Не удалось загрузить паттерны маскирования из БД")
        patterns = PATTERNS

    ner_settings = {}
    return settings, patterns, ner_settings

#Читаем адреса получателей уведомления
def _get_alert_emails() -> list[str]:
    raw = os.getenv("ALERT_EMAILS", "")
    return [e.strip() for e in raw.split(",") if e.strip()]

#Получаем id модели из бд
def _resolve_model_id(model_name: str) -> int | None:
    models = get_models(name=model_name, enabled=True)
    if not models:
        models = get_models(enabled=True)
    return models[0].id if models else None

async def _notify_blocked(scan_result: dict, request_id: int | None, user_id: str,) -> None:
    """
    Отправляет уведомления при блокировке: email (+ webhook, если появится URL) и Telegram.
    Существующий notify_scan_result сам сохраняет события в БД, поэтому
    _db_save_events для этого результата вызывать больше не нужно.
    """
    if not scan_result or scan_result.get("decision") != "BLOCK":
        return
    # 1. Email
    if request_id is not None:
        try:
            await notify_scan_result(
                scan_result=scan_result,
                request_id=request_id,
                user_id=user_id,
                email_recipients=_get_alert_emails() or None,
                webhook_urls=None,
            )
        except Exception:
            logger.exception("notify_scan_result упал")
    # 2. Telegram — независимо от БД и email
    bot_token, chat_id = get_telegram_config()
    if bot_token and chat_id:
        try:
            events = create_alert(scan_result, request_id or 1, user_id)
            if events:
                await dispatch_telegram_alerts(events, bot_token, chat_id)
        except Exception:
            logger.exception("dispatch_telegram_alerts упал")

async def _process_chat(
    user_id: str,
    model: str,
    prompt: str,
    filename: str | None = None,
    file_bytes: bytes | None = None,
) -> ChatResponse:
    total_start = perf_counter()
    security_ms = 0.0
    has_file = filename is not None and file_bytes is not None

    # 0. Подготовка БД: пользователь и модель
    model_id: int | None = None
    try:
        create_user(user_id, username=user_id)
        models = get_models(name=model, enabled=True)
        if models:
            model_id = models[0].id
    except Exception:
        logger.exception("Не удалось подготовить пользователя/модель в БД")

    # 1. Проверка prompt до маскировки
    sec_start = perf_counter()
    scan_req = scan_text(prompt, direction="request")
    security_ms += (perf_counter() - sec_start) * 1000

    if scan_req.get("blocked"):
        latency_ms = (perf_counter() - total_start) * 1000
        model_id = _resolve_model_id(model)
        request_id = _db_save_request(
            user_id=user_id,
            model_id=model_id,
            status="blocked",
            latency_ms=latency_ms,
            security_ms=security_ms,
            llm_ms=None,
            has_file=bool(filename),
        )
        await _notify_blocked(scan_req, request_id, user_id)
        return ChatResponse(
            answer="Запрос заблокирован системой безопасности",
            model=model,
            latency_ms=latency_ms,
            security_ms=security_ms,
            llm_ms=None,
            blocked=True,
        )

    # 2. Файл: валидация, извлечение текста, проверка до маскировки
    file_text: str | None = None
    elements = None
    if has_file:
        extension = Path(filename).suffix.lower()
        if extension not in SUPPORTED_EXTENSIONS:
            raise HTTPException(
                status_code=415,
                detail=f"Unsupported file format: {extension}",
            )

        if len(file_bytes) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File too large",
            )

        sec_start = perf_counter()
        try:
            file_text, elements = FileMasking.prepare_file(
                filename, file_bytes
            )
        except FileMaskingError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        security_ms += (perf_counter() - sec_start) * 1000

        if file_text is None:
            raise HTTPException(
                status_code=422,
                detail="File cannot be parsed",
            )

        sec_start = perf_counter()
        scan_file = scan_text(file_text, direction="request")
        security_ms += (perf_counter() - sec_start) * 1000

        if scan_file.get("blocked"):
            latency_ms = (perf_counter() - total_start) * 1000
            request_id = _db_save_request(
                user_id, model_id, "blocked",
                latency_ms, security_ms, None, has_file,
            )
            await _notify_blocked(scan_file, request_id, user_id)
            return ChatResponse(
                answer="Содержимое файла заблокировано системой безопасности",
                model=model,
                latency_ms=latency_ms,
                security_ms=security_ms,
                llm_ms=None,
                blocked=True,
            )

    # 3. Маскировка (единый контекст якорей)
    sec_start = perf_counter()
    settings, patterns, ner_settings = _get_masking_config()
    if file_text is not None:
        combined_raw, file_offset = FileMasking.combine_text(
            prompt, file_text
        )
        mask_res = masking(
            combined_raw,
            settings=settings,
            patterns=patterns,
            ner_settings=ner_settings,
        )
        prompt_entities, file_entities = FileMasking.split_entities(
            mask_res.masked_entities,
            len(prompt),
            file_offset,
        )
        combined_masked_text = mask_res.masked_text
        try:
            masked_bytes = FileMasking.create_file(
                filename,
                file_text,
                elements,
                file_entities,
            )
        except FileMaskingError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        mask_res = masking(
            prompt,
            settings=settings,
            patterns=patterns,
            ner_settings=ner_settings,
        )
        combined_masked_text = mask_res.masked_text
        masked_bytes = None
    mapping = mask_res.mapping
    masked_count = mask_res.masked_count
    security_ms += (perf_counter() - sec_start) * 1000
    # 4. Проверка итогового (замаскированного) запроса
    sec_start = perf_counter()
    scan_combined = scan_text(combined_masked_text, direction="request")
    security_ms += (perf_counter() - sec_start) * 1000

    if scan_combined.get("blocked"):
        latency_ms = (perf_counter() - total_start) * 1000
        request_id = _db_save_request(
            user_id, model_id, "blocked",
            latency_ms, security_ms, None, has_file,
        )
        _db_save_masking_event(request_id, masked_count)
        await _notify_blocked(scan_combined, request_id, user_id)
        return ChatResponse(
            answer="Запрос заблокирован системой безопасности",
            model=model,
            latency_ms=latency_ms,
            security_ms=security_ms,
            llm_ms=None,
            blocked=True,
        )

    # 5. Вызов LLM
    llm_start = perf_counter()
    try:
        answer = await call_llm(model, combined_masked_text)
    except LLMConfigError as exc:
        latency_ms = (perf_counter() - total_start) * 1000
        request_id = _db_save_request(
            user_id, model_id, "error",
            latency_ms, security_ms, None, has_file,
        )
        _db_save_events(scan_combined, request_id, user_id)
        _db_save_masking_event(request_id, masked_count)
        raise HTTPException(status_code=500, detail=str(exc))
    except LLMTimeout:
        latency_ms = (perf_counter() - total_start) * 1000
        request_id = _db_save_request(
            user_id, model_id, "error",
            latency_ms, security_ms, None, has_file,
        )
        _db_save_events(scan_combined, request_id, user_id)
        _db_save_masking_event(request_id, masked_count)
        raise HTTPException(status_code=504, detail="LLM timeout")
    except LLMUnavailable as exc:
        latency_ms = (perf_counter() - total_start) * 1000
        request_id = _db_save_request(
            user_id, model_id, "error",
            latency_ms, security_ms, None, has_file,
        )
        _db_save_events(scan_combined, request_id, user_id)
        _db_save_masking_event(request_id, masked_count)
        raise HTTPException(status_code=502, detail=str(exc))
    llm_ms = (perf_counter() - llm_start) * 1000

    # 6. Проверка ответа LLM до восстановления
    sec_start = perf_counter()
    try:
        scan_resp = scan_text(answer, direction="response")
    except Exception as exc:
        latency_ms = (perf_counter() - total_start) * 1000
        request_id = _db_save_request(
            user_id, model_id, "error",
            latency_ms, security_ms, llm_ms, has_file,
        )
        _db_save_events(scan_combined, request_id, user_id)
        _db_save_masking_event(request_id, masked_count)
        raise HTTPException(status_code=500, detail="Security check failed") from exc
    security_ms += (perf_counter() - sec_start) * 1000

    blocked = bool(scan_resp.get("blocked"))
    if blocked:
        answer = "Ответ заблокирован системой безопасности"
    else:
        # 7. Восстановление ПД в ответе
        sec_start = perf_counter()
        answer = restore_pii(answer, mapping)
        security_ms += (perf_counter() - sec_start) * 1000

    latency_ms = (perf_counter() - total_start) * 1000

    # 8. Сохранение запроса и событий
    status = "blocked" if blocked else "allowed"
    request_id = _db_save_request(
        user_id, model_id, status,
        latency_ms, security_ms, llm_ms, has_file,
    )
    _db_save_events(scan_combined, request_id, user_id)
    if blocked:
        await _notify_blocked(scan_resp, request_id, user_id)
    _db_save_masking_event(request_id, masked_count)

    return ChatResponse(
        answer=answer,
        model=model,
        latency_ms=latency_ms,
        security_ms=security_ms,
        llm_ms=llm_ms,
        blocked=blocked,
    )


@api_router.post("/v1/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    return await _process_chat(
        user_id=request.user_id,
        model=request.model,
        prompt=request.prompt,
    )


@api_router.post("/v1/chat/file", response_model=ChatResponse)
async def chat_with_file(
    user_id: str = Form(...),
    model: str = Form(...),
    prompt: str = Form(...),
    file: UploadFile = File(...),
) -> ChatResponse:
    if not user_id.strip():
        raise HTTPException(status_code=400, detail="user_id is empty")
    if not prompt.strip():
        raise HTTPException(status_code=400, detail="prompt is empty")
    if model not in ("gpt", "llama"):
        raise HTTPException(status_code=400, detail=f"unknown model: {model}")

    file_bytes = await file.read()
    if not file.filename:
        raise HTTPException(status_code=400, detail="filename is missing")

    return await _process_chat(
        user_id=user_id,
        model=model,
        prompt=prompt,
        filename=file.filename,
        file_bytes=file_bytes,
    )
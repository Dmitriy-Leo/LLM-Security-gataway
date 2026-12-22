from time import perf_counter
from pathlib import Path
import logging

from fastapi import APIRouter, HTTPException, UploadFile, File, Form

from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable, LLMConfigError
from security import scan_text, convert_db_rule
from masking import masking, build_patterns, build_settings
from file_parser import FileParser
from database import (
    get_users, get_models, get_security_rule, get_masking_settings,
    save_request, save_security_event,
)
from alerts import create_alert

api_router = APIRouter()
logger = logging.getLogger(__name__)
MAX_FILE_SIZE = 10 * 1024 * 1024
SUPPORTED_EXTENSIONS = {
    ".txt", ".csv", ".docx", ".xlsx", ".pdf",
    ".png", ".jpg", ".jpeg",
}


@api_router.get("/health")
async def health_check():
    return {"status": "ok"}


async def _process_chat(
    user_id: str,
    model: str,
    prompt: str,
    filename: str | None = None,
    file_bytes: bytes | None = None,
) -> ChatResponse:
    # Проверяем наличие пользователя и доступность модели.
    # Это проверка ID, а не аутентификация. Только локальный прототип.
    if not get_users(user_id=user_id):
        raise HTTPException(status_code=404, detail="Unknown user")
    models = get_models(name=model, provider="openrouter", enabled=None)
    if not models or not models[0].enabled:
        raise HTTPException(status_code=403, detail="Model is disabled")

    total_start = perf_counter()
    security_ms = 0.0
    llm_ms = None
    status = "error"
    scans = []
    masked_types = []
    has_file = filename is not None

    def checked(text, direction, rules):
        nonlocal security_ms
        start = perf_counter()
        try:
            result = scan_text(text, direction=direction, rules=rules)
            if result.get("error"):
                raise HTTPException(status_code=503, detail="Security check failed")
            scans.append(result)
            return result
        finally:
            security_ms += (perf_counter() - start) * 1000

    def respond(answer, blocked):
        nonlocal status
        status = "blocked" if blocked else "allowed"
        return ChatResponse(
            answer=answer,
            model=model,
            latency_ms=(perf_counter() - total_start) * 1000,
            security_ms=security_ms,
            llm_ms=llm_ms,
            blocked=blocked,
        )

    try:
        # Не используем запасные настройки при ошибке чтения БД.
        # Одно состояние правил используется на протяжении запроса.
        db_rules = get_security_rule(enabled=None)
        rules = []
        for rule in db_rules:
            if rule.enabled and rule.parameters.get("type") != "masking_regex":
                rules.append(convert_db_rule(rule))
        patterns = build_patterns(db_rules)
        settings = build_settings(get_masking_settings())

        if checked(prompt, "request", rules)["blocked"]:
            return respond("Запрос заблокирован системой безопасности", True)

        combined_raw = prompt
        if has_file:
            extension = Path(filename).suffix.lower()
            if extension not in SUPPORTED_EXTENSIONS:
                raise HTTPException(status_code=415, detail="Unsupported file format")
            if file_bytes is None or len(file_bytes) > MAX_FILE_SIZE:
                raise HTTPException(status_code=413, detail="File too large")

            start = perf_counter()
            try:
                file_text = FileParser.parse(filename, file_bytes)
            finally:
                security_ms += (perf_counter() - start) * 1000

            if not isinstance(file_text, str) or not file_text.strip():
                raise HTTPException(status_code=422, detail="File cannot be parsed")
            if checked(file_text, "request", rules)["blocked"]:
                return respond("Содержимое файла заблокировано системой безопасности", True)

            combined_raw = "Запрос пользователя:\n" + prompt + "\n\nСодержимое файла:\n" + file_text

        start = perf_counter()
        try:
            # Настройки применяются как к регулярным выражениям, так и к NER.
            mask_res = masking(
                combined_raw, settings=settings,
                patterns=patterns, ner_settings=settings,
            )
            for item in mask_res.masked_entities:
                masked_types.append(item.entity.entity_type)
        finally:
            security_ms += (perf_counter() - start) * 1000

        if checked(mask_res.masked_text, "request", rules)["blocked"]:
            return respond("Запрос заблокирован системой безопасности", True)

        start = perf_counter()
        try:
            answer = await call_llm(model, mask_res.masked_text)
        except LLMConfigError:
            raise HTTPException(status_code=500, detail="LLM configuration error")
        except LLMTimeout:
            raise HTTPException(status_code=504, detail="LLM timeout")
        except LLMUnavailable:
            raise HTTPException(status_code=502, detail="LLM unavailable")
        finally:
            llm_ms = (perf_counter() - start) * 1000

        if checked(answer, "response", rules)["blocked"]:
            return respond("Ответ заблокирован системой безопасности", True)

        # До появления авторизации не восстанавливаем исходные ПД.
        # В ответе остаются якоря маскирования.
        return respond(answer, False)

    except HTTPException:
        raise
    except Exception:
        # Не выводим текст запроса, данные исключения или содержимое файла.
        logger.error("Ошибка обработки запроса VEIL")
        raise HTTPException(status_code=503, detail="Gateway processing failed") from None
    finally:
        try:
            # Метаданные сохраняются один раз, включая заблокированные запросы и ошибки.
            request_id = save_request(
                user_id=user_id,
                model_id=models[0].id,
                status=status,
                latency_ms=(perf_counter() - total_start) * 1000,
                security_ms=security_ms,
                llm_ms=llm_ms,
                has_file=has_file,
            )
            seen = set()
            for scan in scans:
                events = create_alert(scan, request_id, user_id)
                if events is None:
                    raise ValueError("Invalid security event")
                for event in events:
                    # Одна угроза может обнаружиться на нескольких проверках запроса.
                    signature = (
                        event["event_type"], event["action"],
                        event["stage"], event["rule_id"],
                    )
                    if signature in seen:
                        continue
                    seen.add(signature)
                    save_security_event(
                        request_id=request_id,
                        event_type=event["event_type"],
                        action=event["action"],
                        stage=event["stage"],
                        rule_id=event["rule_id"],
                    )

            for event_type in masked_types:
                save_security_event(
                    request_id=request_id, event_type=event_type,
                    action="masked", stage="request",
                )
        except Exception:
            logger.error("Ошибка сохранения метаданных VEIL")
            raise HTTPException(status_code=503, detail="Audit storage unavailable") from None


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
    if not user_id.strip() or not prompt.strip():
        raise HTTPException(status_code=400, detail="Empty user_id or prompt")
    if model not in ("gpt", "llama"):
        raise HTTPException(status_code=400, detail="Unknown model")
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename")

    try:
        file_bytes = await file.read(MAX_FILE_SIZE + 1)
    finally:
        await file.close()

    return await _process_chat(
        user_id=user_id,
        model=model,
        prompt=prompt,
        filename=file.filename,
        file_bytes=file_bytes,
    )

from time import perf_counter
from pathlib import Path

from fastapi import APIRouter, HTTPException, UploadFile, File, Form

from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable, LLMConfigError
from security import scan_text
from masking import masking, restore_pii, PATTERNS
from file_masking import FileMasking, FileMaskingError

api_router = APIRouter()

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB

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
    total_start = perf_counter()
    security_ms = 0.0

    # 1. Проверка prompt до маскировки
    sec_start = perf_counter()
    scan_req = scan_text(prompt, direction="request")
    security_ms += (perf_counter() - sec_start) * 1000

    if scan_req.get("blocked"):
        latency_ms = (perf_counter() - total_start) * 1000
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
    if filename is not None and file_bytes is not None:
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
    if file_text is not None and elements is not None:
        combined_raw, file_offset = FileMasking.combine_text(
            prompt, file_text
        )
        mask_res = masking(
            combined_raw,
            settings={},
            patterns=PATTERNS,
            ner_settings={},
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
            settings={},
            patterns=PATTERNS,
            ner_settings={},
        )
        combined_masked_text = mask_res.masked_text
        masked_bytes = None
    mapping = mask_res.mapping
    security_ms += (perf_counter() - sec_start) * 1000

    # 4. Проверка итогового (замаскированного) запроса
    sec_start = perf_counter()
    scan_combined = scan_text(combined_masked_text, direction="request")
    security_ms += (perf_counter() - sec_start) * 1000

    if scan_combined.get("blocked"):
        latency_ms = (perf_counter() - total_start) * 1000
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
        raise HTTPException(status_code=500, detail=str(exc))
    except LLMTimeout:
        raise HTTPException(status_code=504, detail="LLM timeout")
    except LLMUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    llm_ms = (perf_counter() - llm_start) * 1000

    # 6. Проверка ответа LLM до восстановления
    sec_start = perf_counter()
    try:
        scan_resp = scan_text(answer, direction="response")
    except Exception as exc:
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
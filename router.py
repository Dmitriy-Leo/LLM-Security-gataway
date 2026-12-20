from fastapi import APIRouter, HTTPException
from time import perf_counter

from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable, LLMConfigError
from security import scan_text
from masking import masking, restore_pii, PATTERNS

api_router = APIRouter()

@api_router.get("/health")
async def health_check():
    return {"status": "ok"}

@api_router.post("/v1/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    total_start = perf_counter()
    security_ms = 0.0

    #Проверка перед вызовом ллм
    sec_start = perf_counter()
    scan_req = scan_text(request.prompt, direction="request")
    security_ms += (perf_counter() - sec_start) * 1000

    if scan_req.get("blocked"):
        latency_ms = (perf_counter() - total_start) * 1000
        return ChatResponse(
            answer="Запрос заблокирован системой безопасности",
            model=request.model,
            latency_ms=latency_ms,
            security_ms=security_ms,
            llm_ms=None,
            blocked=True,
        )
    sec_start = perf_counter()
    mask_res = masking(
        request.prompt,
        settings={},
        patterns=PATTERNS,
        ner_settings={},
    )

    masked_prompt = mask_res.masked_text
    mapping = mask_res.mapping
    security_ms += (perf_counter() - sec_start) * 1000


    llm_start = perf_counter()
    try:
        answer = await call_llm(request.model, masked_prompt)
    except LLMConfigError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    except LLMTimeout:
        raise HTTPException(status_code=504, detail="LLM timeout")
    except LLMUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    llm_ms = (perf_counter() - llm_start) * 1000

    sec_start = perf_counter()
    answer = restore_pii(answer, mapping)
    security_ms += (perf_counter() - sec_start) * 1000

#Проверка возврата от ллм
    sec_start = perf_counter()
    try:
        scan_resp = scan_text(answer, direction="response")
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Security check failed") from exc
    security_ms += (perf_counter() - sec_start) * 1000

    blocked = bool(scan_resp.get("blocked"))
    if blocked:
        answer = "Ответ заблокирован системой безопасности"

    latency_ms = (perf_counter() - total_start) * 1000
    return ChatResponse(
        answer=answer,
        model=request.model,
        latency_ms=latency_ms,
        security_ms=security_ms,
        llm_ms=llm_ms,
        blocked=blocked,
    )
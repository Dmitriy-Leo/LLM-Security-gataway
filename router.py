from fastapi import APIRouter, HTTPException
from time import perf_counter

from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable
from security import scan_text
from masking import masking, restore_pii, PATTERNS

api_router = APIRouter()

@api_router.get("/health")
async def health_check():
    return {"status": "ok"}

@api_router.post("/v1/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    start = perf_counter()

    #Проверка перед вызовом ллм
    scan_req = scan_text(request.prompt, direction="request")

    if scan_req.get("blocked"):
        latency_ms = (perf_counter() - start) * 1000
        return ChatResponse(
            answer="Запрос заблокирован системой безопасности",
            model=request.model,
            latency_ms=latency_ms,
            blocked=True,
        )

    try:
        mask_res = masking(
            request.prompt,
            settings={},
            patterns=PATTERNS,
            ner_settings={},
        )

        masked_prompt = mask_res.masked_text
        mapping = mask_res.mapping

        answer = await call_llm(request.model, masked_prompt)

        answer = restore_pii(answer, mapping)

    except LLMTimeout:
        raise HTTPException(status_code=504, detail="LLM timeout")
    except LLMUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    latency_ms = (perf_counter() - start) * 1000
    return ChatResponse(
        answer=answer,
        model=request.model,
        latency_ms=latency_ms,
        blocked=False,
    )
from fastapi import APIRouter, HTTPException
from time import perf_counter

from schemas import ChatRequest, ChatResponse
from llm import call_llm, LLMTimeout, LLMUnavailable

api_router = APIRouter()

@api_router.get("/health")
async def health_check():
    return {"status": "ok"}

@api_router.post("/v1/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    start = perf_counter()
    try:
        answer = await call_llm(request.model, request.prompt)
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
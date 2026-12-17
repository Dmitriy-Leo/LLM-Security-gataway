from fastapi import APIRouter

from time import perf_counter

from schemas import ChatRequest, ChatResponse
api_router = APIRouter()

@api_router.get("/health")
async def health_check():
    return {"status": "ok"}

@api_router.post("/v1/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    start = perf_counter()
    answer = "stub"
    model = request.model
    latency_ms = (perf_counter() - start) * 1000
    return ChatResponse(
        answer=answer,
        model=model,
        latency_ms=latency_ms,
        blocked=False,
    )
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ChatRequest(BaseModel):
    user_id: str = Field(min_length=1)
    model: Literal["gpt", "llama"]
    prompt: str = Field(min_length=1)
    file_id: str | None = None

    model_config = ConfigDict(extra="forbid")

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("prompt must not be blank")
        return stripped


class ChatResponse(BaseModel):
    answer: str
    model: str
    latency_ms: float
    security_ms: float = 0.0
    llm_ms: float | None = None
    blocked: bool

    model_config = ConfigDict(extra="forbid")
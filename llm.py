import os
import httpx

from dotenv import load_dotenv
load_dotenv()
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

MODEL_MAP = {
    "gpt": "openrouter/free",# google/gemma-4-26b-a4b-it:free
    "llama": "openrouter/free",  # позже заменишь на конкретную бесплатную Llama ПОСЛЕ РФЙ ЛЛМ
    # async def call_llm(model: str, prompt: str) -> str:
    #     if model == "gpt":
    #         return await _call_openrouter(prompt)
    #     if model == "llama":
    #         return await _call_gigachat(prompt)
    #     raise LLMUnavailable(f"unknown model: {model}")#
}


class LLMError(Exception):
    """Базовая ошибка вызова LLM."""


class LLMTimeout(LLMError):
    pass


class LLMUnavailable(LLMError):
    pass
class LLMConfigError(LLMUnavailable):
    """Ошибка конфигурации LLM (нет ключа или пустой env)."""


async def _call_openai_compatible(url: str, api_key: str, provider_model: str, prompt: str) -> str:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": provider_model,
        "messages": [{"role": "user", "content": prompt}],
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        raise LLMTimeout("LLM request timed out") from exc
    except httpx.RequestError as exc:
        raise LLMUnavailable("LLM is unreachable") from exc

    if response.status_code >= 400:
        raise LLMUnavailable(
            f"LLM returned {response.status_code}: {response.text[:300]}"
        )

    data = response.json()
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as exc:
        raise LLMUnavailable("unexpected LLM response shape") from exc


async def call_llm(model: str, prompt: str) -> str:
    api_key = os.getenv("OPENROUTER_API_KEY")

    if not api_key:
        raise LLMConfigError("OPENROUTER_API_KEY is not set")

    provider_model = MODEL_MAP.get(model)
    if not provider_model:
        raise LLMUnavailable(f"unknown model: {model}")

    return await _call_openai_compatible(
        OPENROUTER_URL, api_key, provider_model, prompt
    )
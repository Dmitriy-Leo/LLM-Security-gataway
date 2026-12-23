import os
import time
import uuid
import httpx

from dotenv import load_dotenv
load_dotenv()
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

GIGACHAT_OAUTH_URL = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
GIGACHAT_CHAT_URL = "https://api.giga.chat/v1/chat/completions"

MODEL_MAP = {
    "gpt": "openrouter/free",
}

_gigachat_token_cache: dict = {}


class LLMError(Exception):
    """Базовая ошибка вызова LLM."""


class LLMTimeout(LLMError):
    pass


class LLMUnavailable(LLMError):
    pass
class LLMConfigError(LLMUnavailable):
    """Ошибка конфигурации LLM (нет ключа или пустой env)."""

async def _get_gigachat_token() -> str:
    """Получить access_token GigaChat (кэшируется до истечения)."""
    now = time.time()
    cached = _gigachat_token_cache.get("token")
    expires_at = _gigachat_token_cache.get("expires_at", 0)

    if cached and now < expires_at - 60:
        return cached

    auth_key = os.getenv("GIGACHAT_AUTH_KEY")
    if not auth_key:
        raise LLMConfigError("GIGACHAT_AUTH_KEY is not set")

    headers = {
        "Authorization": f"Basic {auth_key}",
        "RqUID": str(uuid.uuid4()),
        "Accept": "application/json",
    }

    try:
        async with httpx.AsyncClient(timeout=30.0, verify=False) as client:
            response = await client.post(
                GIGACHAT_OAUTH_URL,
                headers=headers,
                data={"scope": "GIGACHAT_API_PERS"},
            )
    except httpx.TimeoutException as exc:
        raise LLMTimeout("GigaChat OAuth timed out") from exc
    except httpx.RequestError as exc:
        raise LLMUnavailable("GigaChat OAuth unreachable") from exc

    if response.status_code >= 400:
        raise LLMUnavailable(
            f"GigaChat OAuth returned {response.status_code}: {response.text[:200]}"
        )

    payload = response.json()
    token = payload.get("access_token")
    expires_at_ms = payload.get("expires_at")
    if not token:
        raise LLMUnavailable("GigaChat OAuth response has no access_token")

    _gigachat_token_cache["token"] = token
    _gigachat_token_cache["expires_at"] = (
        expires_at_ms / 1000.0 if expires_at_ms else now + 1800
    )
    return token


async def _call_gigachat(prompt: str, model: str = "GigaChat-2") -> str:
    """Вызвать GigaChat chat/completions."""
    token = await _get_gigachat_token()

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }

    try:
        async with httpx.AsyncClient(timeout=30.0, verify=False) as client:
            response = await client.post(
                GIGACHAT_CHAT_URL, headers=headers, json=payload
            )
    except httpx.TimeoutException as exc:
        raise LLMTimeout("GigaChat request timed out") from exc
    except httpx.RequestError as exc:
        raise LLMUnavailable("GigaChat is unreachable") from exc

    if response.status_code >= 400:
        raise LLMUnavailable(
            f"GigaChat returned {response.status_code}: {response.text[:300]}"
        )

    data = response.json()
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as exc:
        raise LLMUnavailable("unexpected GigaChat response shape") from exc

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
    if model == "gpt":
        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            raise LLMConfigError("OPENROUTER_API_KEY is not set")
        return await _call_openai_compatible(
            OPENROUTER_URL, api_key, MODEL_MAP["gpt"], prompt
        )

    if model == "llama":
        return await _call_gigachat(prompt, model="GigaChat-2")

    raise LLMUnavailable(f"unknown model: {model}")
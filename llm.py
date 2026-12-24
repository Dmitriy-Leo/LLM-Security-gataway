import os
import time
import uuid
import httpx

from dotenv import load_dotenv
load_dotenv()

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"

GIGACHAT_OAUTH_URL = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
GIGACHAT_CHAT_URL = "https://api.giga.chat/v1/chat/completions"
GIGACHAT_FILES_URL = "https://api.giga.chat/v1/files"

_gigachat_token_cache: dict[str, dict] = {}


class LLMError(Exception):
    """Базовая ошибка вызова LLM."""


class LLMTimeout(LLMError):
    pass


class LLMUnavailable(LLMError):
    pass


class LLMConfigError(LLMUnavailable):
    """Ошибка конфигурации LLM (нет ключа или пустой env)."""


async def _get_gigachat_token(auth_key: str) -> str:
    """Получить access_token GigaChat по пользовательскому Authorization Key (кэш по ключу)."""
    now = time.time()
    cached = _gigachat_token_cache.get(auth_key)
    if cached and now < cached["expires_at"] - 60:
        return cached["token"]

    if not auth_key:
        raise LLMConfigError("GIGACHAT auth key is empty")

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
        try:
            error_code = response.json().get("code")
            print("GigaChat OAuth error code:", error_code)
        except (ValueError, AttributeError):
            pass

        raise LLMUnavailable(
            f"GigaChat OAuth returned {response.status_code}"
        )

    payload = response.json()
    token = payload.get("access_token")
    expires_at_ms = payload.get("expires_at")
    if not token:
        raise LLMUnavailable("GigaChat OAuth response has no access_token")

    _gigachat_token_cache[auth_key] = {
        "token": token,
        "expires_at": expires_at_ms / 1000.0 if expires_at_ms else now + 1800,
    }
    return token


async def _upload_gigachat_file(file_bytes: bytes, filename: str, auth_key: str) -> str:
    """Загрузить файл в хранилище GigaChat, вернуть file_id."""
    token = await _get_gigachat_token(auth_key)

    headers = {"Authorization": f"Bearer {token}"}
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        files = {"file": ("image.png", file_bytes, "image/png")}
    else:
        files = {"file": (filename, file_bytes, "application/octet-stream")}
    data = {"purpose": "general"}

    try:
        async with httpx.AsyncClient(timeout=60.0, verify=False) as client:
            response = await client.post(
                GIGACHAT_FILES_URL,
                headers=headers,
                files=files,
                data=data,
            )
    except httpx.TimeoutException as exc:
        raise LLMTimeout("GigaChat file upload timed out") from exc
    except httpx.RequestError as exc:
        raise LLMUnavailable("GigaChat file upload unreachable") from exc

    if response.status_code >= 400:
        print("GigaChat file upload error:", response.text)

        raise LLMUnavailable(
            f"GigaChat file upload returned {response.status_code}"
        )

    payload = response.json()
    file_id = payload.get("id")
    if not file_id:
        raise LLMUnavailable("GigaChat file upload has no id")
    return file_id



async def _call_gigachat(
    prompt: str,
    model: str,
    auth_key: str,
    file_id: str | None = None,
) -> str:
    """Вызвать GigaChat chat/completions; при file_id — прикрепить файл."""
    token = await _get_gigachat_token(auth_key)

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    message = {"role": "user", "content": prompt}
    if file_id:
        message["attachments"] = [file_id]
    payload = {
        "model": model,
        "messages": [message],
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
        raise LLMUnavailable(f"GigaChat returned {response.status_code}")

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
        raise LLMUnavailable(f"LLM returned {response.status_code}")

    data = response.json()
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as exc:
        raise LLMUnavailable("unexpected LLM response shape") from exc


async def call_llm(
    provider: str,
    provider_model: str,
    api_key: str,
    prompt: str,
    file_bytes: bytes | None = None,
    filename: str | None = None,
) -> str:
    if provider == "openrouter":
        if not api_key:
            raise LLMConfigError("api_key is empty")
        return await _call_openai_compatible(
            OPENROUTER_URL, api_key, provider_model, prompt
        )

    if provider == "gigachat":
        if not api_key:
            raise LLMConfigError("GIGACHAT auth key is empty")

        return await _call_gigachat(
            prompt,
            provider_model,
            api_key
        )

    raise LLMUnavailable(f"unsupported provider: {provider}")
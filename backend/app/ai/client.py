from __future__ import annotations

import json
from typing import TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from app.core.config import get_settings

T = TypeVar("T", bound=BaseModel)


class AIClientError(RuntimeError):
    """Raised when a configured external AI provider fails or returns invalid structured output."""


async def call_structured_llm(
    system_prompt: str,
    user_payload: str,
    response_schema: type[T],
) -> tuple[T, str]:
    """Call configured Gemini or OpenAI-compatible API and strictly validate structured JSON output."""
    settings = get_settings()
    if not settings.is_ai_configured:
        raise AIClientError("No external AI API provider is configured.")

    timeout = float(settings.ai_timeout_seconds)

    if settings.ai_provider == "gemini":
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{settings.gemini_model}:generateContent?key={settings.gemini_api_key.strip()}"
        )
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        try:
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
                resp = await client.post(endpoint, json=body)
                if resp.status_code != 200:
                    raise AIClientError(f"Gemini API returned HTTP {resp.status_code}")
                data = resp.json()
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
            )
            parsed = json.loads(text)
            return response_schema.model_validate(parsed), f"gemini:{settings.gemini_model}"
        except (httpx.HTTPError, KeyError, IndexError, json.JSONDecodeError, ValidationError) as exc:
            raise AIClientError(f"Gemini structured output error: {type(exc).__name__}") from exc

    # OpenAI or OpenAI-compatible
    base_url = (
        settings.ai_api_base_url.strip().rstrip("/")
        if settings.ai_provider == "openai_compatible"
        else "https://api.openai.com/v1"
    )
    endpoint = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.openai_api_key.strip()}",
        "Content-Type": "application/json",
    }
    body = {
        "model": settings.openai_model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_payload},
        ],
    }
    try:
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
            resp = await client.post(endpoint, headers=headers, json=body)
            if resp.status_code != 200:
                raise AIClientError(f"OpenAI-compatible API returned HTTP {resp.status_code}")
            data = resp.json()
        text = data["choices"][0]["message"]["content"]
        parsed = json.loads(text)
        return response_schema.model_validate(parsed), f"{settings.ai_provider}:{settings.openai_model}"
    except (httpx.HTTPError, KeyError, IndexError, json.JSONDecodeError, ValidationError) as exc:
        raise AIClientError(f"AI structured output error: {type(exc).__name__}") from exc

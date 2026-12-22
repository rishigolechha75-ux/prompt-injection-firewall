"""Upstream LLM forwarding adapters for /api/proxy/chat/completions.

Supports:
- ``openai`` / any OpenAI-compatible endpoint (Groq, Together, vLLM, LM Studio, Ollama ``/v1``)
- ``anthropic`` (Messages API ``/v1/messages``)
- ``ollama`` (native ``/api/chat``)

Configuration via environment variables (no secrets are ever persisted or logged):
- ``PROMPTFW_UPSTREAM_PROVIDER``: ``openai`` | ``anthropic`` | ``ollama``
- ``PROMPTFW_UPSTREAM_BASE_URL``: e.g. ``https://api.openai.com`` or ``http://127.0.0.1:11434``
- ``PROMPTFW_UPSTREAM_API_KEY``: bearer / x-api-key credential
- ``PROMPTFW_UPSTREAM_MODEL``: default model override
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass
class UpstreamConfig:
    provider: str
    base_url: str
    api_key: str
    model: str
    timeout_s: float = 30.0

    @classmethod
    def from_env(cls) -> UpstreamConfig:
        """Only the operator chooses where requests go. If callers could, they could have the API key
        sent to a server of their own."""
        provider = os.environ.get("PROMPTFW_UPSTREAM_PROVIDER", "openai").strip().lower()
        default_urls = {
            "openai": "https://api.openai.com",
            "anthropic": "https://api.anthropic.com",
            "ollama": "http://127.0.0.1:11434",
        }
        base_url = (os.environ.get("PROMPTFW_UPSTREAM_BASE_URL") or default_urls.get(provider, "https://api.openai.com")).rstrip("/")
        api_key = os.environ.get("PROMPTFW_UPSTREAM_API_KEY", "").strip()
        model = os.environ.get("PROMPTFW_UPSTREAM_MODEL", "").strip()
        return cls(provider=provider, base_url=base_url, api_key=api_key, model=model)

    def public_status(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "has_api_key": bool(self.api_key),
            "default_model": self.model or None,
            "configured": bool(self.api_key) or self.provider == "ollama" or bool(os.environ.get("PROMPTFW_UPSTREAM_BASE_URL")),
        }


class UpstreamError(RuntimeError):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


def _post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")[:500]
        raise UpstreamError(f"Upstream returned HTTP {exc.code}: {detail}", status_code=exc.code) from exc
    except urllib.error.URLError as exc:
        raise UpstreamError(f"Failed to reach upstream ({url}): {exc.reason}", status_code=502) from exc


def forward_chat(
    messages: list[dict[str, Any]],
    model: str,
    config: UpstreamConfig,
    tools: list[dict[str, Any]] | None = None,
    temperature: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Forward sanitized messages to the configured upstream LLM.

    Returns ``(assistant_text, normalized_openai_response)``.
    """
    eff_model = config.model or model

    if config.provider == "anthropic":
        if not config.api_key:
            raise UpstreamError("PROMPTFW_UPSTREAM_API_KEY is required for Anthropic forwarding.", status_code=400)
        system_parts = [m["content"] for m in messages if m["role"] == "system" and m.get("content")]
        conv = [
            {"role": "assistant" if m["role"] == "assistant" else "user", "content": m["content"]}
            for m in messages
            if m["role"] != "system"
        ]
        body: dict[str, Any] = {
            "model": eff_model or "claude-haiku-5-5",
            "max_tokens": 1024,
            "messages": conv,
        }
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        if temperature is not None:
            body["temperature"] = temperature
        raw = _post_json(
            f"{config.base_url}/v1/messages",
            headers={"x-api-key": config.api_key, "anthropic-version": "2023-06-01"},
            body=body,
            timeout=config.timeout_s,
        )
        blocks = raw.get("content") or []
        text = "\n".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        normalized = {
            "id": raw.get("id", "chatcmpl-promptfw-anthropic"),
            "object": "chat.completion",
            "model": raw.get("model", eff_model),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": raw.get("stop_reason", "stop")}],
        }
        return text, normalized

    if config.provider == "ollama":
        body = {
            "model": eff_model or "llama3.2",
            "messages": messages,
            "stream": False,
        }
        raw = _post_json(
            f"{config.base_url}/api/chat",
            headers={},
            body=body,
            timeout=config.timeout_s,
        )
        text = str((raw.get("message") or {}).get("content", ""))
        normalized = {
            "id": "chatcmpl-promptfw-ollama",
            "object": "chat.completion",
            "model": raw.get("model", eff_model),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        }
        return text, normalized

    # Default: OpenAI-compatible /v1/chat/completions
    headers: dict[str, str] = {}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    elif config.base_url == "https://api.openai.com":
        raise UpstreamError("PROMPTFW_UPSTREAM_API_KEY is not set for OpenAI forwarding (or use dry_run=true).", status_code=400)

    body = {"model": eff_model or "gpt-4o-mini", "messages": messages}
    if tools:
        body["tools"] = tools
    if temperature is not None:
        body["temperature"] = temperature

    endpoint = config.base_url if config.base_url.endswith("/chat/completions") else (
        f"{config.base_url}/chat/completions" if config.base_url.endswith("/v1") else f"{config.base_url}/v1/chat/completions"
    )
    raw = _post_json(endpoint, headers=headers, body=body, timeout=config.timeout_s)
    choices = raw.get("choices") or []
    first_msg = (choices[0].get("message") or {}) if choices else {}
    text = str(first_msg.get("content") or "")
    return text, raw

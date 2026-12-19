"""Step 6.1: one small LLM client with a config switch (Anthropic API or local Ollama).

Settings come from environment variables or backend/.env (never commit .env):
  LLM_PROVIDER=anthropic | ollama        (default: anthropic)
  ANTHROPIC_API_KEY=...                  (only for anthropic)
  LLM_MODEL=...                          (default depends on provider)
  OLLAMA_URL=http://localhost:11434      (only for ollama)
"""
import os
from pathlib import Path

import httpx

DEFAULT_MODELS = {"anthropic": "claude-sonnet-5-5", "ollama": "llama3.1"}


class LLMError(Exception):
    pass


def load_env(path: Path | None = None) -> None:
    """Read KEY=VALUE lines from backend/.env into os.environ (existing variables win)."""
    path = path or Path(__file__).resolve().parents[2] / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def get_settings() -> dict:
    load_env()
    provider = os.environ.get("LLM_PROVIDER", "anthropic").lower()
    if provider not in DEFAULT_MODELS:
        raise LLMError(f"Unknown LLM_PROVIDER '{provider}' (use 'anthropic' or 'ollama')")
    return {
        "provider": provider,
        "model": os.environ.get("LLM_MODEL") or DEFAULT_MODELS[provider],
        "api_key": os.environ.get("ANTHROPIC_API_KEY", ""),
        "ollama_url": os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/"),
    }


def _post(url: str, headers: dict, payload: dict) -> dict:
    try:
        r = httpx.post(url, headers=headers, json=payload, timeout=120)
    except httpx.HTTPError as e:
        raise LLMError(f"Could not reach the LLM: {e}") from e
    if r.status_code != 200:
        raise LLMError(f"LLM returned HTTP {r.status_code}")  # body not shown: it may echo code
    return r.json()


def complete(system: str, user: str, max_tokens: int = 1500) -> str:
    """Send one prompt and return the text reply. Raises LLMError on any failure."""
    s = get_settings()
    if s["provider"] == "anthropic":
        if not s["api_key"]:
            raise LLMError("ANTHROPIC_API_KEY is not set (put it in backend/.env)")
        data = _post(
            "https://api.anthropic.com/v1/messages",
            {"x-api-key": s["api_key"], "anthropic-version": "2023-06-01"},
            {"model": s["model"], "max_tokens": max_tokens, "system": system,
             "messages": [{"role": "user", "content": user}]},
        )
        try:
            return "".join(b["text"] for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError) as e:
            raise LLMError("Unexpected reply format from the API") from e
    data = _post(
        f"{s['ollama_url']}/api/chat", {},
        {"model": s["model"], "stream": False,
         "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
    )
    try:
        return data["message"]["content"]
    except (KeyError, TypeError) as e:
        raise LLMError("Unexpected reply format from Ollama") from e
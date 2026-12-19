import pytest

from app.services import llm_client
from app.services.llm_client import LLMError, complete


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.setattr(llm_client, "load_env", lambda path=None: None)
    for k in ("LLM_PROVIDER", "LLM_MODEL", "ANTHROPIC_API_KEY", "OLLAMA_URL"):
        monkeypatch.delenv(k, raising=False)


def test_anthropic_without_key_fails(monkeypatch):
    with pytest.raises(LLMError, match="ANTHROPIC_API_KEY"):
        complete("sys", "hi")


def test_anthropic_reply_is_parsed(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    seen = {}

    def fake(url, headers, payload):
        seen.update(url=url, headers=headers, payload=payload)
        return {"content": [{"type": "text", "text": "hello"}]}

    monkeypatch.setattr(llm_client, "_post", fake)
    assert complete("sys", "hi") == "hello"
    assert seen["headers"]["x-api-key"] == "k"
    assert seen["payload"]["system"] == "sys"


def test_ollama_reply_is_parsed(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm_client, "_post", lambda u, h, p: {"message": {"content": "local"}})
    assert complete("sys", "hi") == "local"


def test_unknown_provider_fails(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "foo")
    with pytest.raises(LLMError, match="Unknown"):
        complete("sys", "hi")


def test_bad_reply_format_fails(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(llm_client, "_post", lambda u, h, p: {"oops": 1})
    with pytest.raises(LLMError):
        complete("sys", "hi")
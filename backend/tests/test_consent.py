import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.services import llm_client
from app.services.consent import require_consent


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.setattr(llm_client, "load_env", lambda path=None: None)
    for k in ("LLM_PROVIDER", "LLM_MODEL", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)


def test_no_consent_is_refused():
    for value in (False, None, "yes"):
        with pytest.raises(HTTPException) as e:
            require_consent(value)
        assert e.value.status_code == 403


def test_consent_is_accepted():
    require_consent(True)


def test_info_for_api_provider(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    info = TestClient(app).get("/llm/info").json()
    assert info["provider"] == "anthropic"
    assert info["sends_code_off_device"] is True
    assert info["configured"] is True
    assert "k" not in info.values()  # the key itself is never returned


def test_info_for_local_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    info = TestClient(app).get("/llm/info").json()
    assert info["sends_code_off_device"] is False
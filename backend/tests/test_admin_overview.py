import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import app
from app.models import FindingRecord, Project, Scan
from app.services import auth as svc
from app.services import system_status

pytestmark = pytest.mark.real_auth
PASSWORD = "correct horse battery"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_SECRET", "test-secret")
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    svc.limiter.reset()
    db = Session()
    users = {n: svc.create_user(db, n, PASSWORD, role=r) for n, r in (("boss", "admin"), ("alice", "user"), ("bob", "user"))}
    yield TestClient(app), db, users
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def test_only_administrators_can_use_these_routes(env):
    c, db, u = env
    for url in ("/admin/overview", "/admin/system"):
        assert c.get(url, headers=as_user(u["alice"])).status_code == 403, url
        assert c.get(url).status_code == 401, url


def test_overview_shows_everyones_projects_and_scans_with_owners(env):
    c, db, u = env
    pa = Project(name="alice-app", original_filename="a.zip", storage_path="/secret/server/path", owner_id=u["alice"].id)
    pb = Project(name="bob-app", original_filename="b.zip", storage_path="/secret/server/path2", owner_id=u["bob"].id)
    old = Project(name="legacy", original_filename="l.zip", owner_id=None)
    db.add_all([pa, pb, old])
    db.commit()
    scan = Scan(project_id=pa.id, status="completed")
    db.add(scan)
    db.commit()
    db.add(FindingRecord(scan_id=scan.id, finding_uid="f1", title="t", category="security", severity="high",
                         confidence="likely", file="a.py", line_start=1, line_end=1, detection_method="x"))
    db.commit()

    r = c.get("/admin/overview", headers=as_user(u["boss"]))
    assert r.status_code == 200
    data = r.json()
    owners = {p["name"]: p["owner"] for p in data["projects"]}
    assert owners == {"alice-app": "alice", "bob-app": "bob", "legacy": "(none)"}
    assert data["totals"] == {"users": 3, "projects": 3, "scans": 1}
    assert data["recent_scans"][0]["owner"] == "alice" and data["recent_scans"][0]["finding_count"] == 1
    assert {p["name"]: p["scan_count"] for p in data["projects"]}["alice-app"] == 1
    assert "/secret/server" not in r.text and "storage_path" not in r.text and "scrypt" not in r.text


def test_system_status_for_ollama_hides_nothing_secret_and_reports_state(env, monkeypatch):
    c, db, u = env
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LLM_MODEL", "llama3.1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-never-appear")
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    monkeypatch.setattr(system_status, "ollama_status", lambda url, model: {"reachable": True, "model_present": True})
    monkeypatch.setattr(system_status, "docker_status", lambda: {"installed": False, "running": False})
    r = c.get("/admin/system", headers=as_user(u["boss"]))
    assert r.status_code == 200
    body = r.json()
    assert body["llm"]["provider"] == "ollama" and body["llm"]["model"] == "llama3.1" and body["llm"]["ready"] is True
    assert body["runner"] == {"mode": "local", "docker": {"installed": False, "running": False}}
    assert "sk-should-never-appear" not in r.text


def test_system_status_for_the_api_provider_reports_only_whether_a_key_is_set(env, monkeypatch):
    c, db, u = env
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-never-appear")
    monkeypatch.setattr(system_status, "docker_status", lambda: {"installed": True, "running": True})
    r = c.get("/admin/system", headers=as_user(u["boss"]))
    assert r.json()["llm"]["api_key_set"] is True and r.json()["llm"]["ready"] is True
    assert "sk-should-never-appear" not in r.text


def test_unreachable_ollama_is_reported_not_raised(monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("refused")
    monkeypatch.setattr(system_status.httpx, "get", boom)
    assert system_status.ollama_status("http://localhost:11434", "llama3.1") == {
        "reachable": False, "model_present": False, "error": "ConnectError"}


def test_ollama_model_name_matching(monkeypatch):
    class Reply:
        def raise_for_status(self): pass
        def json(self): return {"models": [{"name": "llama3.1:latest"}]}
    monkeypatch.setattr(system_status.httpx, "get", lambda *a, **k: Reply())
    assert system_status.ollama_status("u", "llama3.1")["model_present"] is True
    assert system_status.ollama_status("u", "mistral")["model_present"] is False


def test_docker_status(monkeypatch):
    monkeypatch.setattr(system_status.shutil, "which", lambda name: None)
    assert system_status.docker_status() == {"installed": False, "running": False}
    monkeypatch.setattr(system_status.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(system_status.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0))
    assert system_status.docker_status() == {"installed": True, "running": True}
    monkeypatch.setattr(system_status.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1))
    assert system_status.docker_status()["running"] is False
    
import io
import types
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

import app.api.explain as explain_api
import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app
from app.models import ActivityLog
from app.services import auth as svc
from app.services.fixer import FixProposal

pytestmark = pytest.mark.real_auth

PASSWORD = "correct horse battery"
VULN = (
    "import sqlite3\n\n\ndef find(conn, name):\n    cur = conn.cursor()\n"
    "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
    "    return cur.fetchall()\n"
)
GOOD = {
    "line_start": 6, "line_end": 6, "explanation": "parameterised query",
    "replacement_code": '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))',
}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_SECRET", "test-secret")
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    monkeypatch.setattr(upload_mod, "STORAGE_DIR", tmp_path / "storage" / "projects")
    # the AI is faked: no network, no model
    monkeypatch.setattr(explain_api, "explain_finding", lambda f, c: types.SimpleNamespace(model_dump=lambda: {}))
    monkeypatch.setattr(explain_api, "propose_fix", lambda f, c: FixProposal(**GOOD))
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
    users = {n: svc.create_user(db, n, PASSWORD, role=r) for n, r in (("boss", "admin"), ("alice", "user"))}
    yield TestClient(app), db, users
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def log(db):
    db.expire_all()
    return db.execute(select(ActivityLog.username, ActivityLog.action).order_by(ActivityLog.id)).all()


def test_a_whole_session_leaves_the_right_trail(env):
    c, db, u = env
    h = as_user(u["alice"])
    assert c.post("/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 200
    pid = c.post("/projects/upload", files={"file": ("p.zip", zip_bytes({"app.py": VULN}), "application/zip")},
                 headers=h).json()["project_id"]
    evil = c.post("/projects/upload", files={"file": ("e.zip", zip_bytes({"../evil.py": "x"}), "application/zip")},
                  headers=h)
    assert evil.status_code == 400
    sid = c.post(f"/projects/{pid}/scan", headers=h).json()["scan_id"]
    uid = next(f["id"] for f in c.get(f"/scans/{sid}/findings", headers=h).json()["findings"]
               if "sql" in f["title"].lower())
    assert c.post(f"/scans/{sid}/findings/{uid}/explain", json={"consent": True}, headers=h).status_code == 200
    assert c.post(f"/scans/{sid}/findings/{uid}/fix", json={"consent": True}, headers=h).status_code == 200
    first = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD, headers=h).json()["id"]
    c.post(f"/changes/{first}/accept", headers=h)
    c.post(f"/changes/{first}/restore", headers=h)
    second = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD, headers=h).json()["id"]
    c.post(f"/changes/{second}/reject", headers=h)
    c.post(f"/changes/{first}/verify", headers=h)

    assert log(db) == [("alice", a) for a in (
        "auth.login", "project.upload", "project.upload_rejected", "scan.run", "ai.explain", "ai.fix",
        "change.propose", "change.accept", "change.restore", "change.propose", "change.reject", "change.verify")]


def test_failed_login_is_logged_without_the_password(env):
    c, db, u = env
    c.post("/auth/login", json={"username": "Alice", "password": "wrong password!"})
    c.post("/auth/login", json={"username": "nobody", "password": "hunter2hunter2"})
    rows = db.execute(select(ActivityLog.user_id, ActivityLog.action, ActivityLog.detail)).all()
    assert [(r[0], r[1]) for r in rows] == [(None, "auth.login_failed")] * 2
    assert [r[2] for r in rows] == ["username: alice", "username: nobody"]
    assert "wrong password" not in str(rows) and "hunter2" not in str(rows)


def test_a_refused_request_leaves_no_trail(env):
    c, db, u = env
    h = as_user(u["alice"])
    assert c.post("/scans/1/findings/x/explain", json={"consent": False}, headers=h).status_code == 403
    assert c.post("/projects/999/scan", headers=h).status_code == 404
    assert log(db) == []


def test_admin_actions_are_logged_against_the_admin(env):
    c, db, u = env
    h = as_user(u["boss"])
    c.post("/admin/users", json={"username": "carol", "password": PASSWORD}, headers=h)
    c.patch(f"/admin/users/{u['alice'].id}", json={"is_active": False}, headers=h)
    c.post(f"/admin/users/{u['alice'].id}/reset-password", json={"password": "a brand new password"}, headers=h)
    assert log(db) == [("boss", "admin.user_create"), ("boss", "admin.user_update"), ("boss", "admin.password_reset")]
    assert "brand new" not in str(db.execute(select(ActivityLog.detail)).all())


def test_activity_endpoint_is_admin_only_with_filters_and_paging(env):
    c, db, u = env
    a, b = as_user(u["alice"]), as_user(u["boss"])
    assert c.get("/admin/activity", headers=a).status_code == 403
    assert c.get("/admin/activity").status_code == 401
    for i in range(3):
        c.post("/auth/login", json={"username": f"ghost{i}", "password": "wrong password!"})
    c.post("/auth/login", json={"username": "alice", "password": PASSWORD})
    everything = c.get("/admin/activity", headers=b).json()
    assert everything["total"] == 4 and everything["items"][0]["action"] == "auth.login"      # newest first
    assert c.get("/admin/activity?action=auth.login_failed", headers=b).json()["total"] == 3
    assert c.get("/admin/activity?username=Alice", headers=b).json()["total"] == 1
    page = c.get("/admin/activity?limit=2&offset=1", headers=b).json()
    assert page["total"] == 4 and len(page["items"]) == 2
    assert c.get("/admin/activity?limit=0", headers=b).status_code == 422
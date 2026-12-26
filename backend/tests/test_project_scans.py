import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app
from app.services import auth as svc

pytestmark = pytest.mark.real_auth

PASSWORD = "correct horse battery"
VULN = (
    "import sqlite3\n\n\ndef find(conn, name):\n    cur = conn.cursor()\n"
    "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
    "    return cur.fetchall()\n"
)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_SECRET", "test-secret")
    monkeypatch.setattr(upload_mod, "STORAGE_DIR", tmp_path / "storage" / "projects")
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
    users = {n: svc.create_user(db, n, PASSWORD, role=r) for n, r in
             (("alice", "user"), ("bob", "user"), ("boss", "admin"))}
    yield TestClient(app), users
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def upload(c, user):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", VULN)
    return c.post("/projects/upload", files={"file": ("p.zip", buf.getvalue(), "application/zip")},
                  headers=as_user(user)).json()["project_id"]


def test_scans_are_listed_newest_first_with_severity_counts(env):
    c, u = env
    pid = upload(c, u["alice"])
    assert c.get(f"/projects/{pid}/scans", headers=as_user(u["alice"])).json() == []   # nothing scanned yet
    first = c.post(f"/projects/{pid}/scan", headers=as_user(u["alice"])).json()
    second = c.post(f"/projects/{pid}/scan", headers=as_user(u["alice"])).json()
    rows = c.get(f"/projects/{pid}/scans", headers=as_user(u["alice"])).json()
    assert [r["id"] for r in rows] == [second["scan_id"], first["scan_id"]]
    newest = rows[0]
    assert newest["finding_count"] == second["finding_count"] > 0
    assert newest["by_severity"] == second["by_severity"]
    assert sum(newest["by_severity"].values()) == newest["finding_count"]
    assert newest["status"].startswith("completed") and newest["started_at"] and newest["finished_at"]


def test_other_users_get_not_found_and_admin_can_see(env):
    c, u = env
    pid = upload(c, u["alice"])
    c.post(f"/projects/{pid}/scan", headers=as_user(u["alice"]))
    assert c.get(f"/projects/{pid}/scans", headers=as_user(u["bob"])).status_code == 404
    assert c.get(f"/projects/{pid}/scans", headers=as_user(u["boss"])).status_code == 200
    assert c.get(f"/projects/{pid}/scans").status_code == 401
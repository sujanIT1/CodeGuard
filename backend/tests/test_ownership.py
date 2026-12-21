import io
import zipfile

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.api.access import allowed, project_for
from app.db import Base, ensure_columns, get_db
from app.main import app
from app.models import Project
from app.services import auth as svc

pytestmark = pytest.mark.real_auth

PASSWORD = "correct horse battery"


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
    yield TestClient(app), db, users
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def upload(client, user, name="p.zip"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "x = 1\n")
    r = client.post("/projects/upload", files={"file": (name, buf.getvalue(), "application/zip")},
                    headers=as_user(user))
    assert r.status_code == 200, r.text
    return r.json()["project_id"]


def test_upload_records_who_owns_the_project(env):
    c, db, u = env
    pid = upload(c, u["alice"])
    assert db.get(Project, pid).owner_id == u["alice"].id


def test_each_user_lists_only_their_own_projects(env):
    c, db, u = env
    upload(c, u["alice"], "a1.zip"), upload(c, u["alice"], "a2.zip"), upload(c, u["bob"], "b1.zip")
    assert [p["name"] for p in c.get("/projects", headers=as_user(u["alice"])).json()] == ["a2", "a1"]
    assert [p["name"] for p in c.get("/projects", headers=as_user(u["bob"])).json()] == ["b1"]


def test_admin_lists_everyones_projects_with_owner_names(env):
    c, db, u = env
    upload(c, u["alice"], "a1.zip"), upload(c, u["bob"], "b1.zip")
    rows = c.get("/projects", headers=as_user(u["boss"])).json()
    assert {(p["name"], p["owner"]) for p in rows} == {("a1", "alice"), ("b1", "bob")}


def test_access_rule(env):
    c, db, u = env
    pid = upload(c, u["alice"])
    assert project_for(db, u["alice"], pid).id == pid
    assert project_for(db, u["boss"], pid).id == pid
    with pytest.raises(HTTPException) as e:
        project_for(db, u["bob"], pid)
    assert e.value.status_code == 404                          # same answer as "does not exist"
    with pytest.raises(HTTPException):
        project_for(db, u["alice"], 999)
    legacy = Project(name="old", original_filename="old.zip", owner_id=None)
    assert not allowed(u["alice"], legacy) and allowed(u["boss"], legacy)


def test_an_older_database_gets_the_owner_column_without_losing_data(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, name VARCHAR(255), "
                          "original_filename VARCHAR(255), storage_path VARCHAR(500), created_at DATETIME)"))
        conn.execute(text("INSERT INTO projects (id, name, original_filename) VALUES (1, 'kept', 'kept.zip')"))
    ensure_columns(engine)
    ensure_columns(engine)                                     # running twice is harmless
    assert "owner_id" in [c["name"] for c in inspect(engine).get_columns("projects")]
    with engine.connect() as conn:
        assert conn.execute(text("SELECT name, owner_id FROM projects")).all() == [("kept", None)]
import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app
from app.models import Project
from app.services import auth as svc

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
    client = TestClient(app)
    ids = alice_does_her_work(client, users["alice"])
    yield client, db, users, ids
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def alice_does_her_work(c, alice):
    """Alice uploads a vulnerable project, scans it, and proposes a fix."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", VULN)
    h = as_user(alice)
    pid = c.post("/projects/upload", files={"file": ("p.zip", buf.getvalue(), "application/zip")},
                 headers=h).json()["project_id"]
    sid = c.post(f"/projects/{pid}/scan", headers=h).json()["scan_id"]
    findings = c.get(f"/scans/{sid}/findings", headers=h).json()["findings"]
    uid = next(f["id"] for f in findings if "sql" in f["title"].lower())
    cid = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD, headers=h).json()["id"]
    return {"pid": pid, "sid": sid, "uid": uid, "cid": cid}


def every_route(i):
    p, s, u, c = i["pid"], i["sid"], i["uid"], i["cid"]
    return [
        ("GET", f"/projects/{p}/tree", None), ("POST", f"/projects/{p}/scan", None),
        ("GET", f"/projects/{p}/dashboard", None), ("GET", f"/projects/{p}/changes", None),
        ("GET", f"/scans/{s}/findings", None), ("GET", f"/scans/{s}/report", None),
        ("POST", f"/scans/{s}/findings/{u}/explain", {"consent": True}),
        ("POST", f"/scans/{s}/findings/{u}/fix", {"consent": True}),
        ("POST", f"/scans/{s}/findings/{u}/changes", GOOD),
        ("GET", f"/changes/{c}", None), ("POST", f"/changes/{c}/accept", None),
        ("POST", f"/changes/{c}/reject", None), ("POST", f"/changes/{c}/restore", None),
        ("POST", f"/changes/{c}/verify", None),
    ]


def test_the_owner_can_use_her_own_data(env):
    c, db, u, i = env
    h = as_user(u["alice"])
    for method, url, body in every_route(i):
        if "/explain" in url or "/fix" in url or method == "POST" and "/changes/" in url:
            continue                                    # these need an AI or change a state; covered elsewhere
        r = c.request(method, url, json=body, headers=h)
        assert r.status_code == 200, f"{method} {url} -> {r.status_code} {r.text[:100]}"


def test_another_user_gets_not_found_on_every_route(env):
    c, db, u, i = env
    bob = as_user(u["bob"])
    for method, url, body in every_route(i):
        r = c.request(method, url, json=body, headers=bob)
        assert r.status_code == 404, f"{method} {url} leaked: {r.status_code}"
    # and nothing of Alice's was changed by Bob's attempts
    alice = c.get(f"/changes/{i['cid']}", headers=as_user(u["alice"])).json()
    assert alice["status"] == "proposed" and not alice["verified"]


def test_not_found_looks_the_same_as_does_not_exist(env):
    c, db, u, i = env
    bob = as_user(u["bob"])
    theirs = c.get(f"/projects/{i['pid']}/tree", headers=bob)
    missing = c.get("/projects/99999/tree", headers=bob)
    assert theirs.status_code == missing.status_code == 404 and theirs.json() == missing.json()


def test_an_admin_can_open_everyones_data(env):
    c, db, u, i = env
    h = as_user(u["boss"])
    for url in (f"/projects/{i['pid']}/tree", f"/projects/{i['pid']}/dashboard", f"/projects/{i['pid']}/changes",
                f"/scans/{i['sid']}/findings", f"/scans/{i['sid']}/report", f"/changes/{i['cid']}"):
        assert c.get(url, headers=h).status_code == 200, url


def test_old_projects_without_an_owner_are_admin_only(env):
    c, db, u, i = env
    old = Project(name="old", original_filename="old.zip", owner_id=None)
    db.add(old)
    db.commit()
    assert c.get(f"/projects/{old.id}/changes", headers=as_user(u["alice"])).status_code == 404
    assert c.get(f"/projects/{old.id}/changes", headers=as_user(u["boss"])).status_code == 200
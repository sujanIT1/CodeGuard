import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app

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
def client(tmp_path, monkeypatch):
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
    monkeypatch.setattr(upload_mod, "STORAGE_DIR", tmp_path / "storage" / "projects")

    zp = tmp_path / "p.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("app.py", VULN)
    c = TestClient(app)
    pid = c.post("/projects/upload", files={"file": ("p.zip", zp.read_bytes(), "application/zip")}).json()["project_id"]
    sid = c.post(f"/projects/{pid}/scan").json()["scan_id"]
    findings = c.get(f"/scans/{sid}/findings").json()["findings"]
    uid = next(f["id"] for f in findings if "sql" in f["title"].lower())
    yield c, sid, uid, tmp_path / "storage" / "projects" / str(pid)
    app.dependency_overrides.clear()


def test_accept_then_restore(client):
    c, sid, uid, root = client
    r = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD)
    assert r.status_code == 200, r.text
    cid = r.json()["id"]
    assert "+    cur.execute" in r.json()["diff"]

    assert c.post(f"/changes/{cid}/accept").json()["status"] == "applied"
    assert "name = ?" in (root / "working" / "app.py").read_text()
    assert (root / "source" / "app.py").read_text() == VULN      # original untouched

    assert c.post(f"/changes/{cid}/accept").status_code == 409   # cannot accept twice
    assert c.post(f"/changes/{cid}/restore").json()["status"] == "restored"
    assert (root / "working" / "app.py").read_text() == VULN


def test_reject_leaves_disk_alone(client):
    c, sid, uid, root = client
    cid = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD).json()["id"]
    assert c.post(f"/changes/{cid}/reject").json()["status"] == "rejected"
    assert c.post(f"/changes/{cid}/accept").status_code == 409
    assert not (root / "working").exists()


def test_bad_fix_is_refused(client):
    c, sid, uid, root = client
    bad = {**GOOD, "replacement_code": "    pass"}   # deletes the risky call
    r = c.post(f"/scans/{sid}/findings/{uid}/changes", json=bad)
    assert r.status_code == 422


def test_history_lists_every_change_newest_first(client):
    c, sid, uid, root = client
    first = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD).json()
    c.post(f"/changes/{first['id']}/reject")
    second = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD).json()
    c.post(f"/changes/{second['id']}/accept")

    history = c.get(f"/projects/{first['project_id']}/changes").json()
    assert [h["status"] for h in history] == ["applied", "rejected"]
    assert history[0]["id"] == second["id"]
    assert history[0]["verified"] is False
    assert c.get("/projects/999/changes").status_code == 404   # no such proj


def test_verify_endpoint_returns_label_and_saves_it(client, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    c, sid, uid, root = client
    r = c.post(f"/scans/{sid}/findings/{uid}/changes", json=GOOD).json()
    res = c.post(f"/changes/{r['id']}/verify")
    assert res.status_code == 200, res.text
    assert res.json()["label"] == "verified"
    assert c.get(f"/changes/{r['id']}").json()["verification"]["label"] == "verified"
    assert c.get(f"/projects/{r['project_id']}/changes").json()[0]["verified"] is True
    assert not (root / "working").exists()          # verifying never touches the working copy
    assert (root / "source" / "app.py").read_text() == VULN


def test_verify_unknown_change_is_404(client):
    c, *_ = client
    assert c.post("/changes/999/verify").status_code == 404
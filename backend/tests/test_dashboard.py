import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app

CODE = "import os\n\n\ndef run(name):\n    os.system('ls ' + name)\n\n\nPASSWORD = 'hunter2hunter2'\n"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_OFFLINE", "1")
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
        z.writestr("app.py", CODE)
    c = TestClient(app)
    pid = c.post("/projects/upload", files={"file": ("p.zip", zp.read_bytes(), "application/zip")}).json()["project_id"]
    yield c, pid
    app.dependency_overrides.clear()


def test_dashboard_before_any_scan(client):
    c, pid = client
    d = c.get(f"/projects/{pid}/dashboard").json()
    assert d["scan_count"] == 0 and d["latest"] is None and d["history"] == []


def test_dashboard_after_two_scans(client):
    c, pid = client
    c.post(f"/projects/{pid}/scan")
    s2 = c.post(f"/projects/{pid}/scan").json()
    d = c.get(f"/projects/{pid}/dashboard").json()
    assert d["scan_count"] == 2
    assert d["latest"]["scan_id"] == s2["scan_id"]            # newest first
    assert d["history"][0]["scan_id"] == s2["scan_id"]
    assert d["latest"]["total"] == s2["finding_count"] > 0
    assert sum(d["latest"]["by_severity"].values()) == d["latest"]["total"]
    assert d["changes"] == {"applied": 0, "proposed": 0, "rejected": 0, "restored": 0}


def test_dashboard_unknown_project(client):
    c, _ = client
    assert c.get("/projects/9999/dashboard").status_code == 404
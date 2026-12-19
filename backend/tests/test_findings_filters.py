import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app

CODE = (
    "import os\n\n\ndef run(name):\n    os.system('ls ' + name)\n\n\n"
    "PASSWORD = 'hunter2hunter2'\n"
)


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
        z.writestr("app.py", CODE)
    c = TestClient(app)
    pid = c.post("/projects/upload", files={"file": ("p.zip", zp.read_bytes(), "application/zip")}).json()["project_id"]
    sid = c.post(f"/projects/{pid}/scan").json()["scan_id"]
    yield c, sid
    app.dependency_overrides.clear()


def test_filters_narrow_results(client):
    c, sid = client
    allf = c.get(f"/scans/{sid}/findings").json()["findings"]
    assert len(allf) >= 2

    conf = allf[0]["confidence"]
    only = c.get(f"/scans/{sid}/findings", params={"confidence": conf}).json()["findings"]
    assert only and all(f["confidence"] == conf for f in only)

    sev = allf[0]["severity"]
    only = c.get(f"/scans/{sid}/findings", params={"severity": sev}).json()["findings"]
    assert only and all(f["severity"] == sev for f in only)

    cat = allf[0]["category"]
    only = c.get(f"/scans/{sid}/findings", params={"category": cat}).json()["findings"]
    assert only and all(f["category"] == cat for f in only)


def test_bad_filter_value_is_rejected(client):
    c, sid = client
    assert c.get(f"/scans/{sid}/findings", params={"confidence": "nonsense"}).status_code == 422
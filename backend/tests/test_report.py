import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.api.upload as upload_mod
from app.db import Base, get_db
from app.main import app

# The file content contains HTML that must NOT reach the report unescaped.
CODE = "import os\n\n\ndef run(name):\n    os.system('<script>alert(1)</script>' + name)\n"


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
    sid = c.post(f"/projects/{pid}/scan").json()["scan_id"]
    yield c, sid
    app.dependency_overrides.clear()


def test_report_contains_summary_and_findings(client):
    c, sid = client
    r = c.get(f"/scans/{sid}/report")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert "CODEGUARD security report" in r.text
    assert "command-injection" in r.text
    assert "Limits of this report" in r.text


def test_report_escapes_untrusted_code(client):
    c, sid = client
    html = c.get(f"/scans/{sid}/report").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_download_flag_sets_attachment_header(client):
    c, sid = client
    r = c.get(f"/scans/{sid}/report", params={"download": "true"})
    assert "attachment" in r.headers["content-disposition"]


def test_report_unknown_scan(client):
    c, _ = client
    assert c.get("/scans/9999/report").status_code == 404
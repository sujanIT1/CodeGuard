import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import app
from app.services import auth as svc

pytestmark = pytest.mark.real_auth

PASSWORD = "correct horse battery"
PUBLIC = {("GET", "/health"), ("POST", "/auth/login")}   # the only routes that work without a login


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
    yield TestClient(app), db
    db.close()
    app.dependency_overrides.clear()


def guarded_routes():
    """Every method and path the API offers (read from its OpenAPI schema), minus the public ones."""
    found = []
    for path, methods in app.openapi()["paths"].items():
        for method in methods:
            if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"} and (method.upper(), path) not in PUBLIC:
                found.append((method.upper(), path))
    return sorted(found)


def test_every_route_except_the_public_ones_demands_a_login(env):
    c, _ = env
    routes = guarded_routes()
    assert len(routes) >= 15                      # the check really covers the whole API
    for method, path in routes:
        url = path.replace("{project_id}", "1").replace("{scan_id}", "1") \
                  .replace("{finding_uid}", "x").replace("{change_id}", "1").replace("{user_id}", "1")
        r = c.request(method, url)
        assert r.status_code == 401, f"{method} {path} is not protected (got {r.status_code})"


def test_a_forged_or_expired_token_is_refused(env):
    c, db = env
    user = svc.create_user(db, "sujan", PASSWORD)
    assert c.get("/projects/1/changes", headers={"Authorization": "Bearer forged.token"}).status_code == 401
    old = svc.make_token(user.id, now=1)          # issued in 1970, long expired
    assert c.get("/projects/1/changes", headers={"Authorization": f"Bearer {old}"}).status_code == 401


def test_a_valid_login_gets_through(env):
    c, db = env
    user = svc.create_user(db, "sujan", PASSWORD)
    headers = {"Authorization": f"Bearer {svc.make_token(user.id)}"}
    assert c.get("/projects/1/changes", headers=headers).status_code == 404   # logged in; project 1 does not exist
    assert c.get("/projects", headers=headers).status_code == 200
    assert c.get("/health").status_code == 200    # health stays public


def test_health_and_login_are_public(env):
    c, _ = env
    assert c.get("/health").status_code == 200
    assert c.post("/auth/login", json={"username": "x", "password": "y"}).status_code == 401  # reached, but refused
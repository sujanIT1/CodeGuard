import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.auth import current_user, require_admin
from app.db import Base, get_db
from app.main import app
from app.models import User
from app.services import auth as svc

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
    yield TestClient(app), db
    db.close()
    app.dependency_overrides.clear()


def login(client, name="sujan", password=PASSWORD):
    return client.post("/auth/login", json={"username": name, "password": password})


def test_login_and_me(env):
    c, db = env
    svc.create_user(db, "sujan", PASSWORD, role="admin")
    r = login(c, "Sujan")
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
    assert "password" not in r.text
    me = c.get("/auth/me", headers={"Authorization": f"Bearer {r.json()['token']}"})
    assert me.json()["username"] == "sujan" and me.json()["last_login_at"]


def test_wrong_user_and_wrong_password_look_identical(env):
    c, db = env
    svc.create_user(db, "sujan", PASSWORD)
    a, b = login(c, "sujan", "wrong password!"), login(c, "nobody", PASSWORD)
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_me_needs_a_real_token(env):
    c, _ = env
    assert c.get("/auth/me").status_code == 401
    assert c.get("/auth/me", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_disabled_account_cannot_login_or_keep_using_a_token(env):
    c, db = env
    user = svc.create_user(db, "sujan", PASSWORD)
    token = login(c).json()["token"]
    user.is_active = False
    db.commit()
    assert login(c).status_code == 401
    assert c.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_five_wrong_passwords_lock_the_username(env):
    c, db = env
    svc.create_user(db, "sujan", PASSWORD)
    for _ in range(5):
        assert login(c, password="wrong password!").status_code == 401
    locked = login(c)                                          # even the right password is refused
    assert locked.status_code == 429 and int(locked.headers["Retry-After"]) > 0


def test_a_good_login_clears_earlier_failures(env):
    c, db = env
    svc.create_user(db, "sujan", PASSWORD)
    for _ in range(4):
        login(c, password="wrong password!")
    assert login(c).status_code == 200
    for _ in range(4):
        login(c, password="wrong password!")
    assert login(c).status_code == 200                         # not locked: counter was reset


def test_admin_only_routes(env):
    c, db = env
    svc.create_user(db, "boss", PASSWORD, role="admin")
    svc.create_user(db, "worker", PASSWORD, role="user")
    guarded = FastAPI()
    guarded.dependency_overrides = app.dependency_overrides

    @guarded.get("/any")
    def any_user(u: User = Depends(current_user)):
        return {"ok": True}

    @guarded.get("/admin")
    def admin_only(u: User = Depends(require_admin)):
        return {"ok": True}

    g = TestClient(guarded)
    boss = {"Authorization": f"Bearer {login(c, 'boss').json()['token']}"}
    worker = {"Authorization": f"Bearer {login(c, 'worker').json()['token']}"}
    assert g.get("/admin").status_code == 401
    assert g.get("/admin", headers=worker).status_code == 403
    assert g.get("/any", headers=worker).status_code == 200
    assert g.get("/admin", headers=boss).status_code == 200
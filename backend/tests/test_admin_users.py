import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import app
from app.models import Project
from app.services import auth as svc

pytestmark = pytest.mark.real_auth

PASSWORD = "correct horse battery"
NEW_PASSWORD = "a brand new password"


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
    users = {n: svc.create_user(db, n, PASSWORD, role=r) for n, r in
             (("boss", "admin"), ("alice", "user"), ("other", "admin"))}
    yield TestClient(app), db, users
    db.close()
    app.dependency_overrides.clear()


def as_user(user):
    return {"Authorization": f"Bearer {svc.make_token(user.id)}"}


def login(c, name, password):
    return c.post("/auth/login", json={"username": name, "password": password})


def test_only_administrators_can_use_these_routes(env):
    c, db, u = env
    calls = [("GET", "/admin/users", None), ("POST", "/admin/users", {"username": "x1x", "password": PASSWORD}),
             ("PATCH", f"/admin/users/{u['alice'].id}", {"is_active": False}),
             ("POST", f"/admin/users/{u['alice'].id}/reset-password", {"password": NEW_PASSWORD})]
    for method, url, body in calls:
        assert c.request(method, url, json=body, headers=as_user(u["alice"])).status_code == 403, url
        assert c.request(method, url, json=body).status_code == 401, url
    assert db.get(type(u["alice"]), u["alice"].id).is_active is True     # nothing happened


def test_list_shows_everyone_with_project_counts_and_no_secrets(env):
    c, db, u = env
    db.add_all([Project(name="a", original_filename="a.zip", owner_id=u["alice"].id),
                Project(name="b", original_filename="b.zip", owner_id=u["alice"].id)])
    db.commit()
    r = c.get("/admin/users", headers=as_user(u["boss"]))
    assert r.status_code == 200
    rows = {x["username"]: x for x in r.json()}
    assert set(rows) == {"boss", "alice", "other"} and rows["alice"]["project_count"] == 2
    assert "password" not in r.text and "scrypt" not in r.text


def test_create_user_and_they_can_log_in(env):
    c, db, u = env
    h = as_user(u["boss"])
    r = c.post("/admin/users", json={"username": "Carol", "password": PASSWORD, "role": "user"}, headers=h)
    assert r.status_code == 201 and r.json()["username"] == "carol" and r.json()["role"] == "user"
    assert login(c, "carol", PASSWORD).status_code == 200
    assert c.post("/admin/users", json={"username": "carol", "password": PASSWORD}, headers=h).status_code == 400
    assert c.post("/admin/users", json={"username": "dave", "password": "short"}, headers=h).status_code == 400
    assert c.post("/admin/users", json={"username": "dave", "password": PASSWORD, "role": "root"},
                  headers=h).status_code == 422


def test_change_role_and_disable_an_account(env):
    c, db, u = env
    h = as_user(u["boss"])
    alice_token = login(c, "alice", PASSWORD).json()["token"]
    r = c.patch(f"/admin/users/{u['alice'].id}", json={"role": "admin"}, headers=h)
    assert r.json()["role"] == "admin"
    r = c.patch(f"/admin/users/{u['alice'].id}", json={"is_active": False}, headers=h)
    assert r.json()["is_active"] is False
    assert login(c, "alice", PASSWORD).status_code == 401                       # cannot log in
    assert c.get("/auth/me", headers={"Authorization": f"Bearer {alice_token}"}).status_code == 401  # token dead
    c.patch(f"/admin/users/{u['alice'].id}", json={"is_active": True}, headers=h)
    assert login(c, "alice", PASSWORD).status_code == 200                       # enabled again


def test_an_administrator_cannot_lock_themselves_out(env):
    c, db, u = env
    h = as_user(u["boss"])
    me = u["boss"].id
    assert c.patch(f"/admin/users/{me}", json={"role": "user"}, headers=h).status_code == 409
    assert c.patch(f"/admin/users/{me}", json={"is_active": False}, headers=h).status_code == 409
    assert c.patch(f"/admin/users/{me}", json={"role": "admin", "is_active": True}, headers=h).status_code == 200
    assert c.patch(f"/admin/users/{me}", json={}, headers=h).status_code == 400  # nothing to change
    assert c.patch("/admin/users/9999", json={"role": "user"}, headers=h).status_code == 404
    assert c.get("/auth/me", headers=h).json()["role"] == "admin"


def test_reset_password_replaces_the_old_one_and_unlocks(env):
    c, db, u = env
    h = as_user(u["boss"])
    for _ in range(5):
        login(c, "alice", "wrong password!")
    assert login(c, "alice", PASSWORD).status_code == 429                       # locked out
    assert c.post(f"/admin/users/{u['alice'].id}/reset-password", json={"password": "short"},
                  headers=h).status_code == 400
    assert c.post(f"/admin/users/{u['alice'].id}/reset-password", json={"password": NEW_PASSWORD},
                  headers=h).status_code == 200
    assert login(c, "alice", PASSWORD).status_code == 401                       # old password is gone
    assert login(c, "alice", NEW_PASSWORD).status_code == 200                   # new one works, no lockout
    assert c.post("/admin/users/9999/reset-password", json={"password": NEW_PASSWORD},
                  headers=h).status_code == 404
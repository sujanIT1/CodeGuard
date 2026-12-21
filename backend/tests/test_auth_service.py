import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.services import auth as svc

PASSWORD = "correct horse battery"


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_SECRET", "test-secret")
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def test_password_hash_is_salted_and_checked():
    a, b = svc.hash_password(PASSWORD), svc.hash_password(PASSWORD)
    assert a != b and PASSWORD not in a
    assert svc.verify_password(PASSWORD, a) and not svc.verify_password("wrong password!", a)
    assert not svc.verify_password(PASSWORD, "garbage")


def test_token_roundtrip_tamper_and_expiry(db):
    token = svc.make_token(7)
    assert svc.read_token(token) == 7
    assert svc.read_token(token[:-2] + "xx") is None
    assert svc.read_token("not-a-token") is None
    assert svc.read_token(token, now=10**11) is None           # long after it expired


def test_create_user_rules(db):
    with pytest.raises(ValueError):
        svc.create_user(db, "ab", PASSWORD)                    # username too short
    with pytest.raises(ValueError):
        svc.create_user(db, "sujan", "short")                  # password too short
    with pytest.raises(ValueError):
        svc.create_user(db, "sujan", PASSWORD, role="root")
    u = svc.create_user(db, "  Sujan ", PASSWORD, role="admin")
    assert u.username == "sujan" and u.password_hash != PASSWORD
    with pytest.raises(ValueError):
        svc.create_user(db, "SUJAN", PASSWORD)                 # already taken
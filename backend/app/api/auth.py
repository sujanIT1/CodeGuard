"""Step 9.1: login, who am I, and the dependencies that protect other routes (used in 9.2)."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.services.activity import record as record_activity
from app.services import auth as svc

router = APIRouter(prefix="/auth", tags=["auth"])
bearer = HTTPBearer(auto_error=False)
BAD_LOGIN = "Incorrect username or password."


class LoginBody(BaseModel):
    username: str
    password: str


def public(user: User) -> dict:
    return {"id": user.id, "username": user.username, "role": user.role, "is_active": user.is_active,
            "created_at": user.created_at.isoformat(),
            "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None}


def current_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer),
                 db: Session = Depends(get_db)) -> User:
    """401 unless the request carries a genuine token for an account that is still active."""
    user_id = svc.read_token(cred.credentials) if cred else None
    user = db.get(User, user_id) if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Please log in.", headers={"WWW-Authenticate": "Bearer"})
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="This needs an administrator account.")
    return user


@router.post("/login")
def login(body: LoginBody, db: Session = Depends(get_db)):
    name = svc.clean_username(body.username)
    wait = svc.limiter.retry_after(name)
    if wait:
        raise HTTPException(status_code=429, detail=f"Too many attempts. Try again in {wait} seconds.",
                            headers={"Retry-After": str(wait)})
    user = db.scalar(select(User).where(User.username == name))
    password_ok = svc.verify_password(body.password, user.password_hash if user else svc.DUMMY_HASH)
    if not (user and password_ok and user.is_active):
        svc.limiter.fail(name)
        record_activity(db, None, "auth.login_failed", detail=f"username: {name[:32]}")
        raise HTTPException(status_code=401, detail=BAD_LOGIN)
    svc.limiter.reset(name)
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    record_activity(db, user, "auth.login")
    return {"token": svc.make_token(user.id), "user": public(user)}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return public(user)
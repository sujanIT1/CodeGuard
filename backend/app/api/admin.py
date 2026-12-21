"""Step 9.3a: administrator tools for managing accounts. Every route here needs the admin role."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import public, require_admin
from app.db import get_db
from app.models import ActivityLog, Project, User
from app.services import auth as svc
from app.services.activity import record as record_activity

router = APIRouter(prefix="/admin", tags=["admin"])


class NewUser(BaseModel):
    username: str
    password: str
    role: Literal["admin", "user"] = "user"


class UserChange(BaseModel):
    role: Literal["admin", "user"] | None = None
    is_active: bool | None = None


class NewPassword(BaseModel):
    password: str


def row(db: Session, user: User) -> dict:
    count = db.scalar(select(func.count()).select_from(Project).where(Project.owner_id == user.id))
    return {**public(user), "project_count": count}


def find(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.get("/users")
def list_users(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    users = db.scalars(select(User).order_by(User.id)).all()
    return [row(db, u) for u in users]


@router.post("/users", status_code=201)
def create_user(body: NewUser, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    try:
        user = svc.create_user(db, body.username, body.password, body.role)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    record_activity(db, admin, "admin.user_create", f"user:{user.id}", f"{user.username} as {user.role}")
    return row(db, user)


@router.patch("/users/{user_id}")
def change_user(user_id: int, body: UserChange, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)):
    user = find(db, user_id)
    if body.role is None and body.is_active is None:
        raise HTTPException(status_code=400, detail="Nothing to change.")
    # An administrator cannot lock themselves out. This also guarantees that at least one active
    # administrator always remains: the person making the change is one.
    if user.id == admin.id and ((body.role and body.role != user.role) or body.is_active is False):
        raise HTTPException(status_code=409, detail="You cannot demote or disable your own account.")
    if body.role is not None:
        user.role = body.role
    if body.is_active is not None:
        user.is_active = body.is_active
    db.commit()
    changes = ", ".join(f"{k}={v}" for k, v in body.model_dump(exclude_none=True).items())
    record_activity(db, admin, "admin.user_update", f"user:{user.id}", f"{user.username}: {changes}")
    return row(db, user)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, body: NewPassword, db: Session = Depends(get_db),
                   admin: User = Depends(require_admin)):
    user = find(db, user_id)
    if len(body.password) < svc.MIN_PASSWORD:
        raise HTTPException(status_code=400, detail=f"Password must be at least {svc.MIN_PASSWORD} characters.")
    user.password_hash = svc.hash_password(body.password)
    db.commit()
    svc.limiter.reset(user.username)        # a locked-out person can try again straight away
    record_activity(db, admin, "admin.password_reset", f"user:{user.id}", user.username)
    return row(db, user)


@router.get("/activity")
def activity(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
             action: str = "", username: str = "",
             db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Newest first. `action` matches the start (for example `change` or `change.accept`)."""
    query = select(ActivityLog)
    if action:
        query = query.where(ActivityLog.action.startswith(action))
    if username:
        query = query.where(ActivityLog.username == svc.clean_username(username))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(ActivityLog.id.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "items": [
        {"id": r.id, "at": r.created_at.isoformat(), "username": r.username, "action": r.action,
         "target": r.target, "detail": r.detail} for r in rows]}
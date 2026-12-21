"""Step 9.2b: who may see what. Admins see everything; everyone else sees only their own projects.

A project that belongs to someone else answers "not found" (404), exactly like one that does not exist,
so a user cannot even learn which project numbers are in use.
"""
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import ChangeRecord, Project, Scan


def allowed(user, project: Project) -> bool:
    return user.role == "admin" or (project.owner_id is not None and project.owner_id == user.id)


def project_for(db: Session, user, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None or not allowed(user, project):
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def scan_for(db: Session, user, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    project = db.get(Project, scan.project_id) if scan else None
    if scan is None or project is None or not allowed(user, project):
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def change_for(db: Session, user, change_id: int) -> ChangeRecord:
    change = db.get(ChangeRecord, change_id)
    project = db.get(Project, change.project_id) if change else None
    if change is None or project is None or not allowed(user, project):
        raise HTTPException(status_code=404, detail="Change not found")
    return change
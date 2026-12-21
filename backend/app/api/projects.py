from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.db import get_db
from app.models import FindingRecord, Project, Scan, User
from app.services.detector import detect_project
from app.services.filetree import build_tree

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("")
def list_projects(db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Your projects, newest first. An administrator sees everyone's, with the owner's name."""
    query = select(Project).order_by(Project.id.desc())
    if user.role != "admin":
        query = query.where(Project.owner_id == user.id)
    out = []
    for p in db.scalars(query).all():
        scans = db.scalars(select(Scan).where(Scan.project_id == p.id).order_by(Scan.id.desc())).all()
        owner = db.get(User, p.owner_id) if p.owner_id else None
        last = scans[0] if scans else None
        out.append({
            "id": p.id, "name": p.name, "owner": owner.username if owner else None,
            "created_at": p.created_at.isoformat(), "scan_count": len(scans),
            "last_scan_id": last.id if last else None,
            "last_finding_count": db.scalar(select(func.count()).where(FindingRecord.scan_id == last.id)) if last else None,
        })
    return out


@router.get("/{project_id}/tree")
def get_project_tree(project_id: int, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    source_dir = Path(project.storage_path)
    if not project.storage_path or not source_dir.is_dir():
        raise HTTPException(status_code=404, detail="Project files not found")

    return {
        "project_id": project.id,
        "name": project.name,
        "detection": detect_project(source_dir),
        "tree": build_tree(source_dir),
    }
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Project
from app.services.detector import detect_project
from app.services.filetree import build_tree

router = APIRouter(prefix="/projects", tags=["projects"])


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
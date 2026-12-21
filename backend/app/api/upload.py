import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.auth import current_user
from app.db import get_db
from app.models import Project, User
from app.services.activity import record as record_activity
from app.services.extractor import UnsafeZipError, safe_extract

router = APIRouter(prefix="/projects", tags=["projects"])

STORAGE_DIR = Path(__file__).resolve().parents[2] / "storage" / "projects"
MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50 MB


@router.post("/upload")
def upload_project(file: UploadFile = File(...), db: Session = Depends(get_db),
      user: User = Depends(current_user)):
    filename = Path(file.filename or "").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are allowed")

    tmp_path = None
    try:
        # 1. Save the upload to a temporary file, enforcing the size limit.
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            size = 0
            while chunk := file.file.read(64 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_SIZE:
                    raise HTTPException(status_code=413, detail="File is too large (max 50 MB)")
                tmp.write(chunk)

        # 2. Create the project record.
        project = Project(name=Path(filename).stem, original_filename=filename, owner_id=user.id)
        db.add(project)
        db.commit()
        db.refresh(project)
        project_id = project.id

        # 3. Extract safely. If the ZIP is unsafe, undo everything.
        source_dir = STORAGE_DIR / str(project_id) / "source"
        try:
            file_count = safe_extract(tmp_path, source_dir)
        except UnsafeZipError as e:
            db.delete(project)
            db.commit()
            shutil.rmtree(STORAGE_DIR / str(project_id), ignore_errors=True)
            record_activity(db, user, "project.upload_rejected", detail=f"{filename}: {e}")
            raise HTTPException(status_code=400, detail=str(e))

        project.storage_path = str(source_dir)
        db.commit()
        record_activity(db, user, "project.upload", f"project:{project_id}", f"{filename}, {file_count} files")
        return {
            "project_id": project_id,
            "name": project.name,
            "file_count": file_count,
        }
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
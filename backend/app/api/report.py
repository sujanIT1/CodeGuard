"""Step 8.3: report export endpoint."""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import ChangeRecord, FindingRecord, Project, Scan
from app.services.report import build_report

router = APIRouter(tags=["report"])


@router.get("/scans/{scan_id}/report", response_class=HTMLResponse)
def scan_report(scan_id: int, download: bool = False, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    project = db.get(Project, scan.project_id)

    findings = db.scalars(select(FindingRecord).where(FindingRecord.scan_id == scan_id)).all()
    changes = db.scalars(
        select(ChangeRecord).where(ChangeRecord.scan_id == scan_id).order_by(ChangeRecord.id)
    ).all()

    html = build_report(project.name if project else "unknown", scan, findings, changes)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="codeguard-report-scan-{scan_id}.html"'
    return HTMLResponse(content=html, headers=headers)
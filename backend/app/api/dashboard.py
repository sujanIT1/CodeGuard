"""Step 8.2: numbers for the dashboard (summary cards, severity chart, scan history)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.access import project_for
from app.api.auth import current_user
from app.db import get_db
from app.models import ChangeRecord, FindingRecord, Project, Scan, User

router = APIRouter(tags=["dashboard"])

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CATEGORIES = ["security", "programming_error", "code_quality", "refactor_suggestion"]


def _counts(db: Session, scan_id: int, column) -> dict[str, int]:
    rows = db.execute(
        select(column, func.count()).where(FindingRecord.scan_id == scan_id).group_by(column)
    ).all()
    return {key: n for key, n in rows}


@router.get("/projects/{project_id}/dashboard")
def project_dashboard(project_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    project = project_for(db, user, project_id)

    scans = db.scalars(
        select(Scan).where(Scan.project_id == project_id).order_by(Scan.id.desc())
    ).all()

    history = []
    for s in scans:
        by_sev = _counts(db, s.id, FindingRecord.severity)
        history.append({
            "scan_id": s.id,
            "status": s.status,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "total": sum(by_sev.values()),
            "by_severity": {k: by_sev.get(k, 0) for k in SEVERITIES},
        })

    latest = None
    if scans:
        sid = scans[0].id
        by_sev = _counts(db, sid, FindingRecord.severity)
        by_cat = _counts(db, sid, FindingRecord.category)
        by_conf = _counts(db, sid, FindingRecord.confidence)
        latest = {
            "scan_id": sid,
            "total": sum(by_sev.values()),
            "by_severity": {k: by_sev.get(k, 0) for k in SEVERITIES},
            "by_category": {k: by_cat.get(k, 0) for k in CATEGORIES},
            "confirmed": by_conf.get("confirmed", 0),
        }

    change_rows = db.execute(
        select(ChangeRecord.status, func.count())
        .where(ChangeRecord.project_id == project_id)
        .group_by(ChangeRecord.status)
    ).all()
    changes = {status: n for status, n in change_rows}

    return {
        "project_id": project.id,
        "project_name": project.name,
        "scan_count": len(scans),
        "latest": latest,
        "changes": {
            "applied": changes.get("applied", 0),
            "proposed": changes.get("proposed", 0),
            "rejected": changes.get("rejected", 0),
            "restored": changes.get("restored", 0),
        },
        "history": history,
    }
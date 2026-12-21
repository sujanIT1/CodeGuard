import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.access import project_for, scan_for
from app.api.auth import current_user
from app.db import get_db
from app.models import FindingRecord, Project, Scan, User
from app.services.activity import record as record_activity
from app.schemas.finding import Category, Confidence, Severity
from app.services.detector import detect_project
from app.services.scanner import run_scan
from engine.deps.osv_check import scan_dependencies

router = APIRouter(tags=["scans"])


@router.post("/projects/{project_id}/scan")
def start_scan(project_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    project = project_for(db, user, project_id)

    source_dir = Path(project.storage_path)
    if not project.storage_path or not source_dir.is_dir():
        raise HTTPException(status_code=404, detail="Project files not found")

    detection = detect_project(source_dir)
    python_files = detection["python_files"]

    scan = Scan(project_id=project.id, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        result = run_scan(source_dir, python_files)
    except Exception:
        scan.status = "failed"
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=500, detail="The scan failed unexpectedly")

    # 8.1: known vulnerabilities in pinned dependencies (never fails the scan)
    dep_findings, dep_warnings = scan_dependencies(source_dir, detection["dependency_files"])
    result.findings.extend(dep_findings)
    result.findings.sort(key=lambda f: (f.file, f.line_start, f.id))

    warnings = list(result.warnings) + dep_warnings
    if not python_files:
        warnings.append("No Python files were found in this project")

    for f in result.findings:
        db.add(
            FindingRecord(
                scan_id=scan.id,
                finding_uid=f.id,
                title=f.title,
                category=f.category.value,
                severity=f.severity.value,
                confidence=f.confidence.value,
                file=f.file,
                line_start=f.line_start,
                line_end=f.line_end,
                snippet=f.snippet,
                detection_method=f.detection_method,
                message=f.message,
                evidence_json=json.dumps([e.model_dump() for e in f.evidence]),
            )
        )

    scan.status = "completed" if not warnings else "completed_with_errors"
    scan.finished_at = datetime.now(timezone.utc)
    db.commit()

    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for f in result.findings:
        by_category[f.category.value] = by_category.get(f.category.value, 0) + 1
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1

    record_activity(db, user, "scan.run", f"scan:{scan.id}",
                    f"project {project.id}: {len(result.findings)} findings")
    return {
        "scan_id": scan.id,
        "project_id": project.id,
        "status": scan.status,
        "python_files_scanned": len(python_files),
        "finding_count": len(result.findings),
        "by_category": by_category,
        "by_severity": by_severity,
        "warnings": warnings,
    }


@router.get("/scans/{scan_id}/findings")
def get_findings(
    scan_id: int,
    category: Category | None = None,
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    scan = scan_for(db, user, scan_id)

    query = select(FindingRecord).where(FindingRecord.scan_id == scan_id)
    if category is not None:
        query = query.where(FindingRecord.category == category.value)
    if severity is not None:
        query = query.where(FindingRecord.severity == severity.value)
    if confidence is not None:
        query = query.where(FindingRecord.confidence == confidence.value)
    query = query.order_by(FindingRecord.file, FindingRecord.line_start, FindingRecord.id)

    records = db.scalars(query).all()
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "count": len(records),
        "findings": [
            {
                "id": r.finding_uid,
                "title": r.title,
                "category": r.category,
                "severity": r.severity,
                "confidence": r.confidence,
                "file": r.file,
                "line_start": r.line_start,
                "line_end": r.line_end,
                "snippet": r.snippet,
                "detection_method": r.detection_method,
                "message": r.message,
                "evidence": json.loads(r.evidence_json or "[]"),
            }
            for r in records
        ],
    }
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.access import change_for, project_for, scan_for
from app.api.auth import current_user
from app.api.explain import load_finding_and_context
from app.db import get_db
from app.models import ChangeRecord, Project, Scan, User
from app.services.activity import record as record_activity
from app.services import changes as ch
from app.services.differ import side_by_side, unified_diff
from app.services.fixer import FixProposal
from app.services.security_test import generate_sqli_test
from app.services.validator import apply_fix, validate_fix
from app.services.verifier import verify_change

router = APIRouter(tags=["changes"])


def summary(c: ChangeRecord) -> dict:
    return {"id": c.id, "project_id": c.project_id, "scan_id": c.scan_id,
            "finding_uid": c.finding_uid, "title": c.title, "file": c.file,
            "line_start": c.line_start, "line_end": c.line_end, "status": c.status,
            "created_at": c.created_at.isoformat(), "updated_at": c.updated_at.isoformat(),
            "verified": bool(c.verification_json)}


def detail(c: ChangeRecord) -> dict:
    return {**summary(c), "diff": c.diff_text,
            "rows": side_by_side(c.original_text, c.patched_text),
            "verification": json.loads(c.verification_json) if c.verification_json else None}


def get_change(db: Session, change_id: int, user: User) -> ChangeRecord:
    return change_for(db, user, change_id)  # 9.2b: someone else's change answers "not found"


def source_of(db: Session, c: ChangeRecord) -> Path:
    return Path(db.get(Project, c.project_id).storage_path)


@router.post("/scans/{scan_id}/findings/{finding_uid}/changes")
def propose_change(scan_id: int, finding_uid: str, fix: FixProposal, db: Session = Depends(get_db),
                   user: User = Depends(current_user)):
    """Store a proposed fix. It is re-checked here, so a bad fix can never be stored or applied."""
    scan_for(db, user, scan_id)
    finding, _ = load_finding_and_context(db, scan_id, finding_uid)
    scan = db.get(Scan, scan_id)
    source = Path(scan.project.storage_path)
    validation = validate_fix(source, finding, fix)
    if not validation.ok:
        raise HTTPException(status_code=422, detail={"message": "fix failed validation",
                                                     **validation.as_dict()})
    original = ch.safe_path(source, finding["file"]).read_text(encoding="utf-8", errors="replace")
    patched, _ = apply_fix(original, fix)
    c = ChangeRecord(project_id=scan.project_id, scan_id=scan_id, finding_uid=finding_uid,
                     title=finding["title"], file=finding["file"],
                     line_start=fix.line_start, line_end=fix.line_end,
                     original_text=original, patched_text=patched,
                     diff_text=unified_diff(original, patched, finding["file"]),
                     fix_json=fix.model_dump_json())
    db.add(c)
    db.commit()
    db.refresh(c)
    record_activity(db, user, "change.propose", f"change:{c.id}", f"{c.file} lines {c.line_start}-{c.line_end}")
    return detail(c)


@router.get("/changes/{change_id}")
def read_change(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return detail(get_change(db, change_id, user))


def transition(db: Session, change_id: int, action: str, user: User):
    c = get_change(db, change_id, user)
    try:
        if action == "accept":
            ch.apply_change(c, source_of(db, c))
        elif action == "reject":
            ch.reject_change(c)
        else:
            ch.restore_change(c, source_of(db, c))
    except ch.ChangeError as e:
                raise HTTPException(status_code=409, detail=str(e))
    db.commit()
    record_activity(db, user, f"change.{action}", f"change:{c.id}", c.file)
    return detail(c)


@router.post("/changes/{change_id}/accept")
def accept(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return transition(db, change_id, "accept", user)


@router.post("/changes/{change_id}/reject")
def reject(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return transition(db, change_id, "reject", user)


@router.post("/changes/{change_id}/restore")
def restore(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return transition(db, change_id, "restore", user)


@router.get("/projects/{project_id}/changes")
def history(project_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Step 7.3: all changes for a project, newest first."""
    project_for(db, user, project_id)
    rows = db.scalars(
        select(ChangeRecord)
        .where(ChangeRecord.project_id == project_id)
        .order_by(ChangeRecord.id.desc())
    ).all()
    return [summary(c) for c in rows]


@router.post("/changes/{change_id}/verify")
def verify(change_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Step 7.7: run the baseline and patched tests on temporary copies and store the label."""
    c = get_change(db, change_id, user)
    test_src = None
    if "sql" in c.title.lower():
        test_src = generate_sqli_test(c.original_text, c.file, c.line_start)
    result = verify_change(source_of(db, c), c, test_src=test_src)
    c.verification_json = json.dumps(result)
    db.commit()
    record_activity(db, user, "change.verify", f"change:{c.id}", f"result: {result['label']}")
    return result
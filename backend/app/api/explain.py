import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.access import scan_for
from app.api.auth import current_user
from app.db import get_db
from app.models import FindingRecord, Scan, User
from app.services.activity import record as record_activity
from app.services.consent import require_consent
from app.services.explainer import ExplainError, code_context, explain_finding
from app.services.fixer import propose_fix
from app.services.prompt_safety import injection_warnings
from app.services.validator import original_lines, validate_fix

router = APIRouter(tags=["explain"])


class ConsentRequest(BaseModel):
    consent: bool = False


def load_finding_and_context(db: Session, scan_id: int, finding_uid: str):
    record = db.scalar(select(FindingRecord).where(
        FindingRecord.scan_id == scan_id, FindingRecord.finding_uid == finding_uid))
    scan = db.get(Scan, scan_id)
    if record is None or scan is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    finding = {
        "title": record.title, "severity": record.severity, "confidence": record.confidence,
        "file": record.file, "line_start": record.line_start, "line_end": record.line_end,
        "message": record.message, "evidence": json.loads(record.evidence_json or "[]"),
    }
    context = code_context(Path(scan.project.storage_path), record.file,
                           record.line_start, record.line_end)
    return finding, context


@router.post("/scans/{scan_id}/findings/{finding_uid}/explain")
def explain(scan_id: int, finding_uid: str, body: ConsentRequest, db: Session = Depends(get_db),
            user: User = Depends(current_user)):
    require_consent(body.consent)
    scan_for(db, user, scan_id)  # 9.2b: someone else's scan answers "not found" # nothing is read or sent before this passes
    try:
        finding, context = load_finding_and_context(db, scan_id, finding_uid)
        record_activity(db, user, "ai.explain", f"scan:{scan_id}", f"finding {finding_uid}: code sent to the AI")
        warnings = injection_warnings(finding, context)
        return {**explain_finding(finding, context).model_dump(), "warnings": warnings}
    except ExplainError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.post("/scans/{scan_id}/findings/{finding_uid}/fix")
def fix(scan_id: int, finding_uid: str, body: ConsentRequest, db: Session = Depends(get_db),
        user: User = Depends(current_user)):
    require_consent(body.consent)
    scan_for(db, user, scan_id)  # 9.2b
    try:
        finding, context = load_finding_and_context(db, scan_id, finding_uid)
        record_activity(db, user, "ai.fix", f"scan:{scan_id}", f"finding {finding_uid}: code sent to the AI")
        warnings = injection_warnings(finding, context)
        proposal = propose_fix(finding, context)
        source_dir = Path(db.get(Scan, scan_id).project.storage_path)
        validation = validate_fix(source_dir, finding, proposal)
        original = original_lines(source_dir, finding["file"], proposal.line_start, proposal.line_end)
        return {**proposal.model_dump(), "original_code": original, "accepted": validation.ok,
                "validation": validation.as_dict(), "warnings": warnings}
    except ExplainError as e:
        raise HTTPException(status_code=502, detail=str(e))
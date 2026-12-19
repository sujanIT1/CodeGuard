"""Step 7.2: apply a fix to a WORKING COPY only. The uploaded source is never modified."""

import shutil
from pathlib import Path

from app.models import ChangeRecord


class ChangeError(Exception):
    pass


def working_dir(source_dir: Path) -> Path:
    return Path(source_dir).parent / "working"


def ensure_working_copy(source_dir: Path) -> Path:
    work = working_dir(source_dir)
    if not work.exists():
        shutil.copytree(source_dir, work)
    return work


def safe_path(base: Path, rel: str) -> Path:
    base = Path(base).resolve()
    path = (base / rel).resolve()
    if base not in path.parents:
        raise ChangeError("file is outside the project")
    return path


def apply_change(change: ChangeRecord, source_dir: Path) -> None:
    if change.status != "proposed":
        raise ChangeError(f"only a proposed change can be accepted (status: {change.status})")
    work = ensure_working_copy(source_dir)
    target = safe_path(work, change.file)
    current = target.read_text(encoding="utf-8", errors="replace")
    if current != change.original_text:
        raise ChangeError("the working copy changed since this fix was proposed; restore first")
    target.write_text(change.patched_text, encoding="utf-8")
    change.status = "applied"


def restore_change(change: ChangeRecord, source_dir: Path) -> None:
    if change.status != "applied":
        raise ChangeError(f"only an applied change can be restored (status: {change.status})")
    work = ensure_working_copy(source_dir)
    original = safe_path(source_dir, change.file).read_text(encoding="utf-8", errors="replace")
    safe_path(work, change.file).write_text(original, encoding="utf-8")
    change.status = "restored"


def reject_change(change: ChangeRecord) -> None:
    if change.status != "proposed":
        raise ChangeError(f"only a proposed change can be rejected (status: {change.status})")
    change.status = "rejected"
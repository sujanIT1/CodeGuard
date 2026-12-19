import pytest

from app.models import ChangeRecord
from app.services.changes import ChangeError, apply_change, reject_change, restore_change

OLD = "x = 1\n"
NEW = "x = 2\n"


def make(tmp_path, file="a.py"):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.py").write_text(OLD)
    change = ChangeRecord(file=file, status="proposed", original_text=OLD, patched_text=NEW)
    return source, change


def test_accept_changes_working_copy_only(tmp_path):
    source, change = make(tmp_path)
    apply_change(change, source)
    assert change.status == "applied"
    assert (tmp_path / "working" / "a.py").read_text() == NEW
    assert (source / "a.py").read_text() == OLD  # original is never touched


def test_restore_puts_the_original_back(tmp_path):
    source, change = make(tmp_path)
    apply_change(change, source)
    restore_change(change, source)
    assert change.status == "restored"
    assert (tmp_path / "working" / "a.py").read_text() == OLD


def test_reject_changes_nothing_on_disk(tmp_path):
    source, change = make(tmp_path)
    reject_change(change)
    assert change.status == "rejected"
    assert not (tmp_path / "working").exists()


def test_wrong_order_is_refused(tmp_path):
    source, change = make(tmp_path)
    with pytest.raises(ChangeError):
        restore_change(change, source)      # not applied yet
    apply_change(change, source)
    with pytest.raises(ChangeError):
        apply_change(change, source)        # cannot accept twice
    with pytest.raises(ChangeError):
        reject_change(change)               # cannot reject after accepting


def test_stale_working_copy_is_a_conflict(tmp_path):
    source, change = make(tmp_path)
    apply_change(change, source)
    (tmp_path / "working" / "a.py").write_text("x = 99\n")
    second = ChangeRecord(file="a.py", status="proposed", original_text=OLD, patched_text=NEW)
    with pytest.raises(ChangeError):
        apply_change(second, source)


def test_path_outside_project_is_refused(tmp_path):
    source, change = make(tmp_path, file="../evil.py")
    with pytest.raises(ChangeError):
        apply_change(change, source)
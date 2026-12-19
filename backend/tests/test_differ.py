from app.services.differ import side_by_side, unified_diff

OLD = "x = 1\ny = 2\n"
NEW = "x = 1\ny = 3\nz = 4\n"


def test_unified_diff_shows_removed_and_added_lines():
    diff = unified_diff(OLD, NEW, "m.py")
    assert "-y = 2" in diff
    assert "+y = 3" in diff
    assert "+z = 4" in diff


def test_side_by_side_marks_each_row():
    rows = side_by_side(OLD, NEW)
    kinds = [r["kind"] for r in rows]
    assert kinds[0] == "same"
    assert "changed" in kinds
    assert "added" in kinds
    changed = next(r for r in rows if r["kind"] == "changed")
    assert changed["left"] == "y = 2" and changed["right"] == "y = 3"
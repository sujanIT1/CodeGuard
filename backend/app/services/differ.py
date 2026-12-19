"""Step 7.1: unified diff text and side-by-side rows for the viewer."""
import difflib


def unified_diff(original: str, patched: str, file: str) -> str:
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True), patched.splitlines(keepends=True),
        fromfile=f"a/{file}", tofile=f"b/{file}"))


def side_by_side(original: str, patched: str) -> list[dict]:
    """Rows of {left_no, left, right_no, right, kind}; kind is same|changed|removed|added."""
    a, b = original.split("\n"), patched.split("\n")
    rows: list[dict] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            rows += [{"left_no": i + 1, "left": a[i], "right_no": j + 1, "right": b[j], "kind": "same"}
                     for i, j in zip(range(i1, i2), range(j1, j2))]
            continue
        n = max(i2 - i1, j2 - j1)
        for k in range(n):
            li, rj = i1 + k, j1 + k
            has_l, has_r = li < i2, rj < j2
            rows.append({
                "left_no": li + 1 if has_l else None, "left": a[li] if has_l else "",
                "right_no": rj + 1 if has_r else None, "right": b[rj] if has_r else "",
                "kind": "changed" if has_l and has_r else ("removed" if has_l else "added"),
            })
    return rows
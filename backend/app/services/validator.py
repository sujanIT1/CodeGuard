"""Step 6.6: validation gates. An AI fix is only accepted if every gate passes.

Nothing here touches the real project: the fix is applied to a copy of ONE file in a
temporary folder, and that copy is re-scanned.
"""
import ast
import difflib
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from app.services.fixer import FixProposal
from app.services.scanner import run_scan


@dataclass
class Gate:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class ValidationResult:
    gates: list[Gate] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.gates) and all(g.passed for g in self.gates)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "gates": [g.__dict__ for g in self.gates]}


def import_insert_index(lines: list[str]) -> int:
    """0-based index where new imports go: after the last top-level import (or docstring)."""
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return 0
    index = 0
    for i, node in enumerate(tree.body):
        is_docstring = (i == 0 and isinstance(node, ast.Expr)
                        and isinstance(getattr(node, "value", None), ast.Constant)
                        and isinstance(node.value.value, str))
        if isinstance(node, (ast.Import, ast.ImportFrom)) or is_docstring:
            index = node.end_lineno
        else:
            break
    return index


def apply_fix(original: str, fix: FixProposal) -> tuple[str, list[str]]:
    """Return (patched text, import lines that were really added). Pure function."""
    lines = original.split("\n")
    new_code = fix.replacement_code.rstrip("\n").split("\n")
    lines[fix.line_start - 1:fix.line_end] = new_code
    existing = {line.strip() for line in lines}
    added = [i.strip() for i in dict.fromkeys(fix.imports) if i.strip() not in existing]
    if added:
        at = import_insert_index(lines)
        lines[at:at] = added
    return "\n".join(lines), added


def original_lines(source_dir: Path, rel_file: str, line_start: int, line_end: int) -> str:
    """The lines the fix would replace, for showing a before/after view. Stays inside the project."""
    root = Path(source_dir).resolve()
    path = (root / rel_file).resolve()
    if root not in path.parents:
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").split("\n")
    return "\n".join(lines[line_start - 1:line_end])


def rule_of(finding) -> str:
    return finding.message.split(":", 1)[0]


def scan_single_file(rel_file: str, text: str):
    """Scan one file in an isolated temp folder (never the real project)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / rel_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return run_scan(Path(tmp), [rel_file])


def gate_parses(patched: str) -> Gate:
    try:
        ast.parse(patched)
    except SyntaxError as e:
        return Gate("parses", False, f"patched file has a syntax error on line {e.lineno}")
    return Gate("parses", True)


def gate_only_allowed_lines(original: str, patched: str, fix: FixProposal, added: list[str]) -> Gate:
    """Changes are allowed only inside the fix range, plus the new import lines."""
    old, new = original.split("\n"), patched.split("\n")
    pending_imports = Counter(added)
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        # Old lines that were removed or replaced must lie inside the allowed range.
        if i2 > i1 and not (i1 + 1 >= fix.line_start and i2 <= fix.line_end):
            return Gate("only_allowed_lines", False,
                        f"original lines {i1 + 1}-{i2} were changed outside the allowed range "
                        f"{fix.line_start}-{fix.line_end}")
        # Lines that only appear in the new file are fine inside the range or as new imports.
        if tag == "insert" and not (fix.line_start - 1 <= i1 <= fix.line_end):
            for line in new[j1:j2]:
                if pending_imports[line] <= 0:
                    return Gate("only_allowed_lines", False, f"unexpected new line: {line[:60]!r}")
                pending_imports[line] -= 1
    return Gate("only_allowed_lines", True)


# Calls that do the dangerous operation. A real fix changes HOW they are called, it does not
# delete them. Only SQL and command injection are checked: for eval a safe replacement
# (ast.literal_eval) legitimately removes the eval() call.
SINK_FAMILIES = {
    "sql-injection": ("method", {"execute", "executemany", "executescript"}),
    "command-injection": ("dotted", {"os.system", "os.popen", "subprocess.run", "subprocess.call",
                                      "subprocess.check_call", "subprocess.check_output",
                                      "subprocess.Popen"}),
}


def dotted_name(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def count_sinks(text: str, rule: str) -> int | None:
    family = SINK_FAMILIES.get(rule)
    if family is None:
        return None
    kind, names = family
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    total = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = node.func.attr if kind == "method" and isinstance(node.func, ast.Attribute) \
                else dotted_name(node.func)
            total += name in names
    return total


def gate_keeps_calls(original: str, patched: str, finding: dict) -> Gate:
    """The fix must not just delete the risky call: the number of such calls may not go down."""
    rule = finding["message"].split(":", 1)[0]
    before, after = count_sinks(original, rule), count_sinks(patched, rule)
    if before is None or after is None:
        return Gate("keeps_calls", True, "not applicable for this rule")
    if after < before:
        return Gate("keeps_calls", False,
                    f"the fix removes {before - after} '{rule}' call(s) instead of making them safe")
    return Gate("keeps_calls", True)


def gate_finding_gone(before, after, finding: dict, fix: FixProposal, added: list[str]) -> Gate:
    rule = finding["message"].split(":", 1)[0]
    file = finding["file"]
    count = lambda r: sum(1 for f in r.findings if f.file == file and rule_of(f) == rule)  # noqa: E731
    shift = len(added)
    start = fix.line_start + shift
    end = fix.line_start + shift + len(fix.replacement_code.rstrip("\n").split("\n")) - 1
    still_there = [f for f in after.findings
                   if f.file == file and rule_of(f) == rule and f.line_start <= end and f.line_end >= start]
    if still_there:
        return Gate("finding_gone", False, f"'{rule}' is still reported on the patched lines")
    if count(after) >= count(before):
        return Gate("finding_gone", False, f"the number of '{rule}' findings did not go down")
    return Gate("finding_gone", True)


def gate_no_new_ruff(before, after) -> Gate:
    def counts(r):
        return Counter((f.file, rule_of(f)) for f in r.findings if f.detection_method == "ruff")
    new = counts(after) - counts(before)
    if new:
        rules = ", ".join(sorted({rule for _, rule in new}))
        return Gate("no_new_ruff_errors", False, f"the fix introduces new Ruff findings: {rules}")
    return Gate("no_new_ruff_errors", True)


def validate_fix(source_dir: Path, finding: dict, fix: FixProposal) -> ValidationResult:
    """Run all five gates. Stops early if the patched file is not valid Python."""
    result = ValidationResult()
    path = (Path(source_dir).resolve() / finding["file"]).resolve()
    if Path(source_dir).resolve() not in path.parents:
        result.gates.append(Gate("only_allowed_lines", False, "file is outside the project"))
        return result
    original = path.read_text(encoding="utf-8", errors="replace")
    if fix.line_end > len(original.split("\n")):
        result.gates.append(Gate("only_allowed_lines", False, "line range is past the end of the file"))
        return result

    patched, added = apply_fix(original, fix)
    result.gates.append(gate_parses(patched))
    if not result.gates[-1].passed:
        return result
    result.gates.append(gate_only_allowed_lines(original, patched, fix, added))
    result.gates.append(gate_keeps_calls(original, patched, finding))

    before = scan_single_file(finding["file"], original)
    after = scan_single_file(finding["file"], patched)
    result.gates.append(gate_finding_gone(before, after, finding, fix, added))
    result.gates.append(gate_no_new_ruff(before, after))
    return result

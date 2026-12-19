import ast
import re
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, make_finding_id

EXECUTE_METHODS = {"execute", "executemany", "executescript", "raw"}
SQL_WORDS = re.compile(r"\b(select|insert|update|delete|drop|create|alter|replace|truncate|where|from)\b", re.I)


def iter_scope(node):
    """All nodes of one scope, without entering nested functions, classes or lambdas."""
    for child in ast.iter_child_nodes(node):
        yield child
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            yield from iter_scope(child)


def collect_assignments(scope):
    """name -> list of (line, kind, value) for simple assignments in this scope."""
    found: dict[str, list] = {}
    for node in iter_scope(scope):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    found.setdefault(t.id, []).append((node.lineno, "assign", node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            found.setdefault(node.target.id, []).append((node.lineno, "assign", node.value))
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            found.setdefault(node.target.id, []).append((node.lineno, "aug", node.value))
    for items in found.values():
        items.sort(key=lambda x: x[0])
    return found


def analyse(node, assigns, top=False):
    """Return (is_dynamic, constant_text, how) for an expression that holds SQL."""
    if isinstance(node, ast.Constant):
        return (False, node.value, "") if isinstance(node.value, str) else (False, "", "")
    if isinstance(node, ast.JoinedStr):
        text = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        dynamic = any(isinstance(v, ast.FormattedValue) for v in node.values)
        return dynamic, text, "an f-string" if dynamic else ""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ld, lt, lh = analyse(node.left, assigns)
        rd, rt, rh = analyse(node.right, assigns)
        return ld or rd, lt + rt, lh or rh or ("string concatenation" if (ld or rd) else "")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        _, lt, _ = analyse(node.left, assigns)
        dynamic = not isinstance(node.right, ast.Constant)
        return dynamic, lt, "% formatting" if dynamic else ""
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            _, lt, _ = analyse(func.value, assigns)
            dynamic = any(not isinstance(a, ast.Constant) for a in node.args) or \
                any(not isinstance(k.value, ast.Constant) for k in node.keywords)
            return dynamic, lt, ".format()" if dynamic else ""
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        if name == "text" and node.args:
            return analyse(node.args[0], assigns, top)
        return (False, "", "") if top else (True, "", "a call result")
    if isinstance(node, ast.Name):
        items = [i for i in assigns.get(node.id, []) if i[0] < node.lineno]
        if not items:
            return (False, "", "") if top else (True, "", "a variable")
        dynamic, text, how = False, "", ""
        for _, kind, value in items:
            d, t, h = analyse(value, assigns)
            if kind == "assign":
                dynamic, text, how = d, t, h
            else:
                dynamic, text, how = dynamic or d, text + t, how or h
        return dynamic, text, how
    return (False, "", "") if top else (True, "", "an expression")


class SqlInjectionDetector(Detector):
    name = "sql_injection"

    def run(self, source_dir: Path, python_files: list[str]) -> list[Finding]:
        root = Path(source_dir)
        findings: list[Finding] = []
        for rel in python_files:
            try:
                source = (root / rel).read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError, ValueError, RecursionError):
                continue
            lines = source.splitlines()
            scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for scope in scopes:
                assigns = collect_assignments(scope)
                for node in iter_scope(scope):
                    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and node.func.attr in EXECUTE_METHODS and node.args):
                        continue
                    dynamic, text, how = analyse(node.args[0], assigns, top=True)
                    if dynamic and SQL_WORDS.search(text):
                        end = node.end_lineno or node.lineno
                        findings.append(Finding(
                            id=make_finding_id(self.name, rel, node.lineno, "sql-injection"),
                            title="Possible SQL injection",
                            category=Category.security,
                            severity=Severity.high,
                            confidence=Confidence.likely,
                            file=rel,
                            line_start=node.lineno,
                            line_end=end,
                            snippet="\n".join(lines[node.lineno - 1:end]),
                            detection_method="ast_rule",
                            message=f"sql-injection: the query passed to {node.func.attr}() is built with {how}; use a parameterised query",
                        ))
        return findings
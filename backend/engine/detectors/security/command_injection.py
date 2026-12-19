import ast
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, make_finding_id
from engine.detectors.security.sql_injection import analyse, collect_assignments, iter_scope

OS_SHELL_CALLS = {"system", "popen"}
SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}
SUBPROCESS_ALWAYS_SHELL = {"getoutput", "getstatusoutput"}


def import_maps(tree):
    """Map local names to modules (import x as y) and to (module, name) (from x import y)."""
    modules, names = {}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                modules[a.asname or a.name] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module in ("os", "subprocess"):
            for a in node.names:
                names[a.asname or a.name] = (node.module, a.name)
    return modules, names


def callee(call, modules, names):
    """Return (module, function) for os / subprocess calls, otherwise None."""
    f = call.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        module = modules.get(f.value.id)
        if module in ("os", "subprocess"):
            return module, f.attr
    if isinstance(f, ast.Name) and f.id in names:
        return names[f.id]
    return None


def uses_shell(module, func, call) -> bool:
    if module == "os":
        return func in OS_SHELL_CALLS
    if func in SUBPROCESS_ALWAYS_SHELL:
        return True
    if func in SUBPROCESS_CALLS:
        return any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                   for k in call.keywords)
    return False


class CommandInjectionDetector(Detector):
    name = "command_injection"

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
            modules, names = import_maps(tree)
            scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for scope in scopes:
                assigns = collect_assignments(scope)
                for node in iter_scope(scope):
                    if not isinstance(node, ast.Call):
                        continue
                    target = callee(node, modules, names)
                    if target is None or not uses_shell(*target, node):
                        continue
                    arg = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
                    if arg is None:
                        continue
                    dynamic, _, how = analyse(arg, assigns, top=True)
                    unresolved = isinstance(arg, ast.Name) and not [i for i in assigns.get(arg.id, []) if i[0] < arg.lineno]
                    label = f"{target[0]}.{target[1]}"
                    if dynamic:
                        severity, confidence = Severity.high, Confidence.likely
                        detail = f"the command passed to {label} is built with {how} and run through a shell; pass a list of arguments without shell=True"
                    elif unresolved:
                        severity, confidence = Severity.medium, Confidence.needs_review
                        detail = f"the command passed to {label} is a variable whose value is not known here and it runs through a shell; check that it never contains user input"
                    else:
                        continue
                    end = node.end_lineno or node.lineno
                    findings.append(Finding(
                        id=make_finding_id(self.name, rel, node.lineno, "command-injection"),
                        title="Possible command injection",
                        category=Category.security,
                        severity=severity,
                        confidence=confidence,
                        file=rel,
                        line_start=node.lineno,
                        line_end=end,
                        snippet="\n".join(lines[node.lineno - 1:end]),
                        detection_method="ast_rule",
                        message=f"command-injection: {detail}",
                    ))
        return findings
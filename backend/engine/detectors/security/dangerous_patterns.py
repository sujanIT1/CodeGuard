import ast
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, make_finding_id
from engine.detectors.security.sql_injection import analyse, collect_assignments, iter_scope

UNSAFE_LOADS = {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "cPickle.loads", "dill.loads", "dill.load"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
WEAK_HASHES = {"md5", "sha1"}


def import_maps(tree):
    modules, names = {}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    modules[a.asname] = a.name
                else:
                    modules[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                names[a.asname or a.name] = (node.module, a.name)
    return modules, names


def dotted(func, modules, names):
    """The full dotted name of a called function, following import aliases."""
    if isinstance(func, ast.Name):
        if func.id in modules:
            return modules[func.id]
        if func.id in names:
            return f"{names[func.id][0]}.{names[func.id][1]}"
        return func.id
    if isinstance(func, ast.Attribute):
        base = dotted(func.value, modules, names)
        return f"{base}.{func.attr}" if base else None
    return None


def keyword(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)


def is_const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


class DangerousPatternsDetector(Detector):
    name = "dangerous_patterns"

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
            flask = "flask" in modules.values() or any(m.split(".")[0] == "flask" for m, _ in names.values())
            scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]

            def add(node, rule, title, severity, confidence, message):
                end = node.end_lineno or node.lineno
                findings.append(Finding(
                    id=make_finding_id(self.name, rel, node.lineno, rule),
                    title=title, category=Category.security, severity=severity, confidence=confidence,
                    file=rel, line_start=node.lineno, line_end=end,
                    snippet="\n".join(lines[node.lineno - 1:end]),
                    detection_method="ast_rule", message=f"{rule}: {message}",
                ))

            for scope in scopes:
                assigns = collect_assignments(scope)
                for node in iter_scope(scope):
                    if isinstance(node, ast.Assign) and is_const(node.value, True):
                        for t in node.targets:
                            if flask and isinstance(t, ast.Attribute) and t.attr == "debug":
                                add(node, "debug-mode", "Debug mode enabled", Severity.medium, Confidence.likely,
                                    "debug mode is switched on; it can expose an interactive debugger and must be off in production")
                            if isinstance(t, ast.Name) and t.id == "DEBUG" and "settings" in rel.lower():
                                add(node, "debug-mode", "Debug mode enabled", Severity.medium, Confidence.likely,
                                    "DEBUG is set to True in a settings file; it must be off in production")
                    if not isinstance(node, ast.Call):
                        continue
                    d = dotted(node.func, modules, names)
                    if not d:
                        continue
                    if d in UNSAFE_LOADS or d in ("yaml.unsafe_load", "yaml.unsafe_load_all"):
                        add(node, "unsafe-deserialization", "Unsafe deserialization", Severity.medium, Confidence.needs_review,
                            f"{d}() can run arbitrary code if the data is untrusted; use a safe format such as JSON")
                    elif d in ("yaml.load", "yaml.load_all"):
                        loader = keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
                        loader_name = loader.attr if isinstance(loader, ast.Attribute) else loader.id if isinstance(loader, ast.Name) else None
                        if loader_name not in SAFE_YAML_LOADERS:
                            add(node, "unsafe-deserialization", "Unsafe deserialization", Severity.medium, Confidence.likely,
                                f"{d}() without a safe loader can construct arbitrary objects; use yaml.safe_load()")
                    elif d in ("eval", "exec") and node.args and not isinstance(node.args[0], ast.Constant):
                        dynamic, _, how = analyse(node.args[0], assigns, top=True)
                        if dynamic:
                            add(node, "dangerous-eval", "Dangerous use of " + d, Severity.high, Confidence.likely,
                                f"{d}() runs text built with {how}; avoid {d}() or use ast.literal_eval() for data")
                        else:
                            add(node, "dangerous-eval", "Dangerous use of " + d, Severity.medium, Confidence.needs_review,
                                f"{d}() runs code from a value that is not a literal; make sure it never contains user input")
                    elif d in ("hashlib.md5", "hashlib.sha1") or (
                            d == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                            and str(node.args[0].value).lower() in WEAK_HASHES):
                        if not is_const(keyword(node, "usedforsecurity"), False):
                            add(node, "weak-hash", "Weak hash algorithm", Severity.low, Confidence.needs_review,
                                "MD5 and SHA-1 are weak for security uses such as passwords; use SHA-256 or a password hash (bcrypt, argon2)")
                    elif d.endswith(".run") and flask and is_const(keyword(node, "debug"), True):
                        add(node, "debug-mode", "Debug mode enabled", Severity.medium, Confidence.likely,
                            "run(debug=True) enables the debugger; it must be off in production")
                    elif (d.startswith("requests.") and is_const(keyword(node, "verify"), False)) or d == "ssl._create_unverified_context":
                        add(node, "tls-verify-disabled", "TLS verification disabled", Severity.medium, Confidence.likely,
                            "certificate verification is switched off, so connections can be intercepted")
        return findings
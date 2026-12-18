import ast
import re
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, make_finding_id

# Words in a variable name that suggest it holds a secret.
SECRET_WORDS = {
    "password", "passwd", "pwd", "passphrase", "secret", "token",
    "apikey", "credential", "credentials",
}
# Two-word combinations such as api_key or private_key.
SECRET_PAIRS = {
    ("api", "key"), ("private", "key"), ("access", "key"),
    ("auth", "key"), ("encryption", "key"), ("signing", "key"),
}
# Words that show the variable names a setting but does not hold the secret itself.
IGNORE_WORDS = {
    "type", "url", "uri", "path", "file", "name", "field", "label", "header",
    "prefix", "suffix", "env", "endpoint", "placeholder", "hint", "length", "len",
    "expire", "expires", "expiry", "ttl", "pattern", "regex", "format",
    "algorithm", "help", "message", "msg", "error", "text", "title", "prompt", "hash",
}

# Well-known secret formats that are recognised whatever the variable is called.
TOKEN_PATTERNS = [
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]

MASKED = re.compile(r"[*xX#._\-]+")
TEMPLATE = re.compile(r"<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|\$[A-Za-z_][A-Za-z0-9_]*")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]*")


def split_words(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w]


def is_secret_name(name: str) -> bool:
    words = split_words(name)
    if any(w in IGNORE_WORDS for w in words):
        return False
    if any(w in SECRET_WORDS for w in words):
        return True
    return any((a, b) in SECRET_PAIRS for a, b in zip(words, words[1:]))


def looks_like_secret_value(value: str, name: str) -> bool:
    s = value.strip()
    if len(s) < 4:
        return False
    if MASKED.fullmatch(s) or TEMPLATE.fullmatch(s) or ENV_NAME.fullmatch(s):
        return False
    if s.lower() == name.lower():
        return False
    if len(s.split()) >= 3:  # looks like a sentence, not a secret
        return False
    return True


def target_name(target: ast.expr) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
            and isinstance(target.slice.value, str):
        return target.slice.value
    return None


def is_str(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def masked_snippet(lines: list[str], node: ast.expr) -> str:
    """The source line with the string literal replaced, so a secret is never stored."""
    first = lines[node.lineno - 1].encode("utf-8")[: node.col_offset]
    last = lines[node.end_lineno - 1].encode("utf-8")[node.end_col_offset:]
    return (first + b'"****"' + last).decode("utf-8", errors="replace")


class HardcodedSecretsDetector(Detector):
    name = "hardcoded_secrets"

    def run(self, source_dir: Path, python_files: list[str]) -> list[Finding]:
        root = Path(source_dir)
        findings: list[Finding] = []
        for rel in python_files:
            try:
                source = (root / rel).read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError, ValueError, RecursionError):
                continue  # unreadable or invalid files are reported by other detectors
            findings.extend(self._scan_tree(tree, source.splitlines(), rel))
        return findings

    def _scan_tree(self, tree, lines, rel) -> list[Finding]:
        findings: list[Finding] = []
        reported: set[tuple[int, int]] = set()

        def report_named(name: str, value_node: ast.Constant):
            key = (value_node.lineno, value_node.col_offset)
            if key in reported or not is_secret_name(name):
                return
            if not looks_like_secret_value(value_node.value, name):
                return
            reported.add(key)
            findings.append(self._finding(
                rel, lines, value_node, "hardcoded-secret", "Hardcoded secret",
                f"a string literal is assigned to '{name}' (value hidden)"))

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and is_str(node.value):
                for target in node.targets:
                    name = target_name(target)
                    if name:
                        report_named(name, node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None and is_str(node.value):
                name = target_name(node.target)
                if name:
                    report_named(name, node.value)
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg and is_str(kw.value):
                        report_named(kw.arg, kw.value)
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if k is not None and is_str(k) and is_str(v):
                        report_named(k.value, v)

        for node in ast.walk(tree):
            if is_str(node) and (node.lineno, node.col_offset) not in reported:
                for label, pattern in TOKEN_PATTERNS:
                    if pattern.search(node.value):
                        reported.add((node.lineno, node.col_offset))
                        findings.append(self._finding(
                            rel, lines, node, "secret-format", "Hardcoded secret",
                            f"a string literal matches the format of a {label} (value hidden)"))
                        break
        return findings

    def _finding(self, rel, lines, node, rule, title, detail) -> Finding:
        return Finding(
            id=make_finding_id(self.name, rel, node.lineno, rule),
            title=title,
            category=Category.security,
            severity=Severity.high,
            confidence=Confidence.likely,
            file=rel,
            line_start=node.lineno,
            line_end=node.end_lineno or node.lineno,
            snippet=masked_snippet(lines, node),
            detection_method="ast_rule",
            message=f"{rule}: {detail}",
        )

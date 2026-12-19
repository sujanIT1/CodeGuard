"""Steps 5.2 and 5.3: track tainted variables inside one function (or module level)
and build the evidence path source -> propagation -> sink.

Tracked: assignment, += , string concatenation, % formatting, f-strings,
str.format and a few pass-through calls (str, strip, lower, ...).
Limits: no loops/branch merging (statements are read in line order), no calls
between functions, function parameters are not treated as sources.
"""
import ast
from dataclasses import dataclass, field
from pathlib import Path

from app.schemas.finding import EvidenceStep
from engine.taint.rules import SINK_KINDS, dotted_name, is_sanitiser, sink_kind, source_label

PASS_FUNCS = {"str", "repr"}
PASS_METHODS = {"format", "strip", "lstrip", "rstrip", "lower", "upper", "replace",
                "join", "encode", "decode", "title"}
SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)
ALL_KINDS = frozenset(SINK_KINDS)


@dataclass
class Taint:
    steps: list[EvidenceStep]
    cleaned: frozenset = frozenset()  # sink kinds this value is already safe for


@dataclass
class TaintFlow:
    kind: str  # "sql", "command" or "code"
    file: str
    line: int  # sink line
    evidence: list[EvidenceStep] = field(default_factory=list)


def merge(parts: list[Taint]) -> Taint | None:
    parts = [p for p in parts if p is not None]
    if not parts:
        return None
    cleaned = frozenset.intersection(*(p.cleaned for p in parts))
    return Taint(parts[0].steps, cleaned)


class ScopeAnalyzer:
    def __init__(self, rel: str, lines: list[str]):
        self.rel, self.lines = rel, lines
        self.env: dict[str, Taint] = {}

    def step(self, role, line) -> EvidenceStep:
        code = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        return EvidenceStep(role=role, file=self.rel, line=line, code=code)

    def taint_of(self, node) -> Taint | None:
        label = source_label(node)
        if label:
            return Taint([self.step("source", node.lineno)])
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, ast.JoinedStr):
            return merge([self.taint_of(v.value) for v in node.values if isinstance(v, ast.FormattedValue)])
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return merge([self.taint_of(node.left), self.taint_of(node.right)])
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            return self.taint_of(node.value)
        if isinstance(node, ast.Call):
            inner = merge([self.taint_of(a) for a in node.args])
            safe = frozenset(k for k in SINK_KINDS if is_sanitiser(node, k))
            if safe:
                return Taint(inner.steps, inner.cleaned | safe) if inner else None
            name = dotted_name(node.func)
            if name in PASS_FUNCS:
                return inner
            if isinstance(node.func, ast.Attribute) and node.func.attr in PASS_METHODS:
                return merge([self.taint_of(node.func.value), inner])
        return None

    def assign(self, name, taint, line):
        if taint is None:
            self.env.pop(name, None)  # overwritten with a clean value
        else:
            self.env[name] = Taint(taint.steps + [self.step("propagation", line)], taint.cleaned)

    def run(self, nodes) -> list[TaintFlow]:
        flows = []
        for node in nodes:
            if isinstance(node, ast.Assign):
                t = self.taint_of(node.value)
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.assign(target.id, t, node.lineno)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
                self.assign(node.target.id, self.taint_of(node.value), node.lineno)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                if isinstance(node.op, ast.Add):
                    t = merge([self.env.get(node.target.id), self.taint_of(node.value)])
                    if t:
                        self.assign(node.target.id, t, node.lineno)
            elif isinstance(node, ast.Call):
                kind = sink_kind(node)
                if kind and node.args:
                    t = self.taint_of(node.args[0])
                    if t and kind not in t.cleaned:
                        flows.append(TaintFlow(kind, self.rel, node.lineno,
                                               t.steps + [self.step("sink", node.lineno)]))
        return flows


def iter_scope(scope):
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def analyze_source(source: str, rel: str) -> list[TaintFlow]:
    try:
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, ValueError, RecursionError):
        return []
    lines = source.splitlines()
    flows, seen = [], set()
    for scope in ast.walk(tree):
        if isinstance(scope, SCOPES):
            nodes = sorted((n for n in iter_scope(scope) if hasattr(n, "lineno")),
                           key=lambda n: (n.lineno, n.col_offset))
            for f in ScopeAnalyzer(rel, lines).run(nodes):
                if (f.line, f.kind) not in seen:
                    seen.add((f.line, f.kind))
                    flows.append(f)
    return flows


def analyze_project(source_dir: Path, python_files: list[str]) -> list[TaintFlow]:
    flows = []
    for rel in python_files:
        try:
            source = (Path(source_dir) / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        flows.extend(analyze_source(source, rel))
    return flows
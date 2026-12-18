import ast
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, get_snippet, make_finding_id


class SyntaxErrorDetector(Detector):
    """Finds Python files that cannot be parsed. Never executes any code."""

    name = "syntax"

    def run(self, source_dir: Path, python_files: list[str]) -> list[Finding]:
        root = Path(source_dir)
        findings: list[Finding] = []

        for rel in python_files:
            path = root / rel
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            try:
                ast.parse(source, filename=rel)
            except (SyntaxError, ValueError, RecursionError) as e:
                line_start = getattr(e, "lineno", None) or 1
                line_end = getattr(e, "end_lineno", None) or line_start
                if line_end < line_start:
                    line_end = line_start

                error_type = type(e).__name__
                detail = getattr(e, "msg", None) or str(e)

                findings.append(
                    Finding(
                        id=make_finding_id(self.name, rel, line_start, error_type),
                        title="Syntax error",
                        category=Category.programming_error,
                        severity=Severity.high,
                        confidence=Confidence.confirmed,
                        file=rel,
                        line_start=line_start,
                        line_end=line_end,
                        snippet=get_snippet(path, line_start, line_end),
                        detection_method="ast_parse",
                        message=f"{error_type}: {detail}",
                    )
                )

        return findings
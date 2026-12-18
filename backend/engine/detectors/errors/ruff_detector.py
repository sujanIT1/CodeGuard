import json
import re
import subprocess
import sys
from pathlib import Path

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, get_snippet, make_finding_id

SELECTED_RULES = "E9,F"
BATCH_SIZE = 200
TIMEOUT_SECONDS = 60

# Rules that are about code quality, not real mistakes.
QUALITY_RULES = {"F401", "F811", "F841", "F541"}
HIGH_RULES = {"F821", "F822", "F823"}

# A real Ruff rule code looks like F821 or E902. Ruff 0.17 reports syntax
# errors with the word "invalid-syntax", which does not match this pattern.
RULE_CODE = re.compile(r"^[A-Z]+[0-9]+$")

TITLES = {
    "F821": "Undefined name",
    "F822": "Undefined name in __all__",
    "F823": "Variable used before assignment",
    "F401": "Unused import",
    "F811": "Redefinition of unused name",
    "F841": "Unused variable",
    "F541": "f-string without placeholders",
}


class RuffError(Exception):
    """Raised when Ruff cannot run or returns unreadable output."""


class RuffDetector(Detector):
    name = "ruff"

    def run(self, source_dir: Path, python_files: list[str]) -> list[Finding]:
        root = Path(source_dir).resolve()
        findings: list[Finding] = []

        for i in range(0, len(python_files), BATCH_SIZE):
            batch = python_files[i : i + BATCH_SIZE]
            for item in self._run_ruff(root, batch):
                finding = self._to_finding(root, item)
                if finding is not None:
                    findings.append(finding)
        return findings

    def _run_ruff(self, root: Path, files: list[str]) -> list[dict]:
        command = [
            sys.executable, "-m", "ruff", "check",
            "--isolated",
            "--no-cache",
            "--output-format=json",
            f"--select={SELECTED_RULES}",
            "--",
            *files,
        ]
        try:
            result = subprocess.run(
                command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RuffError(f"Could not run Ruff: {e}")

        # Ruff exit codes: 0 = no problems, 1 = problems found, 2 = Ruff itself failed.
        if result.returncode not in (0, 1):
            raise RuffError(f"Ruff failed: {result.stderr.strip()[:300]}")
        try:
            data = json.loads(result.stdout or "[]")
        except json.JSONDecodeError:
            raise RuffError("Ruff returned output that is not valid JSON")
        return data if isinstance(data, list) else []

    def _to_finding(self, root: Path, item: dict) -> Finding | None:
        code = item.get("code")
        if not isinstance(code, str) or not RULE_CODE.match(code):
            return None  # syntax errors ("invalid-syntax") are reported by the syntax detector

        try:
            rel = Path(item["filename"]).resolve().relative_to(root).as_posix()
        except (KeyError, ValueError):
            return None

        location = item.get("location") or {}
        end_location = item.get("end_location") or {}
        line_start = location.get("row") or 1
        line_end = end_location.get("row") or line_start
        if line_end < line_start:
            line_end = line_start

        if code in QUALITY_RULES:
            category, severity = Category.code_quality, Severity.low
        elif code in HIGH_RULES:
            category, severity = Category.programming_error, Severity.high
        else:
            category, severity = Category.programming_error, Severity.medium

        return Finding(
            id=make_finding_id(self.name, rel, line_start, code),
            title=TITLES.get(code, f"Ruff rule {code}"),
            category=category,
            severity=severity,
            confidence=Confidence.likely,
            file=rel,
            line_start=line_start,
            line_end=line_end,
            snippet=get_snippet(root / rel, line_start, line_end),
            detection_method="ruff",
            message=f"{code}: {item.get('message', '')}",
        )
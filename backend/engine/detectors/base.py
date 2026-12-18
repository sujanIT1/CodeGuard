import hashlib
from abc import ABC, abstractmethod
from pathlib import Path

from app.schemas.finding import Finding


def make_finding_id(detector: str, file: str, line: int, rule: str) -> str:
    """Build a stable id, so the same problem always gets the same id."""
    raw = f"{detector}:{file}:{line}:{rule}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def get_snippet(path: Path, line_start: int, line_end: int) -> str:
    """Return the source lines line_start..line_end (1-based, inclusive)."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[max(line_start - 1, 0):line_end])


class Detector(ABC):
    """Every detector (errors and security) inherits from this class."""

    name: str = "base"

    @abstractmethod
    def run(self, source_dir: Path, python_files: list[str]) -> list[Finding]:
        """Analyse the files and return findings. Must never execute project code."""
        
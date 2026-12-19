from dataclasses import dataclass, field
from pathlib import Path

from app.schemas.finding import Finding
from engine.detectors.base import Detector
from engine.detectors.errors.ruff_detector import RuffDetector
from engine.detectors.errors.syntax import SyntaxErrorDetector
from engine.detectors.security.command_injection import CommandInjectionDetector
from engine.detectors.security.dangerous_patterns import DangerousPatternsDetector
from engine.detectors.security.hardcoded_secrets import HardcodedSecretsDetector
from engine.detectors.security.sql_injection import SqlInjectionDetector

# Every detector in the project is listed here. New detectors get added to this list.
DEFAULT_DETECTORS: list[type[Detector]] = [
    SyntaxErrorDetector,
    RuffDetector,
    HardcodedSecretsDetector,
    SqlInjectionDetector,
    CommandInjectionDetector,
    DangerousPatternsDetector,
]


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def run_scan(
    source_dir: Path,
    python_files: list[str],
    detectors: list[type[Detector]] | None = None,
) -> ScanResult:
    """Run every detector. If one fails, record a warning and continue with the rest."""
    result = ScanResult()

    for detector_class in detectors if detectors is not None else DEFAULT_DETECTORS:
        detector = detector_class()
        try:
            result.findings.extend(detector.run(source_dir, python_files))
        except Exception as e:  # one broken detector must not stop the whole scan
            result.warnings.append(f"Detector '{detector.name}' failed: {e}")

    result.findings.sort(key=lambda f: (f.file, f.line_start, f.id))
    return result
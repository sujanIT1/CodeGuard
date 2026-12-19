from dataclasses import dataclass, field
from pathlib import Path

from app.schemas.finding import Confidence, Finding
from engine.detectors.base import Detector
from engine.detectors.errors.ruff_detector import RuffDetector
from engine.detectors.errors.syntax import SyntaxErrorDetector
from engine.detectors.security.command_injection import CommandInjectionDetector
from engine.detectors.security.dangerous_patterns import DangerousPatternsDetector
from engine.detectors.security.hardcoded_secrets import HardcodedSecretsDetector
from engine.detectors.security.sql_injection import SqlInjectionDetector
from engine.taint.analyzer import analyze_project

# Every detector in the project is listed here. New detectors get added to this list.
DEFAULT_DETECTORS: list[type[Detector]] = [
    SyntaxErrorDetector,
    RuffDetector,
    HardcodedSecretsDetector,
    SqlInjectionDetector,
    CommandInjectionDetector,
    DangerousPatternsDetector,
]

TAINT_RULES = {"sql-injection": "sql", "command-injection": "command"}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def merge_taint(result: ScanResult, source_dir: Path, python_files: list[str]) -> None:
    """Upgrade SQL and command injection findings that have a proven source-to-sink path."""
    flows = analyze_project(source_dir, python_files)
    for i, f in enumerate(result.findings):
        kind = TAINT_RULES.get(f.message.split(":", 1)[0])
        if not kind:
            continue
        for flow in flows:
            if flow.kind == kind and flow.file == f.file and f.line_start <= flow.line <= f.line_end:
                result.findings[i] = f.model_copy(update={
                    "confidence": Confidence.confirmed,
                    "detection_method": "taint",
                    "evidence": flow.evidence,
                })
                break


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

    try:
        merge_taint(result, source_dir, python_files)
    except Exception as e:
        result.warnings.append(f"Taint analysis failed: {e}")

    result.findings.sort(key=lambda f: (f.file, f.line_start, f.id))
    return result
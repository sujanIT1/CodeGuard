from pathlib import Path

from app.services.detector import detect_project
from app.services.scanner import run_scan
from engine.evaluation import rule_of

DEMO = Path(__file__).resolve().parents[2] / "eval" / "demo_app"


def scan():
    return run_scan(DEMO, detect_project(DEMO)["python_files"])


def test_demo_app_has_the_expected_findings():
    result = scan()
    assert result.warnings == []
    rules = sorted(rule_of(f) for f in result.findings)
    assert rules == ["F401", "command-injection", "debug-mode", "hardcoded-secret",
                     "sql-injection", "sql-injection", "weak-hash"]


def test_demo_app_has_two_confirmed_findings_with_evidence():
    confirmed = [f for f in scan().findings if f.confidence.value == "confirmed"]
    assert len(confirmed) == 2
    assert all(len(f.evidence) == 3 for f in confirmed)


def test_demo_app_lists_its_dependency_file():
    assert detect_project(DEMO)["dependency_files"] == ["requirements.txt"]

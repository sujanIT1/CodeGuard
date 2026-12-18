import json
from pathlib import Path

from app.services.detector import detect_project
from app.services.scanner import run_scan
from engine.evaluation import evaluate

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "eval" / "project_errors"
TRUTH = ROOT / "eval" / "ground_truth" / "project_errors.json"


def scan_project():
    python_files = detect_project(PROJECT)["python_files"]
    return run_scan(PROJECT, python_files)


def test_all_ten_known_errors_are_found():
    expected = json.loads(TRUTH.read_text())["expected"]
    result = scan_project()
    ev = evaluate(result.findings, expected)

    print()
    print("true positives :", ev["true_positives"])
    print("false positives:", ev["false_positives"])
    print("false negatives:", ev["false_negatives"])
    print("precision      :", round(ev["precision"], 2))
    print("recall         :", round(ev["recall"], 2))
    print("f1             :", round(ev["f1"], 2))

    assert result.warnings == []
    assert ev["missing"] == [], f"errors that were not found: {ev['missing']}"
    assert ev["extra"] == [], f"findings that are not real errors: {ev['extra']}"
    assert ev["duplicates"] == 0
    assert ev["true_positives"] == 10


def test_clean_file_has_no_findings():
    result = scan_project()
    assert [f for f in result.findings if f.file == "clean.py"] == []

import json
from pathlib import Path

from app.services.detector import detect_project
from app.services.scanner import run_scan
from engine.evaluation import evaluate

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "eval" / "project_vuln"
TRUTH = ROOT / "eval" / "ground_truth" / "project_vuln.json"


def test_all_vulnerabilities_found_and_safe_code_ignored():
    expected = json.loads(TRUTH.read_text())["expected"]
    python_files = detect_project(PROJECT)["python_files"]
    result = run_scan(PROJECT, python_files)
    security = [f for f in result.findings if f.category.value == "security"]
    ev = evaluate(security, expected)

    print()
    for key in ("true_positives", "false_positives", "false_negatives"):
        print(key, ev[key])
    print("precision", round(ev["precision"], 2), "recall", round(ev["recall"], 2), "f1", round(ev["f1"], 2))

    assert result.warnings == []
    assert ev["missing"] == [], f"not found: {ev['missing']}"
    assert ev["extra"] == [], f"not real vulnerabilities: {ev['extra']}"
    assert ev["duplicates"] == 0
    assert ev["true_positives"] == 11
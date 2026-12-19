"""Step 8.4: run every evaluation project and record true/false positives and negatives.

Run from the backend folder:   python -m engine.run_eval
Ground truth comes from eval/ground_truth/<name>.json when it exists, otherwise from
"# EXPECT: rule-name" comments on the planted lines (written by hand, not by the tool).
"""
import json
import re
from pathlib import Path

from app.services.detector import detect_project
from app.services.scanner import run_scan
from engine.evaluation import evaluate

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "eval"
# project name -> categories that are evaluated (None = all findings)
PROJECTS = {
    "project_errors": None,
    "project_vuln": {"security"},
    "project_web": {"security"},
    "project_cli": {"security"},
    "project_secrets": {"security"},
    "project_clean": {"security"},
}
MARKER = re.compile(r"#\s*EXPECT:\s*(.+)$")


def load_expected(name: str) -> list[dict]:
    truth = EVAL / "ground_truth" / f"{name}.json"
    if truth.exists():
        return json.loads(truth.read_text())["expected"]
    expected = []
    root = EVAL / name
    for path in sorted(root.rglob("*.py")):
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            m = MARKER.search(line)
            if m:
                expected.append({"file": path.relative_to(root).as_posix(), "line": number,
                                 "rule": m.group(1).strip()})
    return expected


def evaluate_project(name: str) -> dict:
    root = EVAL / name
    result = run_scan(root, detect_project(root)["python_files"])
    categories = PROJECTS[name]
    findings = [f for f in result.findings if categories is None or f.category.value in categories]
    ev = evaluate(findings, load_expected(name))
    ev["project"] = name
    ev["warnings"] = result.warnings
    return ev


def summarise(results: list[dict]) -> dict:
    tp = sum(r["true_positives"] for r in results)
    fp = sum(r["false_positives"] for r in results)
    fn = sum(r["false_negatives"] for r in results)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": precision, "recall": recall, "f1": f1}


def pct(value: float, has_data: bool) -> str:
    return f"{value:.2f}" if has_data else "n/a"


def to_markdown(results: list[dict]) -> str:
    rows = ["| Project | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"]
    for r in results:
        rows.append(f"| {r['project']} | {r['true_positives']} | {r['false_positives']} | "
                    f"{r['false_negatives']} | "
                    f"{pct(r['precision'], r['true_positives'] + r['false_positives'] > 0)} | "
                    f"{pct(r['recall'], r['true_positives'] + r['false_negatives'] > 0)} | "
                    f"{pct(r['f1'], r['true_positives'] > 0)} |")
    t = summarise(results)
    rows.append(f"| **Total** | {t['true_positives']} | {t['false_positives']} | {t['false_negatives']} | "
                f"{t['precision']:.2f} | {t['recall']:.2f} | {t['f1']:.2f} |")
    notes = ["", "Mistakes (false positives = reported but not planted, false negatives = planted but missed):", ""]
    for r in results:
        for item in r["extra"]:
            notes.append(f"- FP {r['project']}: {item[0]} line {item[1]} ({item[2]})")
        for item in r["missing"]:
            notes.append(f"- FN {r['project']}: {item[0]} line {item[1]} ({item[2]})")
    return "\n".join(rows + notes) + "\n"


def main() -> None:
    results = [evaluate_project(name) for name in PROJECTS]
    text = to_markdown(results)
    print(text)
    (EVAL / "results.md").write_text("# Evaluation results\n\n" + text)
    print("Saved to eval/results.md")


if __name__ == "__main__":
    main()

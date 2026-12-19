"""Step 7.5: baseline run, patched run, comparison, and the four outcome labels."""
import shutil
import tempfile
from pathlib import Path

from app.services.runner import RunResult, run_pytest

TEST_FILE = "test_codeguard_security.py"  # the generated security test (added in 7.6)

LABELS = {
    "verified": "Verified: the security test fails before the fix and passes after it, and normal tests still pass.",
    "not_fixed": "Not fixed: the security test still fails after the fix.",
    "regression": "Regression: tests that passed before the fix fail after it.",
    "inconclusive": "Inconclusive: the result cannot be trusted either way.",
}


def classify(base_normal: RunResult, patch_normal: RunResult,
             base_sec: RunResult | None, patch_sec: RunResult | None) -> tuple[str, str]:
    """Compare the runs. Returns (label, reason)."""
    runs = [r for r in (base_normal, patch_normal, base_sec, patch_sec) if r is not None]
    if any(r.timed_out for r in runs):
        return "inconclusive", "a run hit the time limit"
    if (patch_normal.failed + patch_normal.errors > base_normal.failed + base_normal.errors
            or patch_normal.passed < base_normal.passed):
        return "regression", "normal tests passed before the fix and fail after it"
    if base_sec is None or patch_sec is None:
        return "inconclusive", "no security test is available for this finding"
    if base_sec.failed == 0:
        if base_sec.skipped:
            return "inconclusive", "the security test was skipped (it does not fit this function)"
        return "inconclusive", "the security test did not fail before the fix, so it does not prove the vulnerability"
    if patch_sec.failed or patch_sec.errors or patch_sec.passed == 0:
        return "not_fixed", "the hostile input still changes the query after the fix"
    return "verified", "security test failed before and passes after; normal tests unchanged"


def prepare(source_dir: Path, dest: Path, rel_file: str, text: str | None, test_src: str | None) -> Path:
    """Copy the project to dest. If text is given, it replaces rel_file (the patched version)."""
    shutil.copytree(source_dir, dest)
    if text is not None:
        (dest / rel_file).write_text(text, encoding="utf-8")
    if test_src:
        (dest / TEST_FILE).write_text(test_src, encoding="utf-8")
    return dest


def verify_change(source_dir: Path, change, test_src: str | None = None, run=run_pytest) -> dict:
    """Run the tests on a copy of the original and on a copy with the fix. Nothing real is modified."""
    runs: dict[str, RunResult] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for label, text in (("baseline", None), ("patched", change.patched_text)):
            d = prepare(Path(source_dir), Path(tmp) / label, change.file, text, test_src)
            runs[f"{label}_normal"] = run(d, [f"--ignore={TEST_FILE}"])
            if test_src:
                runs[f"{label}_security"] = run(d, [TEST_FILE])
    outcome, reason = classify(runs["baseline_normal"], runs["patched_normal"],
                               runs.get("baseline_security"), runs.get("patched_security"))
    return {"label": outcome, "meaning": LABELS[outcome], "reason": reason,
            "isolation": runs["baseline_normal"].isolation,
            "runs": {k: {**v.as_dict(), "output": v.output[-600:]} for k, v in runs.items()},
            "security_test": test_src}
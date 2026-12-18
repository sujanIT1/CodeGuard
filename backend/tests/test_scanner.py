from engine.detectors.base import Detector
from engine.detectors.errors.syntax import SyntaxErrorDetector
from app.services.scanner import run_scan


def write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


class BrokenDetector(Detector):
    name = "broken"

    def run(self, source_dir, python_files):
        raise RuntimeError("something went wrong")


def test_scan_combines_all_detectors(tmp_path):
    write(tmp_path, "bad.py", "def f(\n")
    write(tmp_path, "names.py", "def g():\n    return nope\n")
    write(tmp_path, "ok.py", "x = 1\n")

    result = run_scan(tmp_path, ["bad.py", "names.py", "ok.py"])

    assert result.warnings == []
    assert [f.file for f in result.findings] == ["bad.py", "names.py"]
    assert result.findings[0].detection_method == "ast_parse"
    assert result.findings[1].detection_method == "ruff"


def test_failing_detector_is_reported_as_warning(tmp_path):
    result = run_scan(tmp_path, [], detectors=[BrokenDetector])
    assert result.findings == []
    assert len(result.warnings) == 1
    assert "broken" in result.warnings[0]


def test_failing_detector_does_not_stop_the_others(tmp_path):
    write(tmp_path, "bad.py", "def f(\n")
    result = run_scan(
        tmp_path, ["bad.py"], detectors=[BrokenDetector, SyntaxErrorDetector]
    )
    assert len(result.findings) == 1
    assert len(result.warnings) == 1
import pytest

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import Detector, get_snippet, make_finding_id


class DummyDetector(Detector):
    name = "dummy"

    def run(self, source_dir, python_files):
        return [
            Finding(
                id=make_finding_id(self.name, "a.py", 1, "demo"),
                title="Demo",
                category=Category.programming_error,
                severity=Severity.low,
                confidence=Confidence.likely,
                file="a.py",
                line_start=1,
                line_end=1,
                snippet="x = 1",
                detection_method="dummy",
                message="demo finding",
            )
        ]


def test_base_class_cannot_be_used_directly():
    with pytest.raises(TypeError):
        Detector()


def test_subclass_returns_findings(tmp_path):
    findings = DummyDetector().run(tmp_path, ["a.py"])
    assert len(findings) == 1
    assert findings[0].detection_method == "dummy"


def test_finding_id_is_stable_and_unique():
    a = make_finding_id("ruff", "a.py", 3, "F821")
    assert a == make_finding_id("ruff", "a.py", 3, "F821")
    assert a != make_finding_id("ruff", "a.py", 4, "F821")


def test_get_snippet(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("one\ntwo\nthree\nfour\n")
    assert get_snippet(f, 2, 3) == "two\nthree"
    assert get_snippet(tmp_path / "missing.py", 1, 1) == ""
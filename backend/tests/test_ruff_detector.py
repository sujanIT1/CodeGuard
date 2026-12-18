from app.schemas.finding import Category, Severity
from engine.detectors.errors.ruff_detector import RuffDetector


def write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_undefined_name_is_a_programming_error(tmp_path):
    write(tmp_path, "a.py", "def f():\n    return missing_name\n")
    findings = RuffDetector().run(tmp_path, ["a.py"])
    assert len(findings) == 1
    f = findings[0]
    assert f.message.startswith("F821")
    assert f.category == Category.programming_error
    assert f.severity == Severity.high
    assert f.line_start == 2
    assert f.file == "a.py"
    assert "missing_name" in f.snippet
    assert f.detection_method == "ruff"


def test_unused_import_is_code_quality(tmp_path):
    write(tmp_path, "b.py", "import os\n\nx = 1\n")
    findings = RuffDetector().run(tmp_path, ["b.py"])
    assert len(findings) == 1
    assert findings[0].message.startswith("F401")
    assert findings[0].category == Category.code_quality
    assert findings[0].severity == Severity.low


def test_clean_file_has_no_findings(tmp_path):
    write(tmp_path, "ok.py", "def f(x):\n    return x + 1\n")
    assert RuffDetector().run(tmp_path, ["ok.py"]) == []


def test_project_ruff_config_is_ignored(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.ruff.lint]\nignore = ["F"]\n')
    write(tmp_path, "a.py", "def f():\n    return missing_name\n")
    findings = RuffDetector().run(tmp_path, ["a.py"])
    assert len(findings) == 1


def test_no_files_gives_no_findings(tmp_path):
    assert RuffDetector().run(tmp_path, []) == []


def test_syntax_error_file_is_left_to_the_syntax_detector(tmp_path):
    write(tmp_path, "bad.py", "def f(\n")
    assert RuffDetector().run(tmp_path, ["bad.py"]) == []
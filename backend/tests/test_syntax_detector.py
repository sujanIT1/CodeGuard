from app.schemas.finding import Category, Confidence, Severity
from engine.detectors.errors.syntax import SyntaxErrorDetector


def write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_valid_file_has_no_findings(tmp_path):
    write(tmp_path, "ok.py", "def f():\n    return 1\n")
    assert SyntaxErrorDetector().run(tmp_path, ["ok.py"]) == []


def test_missing_colon_is_reported(tmp_path):
    write(tmp_path, "bad.py", "def f()\n    return 1\n")
    findings = SyntaxErrorDetector().run(tmp_path, ["bad.py"])
    assert len(findings) == 1
    f = findings[0]
    assert f.file == "bad.py"
    assert f.line_start == 1
    assert f.category == Category.programming_error
    assert f.severity == Severity.high
    assert f.confidence == Confidence.confirmed
    assert f.detection_method == "ast_parse"
    assert "def f()" in f.snippet


def test_indentation_error_is_reported(tmp_path):
    write(tmp_path, "indent.py", "def f():\nreturn 1\n")
    findings = SyntaxErrorDetector().run(tmp_path, ["indent.py"])
    assert len(findings) == 1
    assert findings[0].line_start == 2
    assert "IndentationError" in findings[0].message


def test_only_bad_files_are_reported(tmp_path):
    write(tmp_path, "good.py", "x = 1\n")
    write(tmp_path, "pkg/bad.py", "print(\n")
    findings = SyntaxErrorDetector().run(tmp_path, ["good.py", "pkg/bad.py"])
    assert [f.file for f in findings] == ["pkg/bad.py"]


def test_null_byte_file_does_not_crash(tmp_path):
    (tmp_path / "weird.py").write_bytes(b"x = 1\x00\n")
    findings = SyntaxErrorDetector().run(tmp_path, ["weird.py"])
    assert len(findings) == 1
    assert findings[0].line_start >= 1
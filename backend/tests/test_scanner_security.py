from app.services.scanner import run_scan


def test_default_scan_includes_security_findings(tmp_path):
    (tmp_path / "a.py").write_text('password = "hunter2hunter2"\n')
    result = run_scan(tmp_path, ["a.py"])
    assert result.warnings == []
    assert [f.category.value for f in result.findings] == ["security"]
    assert "hunter2hunter2" not in result.findings[0].snippet
from app.services.detector import detect_project


def write(root, rel, content="x"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_python_project_detected(tmp_path):
    write(tmp_path, "app.py")
    write(tmp_path, "pkg/util.py")
    write(tmp_path, "requirements.txt")
    result = detect_project(tmp_path)
    assert result["is_python_project"] is True
    assert result["primary_language"] == "python"
    assert result["python_files"] == ["app.py", "pkg/util.py"]
    assert result["dependency_files"] == ["requirements.txt"]


def test_mixed_project_picks_most_common_language(tmp_path):
    write(tmp_path, "a.js")
    write(tmp_path, "b.js")
    write(tmp_path, "c.py")
    result = detect_project(tmp_path)
    assert result["primary_language"] == "javascript"
    assert result["is_python_project"] is True


def test_empty_project(tmp_path):
    result = detect_project(tmp_path)
    assert result["is_python_project"] is False
    assert result["primary_language"] is None
    assert result["python_files"] == []
import types

from app.services.runner import RunResult
from app.services.verifier import classify, verify_change

OK = RunResult(0, passed=3)
FAIL = RunResult(1, failed=3)


def test_classify_gives_the_four_labels():
    assert classify(OK, OK, FAIL, OK)[0] == "verified"
    assert classify(OK, OK, FAIL, FAIL)[0] == "not_fixed"
    assert classify(OK, RunResult(1, passed=2, failed=1), FAIL, OK)[0] == "regression"
    assert classify(OK, OK, OK, OK)[0] == "inconclusive"             # test never showed the bug
    assert classify(OK, OK, None, None)[0] == "inconclusive"         # no security test
    assert classify(OK, OK, RunResult(0, skipped=3), OK)[0] == "inconclusive"
    assert classify(OK, RunResult(-1, timed_out=True), FAIL, OK)[0] == "inconclusive"


def make_project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (src / "test_calc.py").write_text("from calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
    return src


def change(src, patched):
    return types.SimpleNamespace(file="calc.py", patched_text=patched,
                                 original_text=(src / "calc.py").read_text())


def test_a_fix_that_breaks_a_test_is_a_regression(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = make_project(tmp_path)
    res = verify_change(src, change(src, "def add(a, b):\n    return a - b\n"))
    assert res["label"] == "regression"
    assert res["runs"]["baseline_normal"]["passed"] == 1
    assert res["runs"]["patched_normal"]["failed"] == 1


def test_a_harmless_fix_without_security_test_is_inconclusive(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = make_project(tmp_path)
    res = verify_change(src, change(src, "def add(a, b):\n    return b + a\n"))
    assert res["label"] == "inconclusive"
    assert "no security test" in res["reason"]


def test_verifying_never_changes_the_real_project(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = make_project(tmp_path)
    before = (src / "calc.py").read_text()
    verify_change(src, change(src, "def add(a, b):\n    return 0\n"))
    assert (src / "calc.py").read_text() == before
    assert sorted(p.name for p in src.iterdir()) == ["calc.py", "test_calc.py"]
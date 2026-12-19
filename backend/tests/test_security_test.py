import shutil
import types
from pathlib import Path

from app.services.security_test import generate_sqli_test
from app.services.verifier import verify_change

VULN_DIR = Path(__file__).resolve().parents[2] / "eval" / "project_vuln"
OLD_CONCAT = "cur.execute(\"SELECT * FROM users WHERE name = '\" + username + \"'\")"
NEW_SAFE = 'cur.execute("SELECT * FROM users WHERE name = ?", (username,))'


def test_generator_builds_a_test_for_both_sql_findings():
    src = (VULN_DIR / "users.py").read_text()
    t1 = generate_sqli_test(src, "users.py", 11)      # find_user, string concatenation
    t2 = generate_sqli_test(src, "users.py", 18)      # find_by_id, f-string
    assert "mod.find_user(*args)" in t1 and "def test_hostile_input" in t1
    assert "mod.find_by_id(*args)" in t2


def test_generator_refuses_what_it_cannot_test():
    assert generate_sqli_test("def f(x):\n    return x\n", "a.py", 2) is None      # no connection
    assert generate_sqli_test("def f(:\n", "a.py", 1) is None                       # broken syntax
    assert generate_sqli_test("x = 1\n", "a.py", 1) is None                         # not in a function


def project(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(VULN_DIR, src)
    (src / "test_basic.py").write_text("import users\n\ndef test_token():\n    assert users.TOKEN_TYPE == 'bearer'\n")
    return src


def change(src, old, new, line):
    text = (src / "users.py").read_text()
    assert old in text
    return types.SimpleNamespace(file="users.py", patched_text=text.replace(old, new), line_start=line,
                                 original_text=text)


def run(src, ch):
    test_src = generate_sqli_test(ch.original_text, "users.py", ch.line_start)
    return verify_change(src, ch, test_src=test_src)


def test_good_fix_is_verified(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = project(tmp_path)
    res = run(src, change(src, OLD_CONCAT, NEW_SAFE, 11))
    assert res["label"] == "verified", res
    assert res["runs"]["baseline_security"]["failed"] > 0        # fails before the fix
    assert res["runs"]["patched_security"]["failed"] == 0        # passes after the fix
    assert res["runs"]["patched_normal"]["passed"] == res["runs"]["baseline_normal"]["passed"]


def test_fstring_fix_is_verified(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = project(tmp_path)
    old = 'query = f"SELECT * FROM users WHERE id = {user_id}"\n    cur.execute(query)'
    new = 'cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
    assert run(src, change(src, old, new, 18))["label"] == "verified"


def test_fake_fix_that_keeps_the_bug_is_not_fixed(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = project(tmp_path)
    bad = OLD_CONCAT.replace("+ username +", "+ username.strip() +")
    assert run(src, change(src, OLD_CONCAT, bad, 11))["label"] == "not_fixed"


def test_fix_that_breaks_a_normal_test_is_a_regression(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    src = project(tmp_path)
    ch = change(src, OLD_CONCAT, NEW_SAFE, 11)
    ch.patched_text = ch.patched_text.replace('TOKEN_TYPE = "bearer"', 'TOKEN_TYPE = "oops"')
    assert run(src, ch)["label"] == "regression"
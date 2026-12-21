import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import explain as explain_api
from app.main import app
from app.services.fixer import FixProposal
from app.services.validator import apply_fix, gate_only_allowed_lines, validate_fix

VULN = Path(__file__).resolve().parents[2] / "eval" / "project_vuln"
SQL_FINDING = {"file": "users.py", "message": "sql-injection: x", "line_start": 11, "line_end": 11}
CMD_FINDING = {"file": "system.py", "message": "command-injection: x", "line_start": 6, "line_end": 6}


@pytest.fixture
def project(tmp_path):
    dest = tmp_path / "proj"
    shutil.copytree(VULN, dest)
    return dest


def fix(start, end, code, imports=()):
    return FixProposal(line_start=start, line_end=end, replacement_code=code,
                       imports=list(imports), explanation="test")


def failed(result):
    return [g.name for g in result.gates if not g.passed]


SQL_GOOD = fix(11, 11, '    cur.execute("SELECT * FROM users WHERE name = ?", (username,))')
CMD_GOOD = fix(6, 6, '    subprocess.run(["ping", "-c", "1", host])')


def test_good_sql_fix_passes_all_gates(project):
    r = validate_fix(project, SQL_FINDING, SQL_GOOD)
    assert r.ok and len(r.gates) == 5


def test_good_command_fix_passes_all_gates(project):
    assert validate_fix(project, CMD_FINDING, CMD_GOOD).ok


def test_fix_that_keeps_the_vulnerability_is_rejected(project):
    bad = fix(11, 11, '    cur.execute("SELECT * FROM users WHERE name = \'" + username + "\'")')
    assert failed(validate_fix(project, SQL_FINDING, bad)) == ["finding_gone"]


def test_fix_that_breaks_syntax_is_rejected(project):
    r = validate_fix(project, SQL_FINDING, fix(11, 11, "    cur.execute(("))
    assert failed(r) == ["parses"]
    assert len(r.gates) == 1  # stops early


def test_fix_that_adds_undefined_name_is_rejected(project):
    r = validate_fix(project, SQL_FINDING, fix(11, 11, "    cur.execute(QUERY, (username,))"))
    assert failed(r) == ["no_new_ruff_errors"]


def test_unused_import_is_rejected(project):
    r = validate_fix(project, SQL_FINDING, fix(11, 11, SQL_GOOD.replacement_code, ["import shlex"]))
    assert failed(r) == ["no_new_ruff_errors"]


def test_used_import_is_added_after_existing_imports(project):
    code = '    cur.execute("SELECT * FROM users WHERE name = ?", (shlex.quote(username),))'
    text = (project / "users.py").read_text()
    patched, added = apply_fix(text, fix(11, 11, code, ["import shlex"]))
    assert added == ["import shlex"]
    assert patched.split("\n")[2] == "import shlex"  # right after import sqlite3
    assert validate_fix(project, SQL_FINDING, fix(11, 11, code, ["import shlex"])).ok


def test_existing_import_is_not_duplicated():
    patched, added = apply_fix("import os\nx = 1\n", fix(2, 2, "x = os.sep", ["import os"]))
    assert added == [] and patched.count("import os") == 1


def test_gate_rejects_changes_outside_the_range():
    original = "a = 1\nb = 2\nc = 3\n"
    patched = "a = 99\nb = 2\nc = 3\n"
    g = gate_only_allowed_lines(original, patched, fix(2, 2, "b = 2"), [])
    assert not g.passed and "outside" in g.detail


def test_gate_rejects_unexpected_inserted_lines():
    original = "a = 1\nb = 2\nc = 3\n"
    patched = "import evil\na = 1\nb = 2\nc = 3\n"
    assert not gate_only_allowed_lines(original, patched, fix(2, 2, "b = 2"), []).passed


def test_range_past_end_of_file_is_rejected(project):
    r = validate_fix(project, SQL_FINDING, fix(28, 40, "x = 1"))
    assert not r.ok


def test_validation_never_modifies_the_real_file(project):
    before = (project / "users.py").read_text()
    validate_fix(project, SQL_FINDING, SQL_GOOD)
    assert (project / "users.py").read_text() == before


@pytest.mark.parametrize("proposal,accepted", [(SQL_GOOD, True),
                                               (fix(11, 11, "    cur.execute(QUERY)"), False)])
def test_endpoint_reports_validation(monkeypatch, project, proposal, accepted):
    class FakeScan:
        class project:  # noqa: N801
            storage_path = str(project)

    class FakeDB:
        def get(self, model, key):
            return FakeScan

    monkeypatch.setattr(explain_api, "load_finding_and_context",
                        lambda db, scan_id, uid: (dict(SQL_FINDING, title="t", severity="high",
                                                       confidence="likely", evidence=[]), "ctx"))
    monkeypatch.setattr(explain_api, "propose_fix", lambda finding, context: proposal)
    monkeypatch.setattr(explain_api, "scan_for", lambda db, user, scan_id: None)  # ownership has its own tests
    app.dependency_overrides[explain_api.get_db] = lambda: FakeDB()
    try:
        r = TestClient(app).post("/scans/1/findings/abc/fix", json={"consent": True})
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 200
    body = r.json()
    assert body["accepted"] is accepted
    assert "WHERE name" in body["original_code"]
    assert [g["name"] for g in body["validation"]["gates"]][0] == "parses"


def test_fix_that_deletes_the_sql_call_is_rejected(project):
    # What a small model really did: kept the query string, dropped cur.execute(...)
    deleted = fix(17, 18, '    query = "SELECT * FROM users WHERE id = ?"')
    f = {"file": "users.py", "message": "sql-injection: x", "line_start": 18, "line_end": 18}
    r = validate_fix(project, f, deleted)
    assert not r.ok and "keeps_calls" in failed(r)


def test_fix_that_deletes_a_command_call_is_rejected(project):
    # What a small model really did: replaced two commands (6-7) with only one
    deleted = fix(6, 7, "    subprocess.run(['nslookup', host])")
    r = validate_fix(project, CMD_FINDING, deleted)
    assert not r.ok and failed(r) == ["keeps_calls"]


def test_keeps_calls_gate_is_skipped_for_other_rules(project):
    f = {"file": "system.py", "message": "dangerous-eval: x", "line_start": 11, "line_end": 11}
    r = validate_fix(project, f, fix(11, 11, "    return ast.literal_eval(expression)", ["import ast"]))
    gate = next(g for g in r.gates if g.name == "keeps_calls")
    assert gate.passed and "not applicable" in gate.detail

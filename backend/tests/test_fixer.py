import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.explainer import ExplainError
from app.services.fixer import propose_fix

FINDING = {"title": "Possible SQL injection", "severity": "high", "confidence": "confirmed",
           "file": "a.py", "line_start": 10, "line_end": 10, "message": "sql-injection: x",
           "evidence": []}
GOOD = {"line_start": 10, "line_end": 10,
        "replacement_code": '    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))',
        "imports": [], "explanation": "Uses a parameterised query.",
        "alternatives": ["Use an ORM"]}


def llm_returning(*replies):
    calls = []

    def llm(system, user):
        calls.append(user)
        return replies[min(len(calls) - 1, len(replies) - 1)]

    llm.calls = calls
    return llm


def fix_with(**changes):
    return propose_fix(FINDING, "10: code", llm_returning(json.dumps({**GOOD, **changes})))


def test_valid_fix_is_accepted():
    f = fix_with(imports=["import shlex", "from os import path"])
    assert (f.line_start, f.line_end) == (10, 10)
    assert f.imports == ["import shlex", "from os import path"]


def test_fenced_reply_is_accepted():
    llm = llm_returning("```json\n" + json.dumps(GOOD) + "\n```")
    assert propose_fix(FINDING, "c", llm).alternatives == ["Use an ORM"]


def test_invalid_reply_is_retried_once():
    llm = llm_returning("sorry", json.dumps(GOOD))
    assert propose_fix(FINDING, "c", llm).line_start == 10
    assert len(llm.calls) == 2


@pytest.mark.parametrize("changes", [
    {"line_start": 30, "line_end": 30},          # far from the finding
    {"line_start": 1, "line_end": 3},            # does not touch the finding
    {"line_start": 12, "line_end": 8},           # reversed
    {"line_start": 2, "line_end": 25},           # too many lines
    {"imports": ["os.system('rm -rf /')"]},      # not an import line
    {"imports": ["import os; os.system('x')"]},  # extra statement
    {"replacement_code": ""},
    {"line_start": 0},
])
def test_bad_fixes_are_rejected(changes):
    with pytest.raises(ExplainError):
        fix_with(**changes)


def test_extra_keys_are_rejected():
    with pytest.raises(ExplainError):
        fix_with(run_this="rm -rf /")


def test_endpoint_refuses_without_consent():
    r = TestClient(app).post("/scans/1/findings/abc/fix", json={"consent": False})
    assert r.status_code == 403
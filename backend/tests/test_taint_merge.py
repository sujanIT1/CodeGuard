from app.services.scanner import run_scan


def scan(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return run_scan(tmp_path, ["a.py"]).findings


def test_source_to_sink_is_confirmed_with_evidence(tmp_path):
    code = 'def f():\n    uid = request.args["id"]\n    cur.execute("SELECT " + uid)\n'
    f = [x for x in scan(tmp_path, code) if x.message.startswith("sql-injection")][0]
    assert f.confidence.value == "confirmed"
    assert f.detection_method == "taint"
    assert [s.role for s in f.evidence] == ["source", "propagation", "sink"]


def test_command_injection_is_confirmed(tmp_path):
    code = 'import os\ndef f():\n    os.system("ping " + input())\n'
    f = [x for x in scan(tmp_path, code) if x.message.startswith("command-injection")][0]
    assert f.confidence.value == "confirmed"


def test_parameter_based_finding_is_not_upgraded(tmp_path):
    code = 'def f(name):\n    cur.execute("SELECT " + name)\n'
    f = [x for x in scan(tmp_path, code) if x.message.startswith("sql-injection")][0]
    assert f.confidence.value == "likely"
    assert f.evidence == []
from pathlib import Path

from app.services.runner import docker_command, parse_summary, run_pytest


def test_docker_command_has_every_limit():
    cmd = " ".join(docker_command(Path("/tmp/x"), ["-q"], "n"))
    for flag in ("--network none", "--cpus 1", "--memory 512m", "--pids-limit 128",
                 "--read-only", "--cap-drop ALL", "/work:ro"):
        assert flag in cmd


def test_parse_summary_reads_the_last_line():
    out = "some output\n2 failed, 5 passed, 1 skipped in 0.1s"
    assert parse_summary(out) == {"passed": 5, "failed": 2, "errors": 0, "skipped": 1}


def test_local_runner_counts_tests_and_stops_slow_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEGUARD_RUNNER", "local")
    (tmp_path / "test_a.py").write_text("def test_ok():\n    assert True\n")
    r = run_pytest(tmp_path, [])
    assert r.passed == 1 and r.failed == 0
    assert "NOT sandboxed" in r.isolation

    (tmp_path / "test_a.py").write_text("import time\n\ndef test_slow():\n    time.sleep(30)\n")
    assert run_pytest(tmp_path, [], timeout=2).timed_out
from engine.detectors.security.command_injection import CommandInjectionDetector


def run(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return CommandInjectionDetector().run(tmp_path, ["a.py"])


def lines_of(findings):
    return sorted(f.line_start for f in findings)


def test_dynamic_shell_commands_are_found(tmp_path):
    code = (
        'import os\n'
        'import subprocess\n'
        'def f(name):\n'
        '    os.system("ls " + name)\n'                              # 4
        '    os.popen(f"cat {name}")\n'                              # 5
        '    subprocess.run("ls " + name, shell=True)\n'             # 6
        '    subprocess.call("echo %s" % name, shell=True)\n'        # 7
        '    cmd = "ping -c 1 " + name\n'
        '    subprocess.check_output(cmd, shell=True)\n'             # 9
        '    subprocess.Popen(f"tar {name}", shell=True)\n'          # 10
        '    subprocess.getoutput("ls " + name)\n'                   # 11
    )
    findings = run(tmp_path, code)
    assert lines_of(findings) == [4, 5, 6, 7, 9, 10, 11]
    assert findings[0].message.startswith("command-injection:")
    assert findings[0].confidence.value == "likely"
    assert findings[0].severity.value == "high"


def test_aliases_and_from_imports_are_followed(tmp_path):
    code = (
        'import subprocess as sp\n'
        'from os import system\n'
        'from subprocess import run\n'
        'def f(x):\n'
        '    sp.run("ls " + x, shell=True)\n'      # 5
        '    system("ls " + x)\n'                  # 6
        '    run("ls " + x, shell=True)\n'         # 7
    )
    assert lines_of(run(tmp_path, code)) == [5, 6, 7]


def test_unknown_command_variable_needs_review(tmp_path):
    code = (
        'import os\n'
        'import subprocess\n'
        'def g(cmd):\n'
        '    os.system(cmd)\n'                       # 4
        '    subprocess.run(cmd, shell=True)\n'      # 5
    )
    findings = run(tmp_path, code)
    assert lines_of(findings) == [4, 5]
    assert all(f.confidence.value == "needs_review" for f in findings)
    assert all(f.severity.value == "medium" for f in findings)


def test_safe_calls_are_ignored(tmp_path):
    code = (
        'import os\n'
        'import subprocess\n'
        'def f(name):\n'
        '    os.system("ls -l")\n'
        '    subprocess.run(["ls", name])\n'
        '    subprocess.run(["ls", "-l", name], shell=False)\n'
        '    subprocess.run("ls -l", shell=True)\n'
        '    subprocess.run(f"ls {name}")\n'
        '    cmd = "ls -l"\n'
        '    os.system(cmd)\n'
        '    print("x" + name)\n'
        '    other.system("ls " + name)\n'
    )
    assert run(tmp_path, code) == []


def test_invalid_files_are_skipped(tmp_path):
    (tmp_path / "bad.py").write_text("os.system(\n")
    assert CommandInjectionDetector().run(tmp_path, ["bad.py", "missing.py"]) == []
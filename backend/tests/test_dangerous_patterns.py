from engine.detectors.security.dangerous_patterns import DangerousPatternsDetector


def run(tmp_path, code, name="a.py"):
    (tmp_path / name).write_text(code)
    return DangerousPatternsDetector().run(tmp_path, [name])


def rules(findings):
    return sorted((f.line_start, f.message.split(":")[0]) for f in findings)


def test_unsafe_deserialization(tmp_path):
    code = (
        'import pickle\n'
        'import yaml\n'
        'from yaml import load\n'
        'def f(data):\n'
        '    pickle.loads(data)\n'                              # 5
        '    yaml.load(data)\n'                                 # 6
        '    yaml.load(data, Loader=yaml.Loader)\n'             # 7
        '    load(data, yaml.FullLoader)\n'                     # 8
        '    yaml.unsafe_load(data)\n'                          # 9
        '    yaml.load(data, Loader=yaml.SafeLoader)\n'
        '    yaml.safe_load(data)\n'
    )
    got = rules(run(tmp_path, code))
    assert got == [(5, "unsafe-deserialization"), (6, "unsafe-deserialization"),
                   (7, "unsafe-deserialization"), (8, "unsafe-deserialization"),
                   (9, "unsafe-deserialization")]


def test_eval_and_exec(tmp_path):
    code = (
        'import ast\n'
        'def f(x, y):\n'
        '    eval("1 + " + x)\n'            # 3 dynamic -> high
        '    exec(y)\n'                      # 4 unknown -> needs_review
        '    eval("1 + 1")\n'
        '    ast.literal_eval(x)\n'
    )
    findings = run(tmp_path, code)
    assert rules(findings) == [(3, "dangerous-eval"), (4, "dangerous-eval")]
    assert findings[0].severity.value == "high" and findings[0].confidence.value == "likely"
    assert findings[1].confidence.value == "needs_review"


def test_weak_hashes(tmp_path):
    code = (
        'import hashlib\n'
        'from hashlib import sha1\n'
        'def f(p):\n'
        '    hashlib.md5(p)\n'                                   # 4
        '    sha1(p)\n'                                          # 5
        '    hashlib.new("MD5", p)\n'                            # 6
        '    hashlib.md5(p, usedforsecurity=False)\n'
        '    hashlib.sha256(p)\n'
        '    hashlib.new("sha256", p)\n'
    )
    assert rules(run(tmp_path, code)) == [(4, "weak-hash"), (5, "weak-hash"), (6, "weak-hash")]


def test_debug_mode_needs_flask_or_settings_file(tmp_path):
    flask_code = (
        'from flask import Flask\n'
        'app = Flask(__name__)\n'
        'app.debug = True\n'            # 3
        'app.run(debug=True)\n'         # 4
        'app.run(debug=False)\n'
    )
    assert rules(run(tmp_path, flask_code)) == [(3, "debug-mode"), (4, "debug-mode")]
    assert run(tmp_path, "server.run(debug=True)\n") == []
    assert rules(run(tmp_path, "DEBUG = True\n", name="settings.py")) == [(1, "debug-mode")]
    assert run(tmp_path, "DEBUG = True\n", name="main.py") == []


def test_tls_verification_disabled(tmp_path):
    code = (
        'import requests\n'
        'import ssl\n'
        'requests.get(url, verify=False)\n'                # 3
        'ctx = ssl._create_unverified_context()\n'         # 4
        'requests.get(url)\n'
        'requests.get(url, verify=True)\n'
    )
    assert rules(run(tmp_path, code)) == [(3, "tls-verify-disabled"), (4, "tls-verify-disabled")]


def test_invalid_files_are_skipped(tmp_path):
    (tmp_path / "bad.py").write_text("eval(\n")
    assert DangerousPatternsDetector().run(tmp_path, ["bad.py", "missing.py"]) == []
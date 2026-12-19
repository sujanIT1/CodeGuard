import pytest

from engine.taint.analyzer import analyze_source

VULNERABLE = [
    ("sql", 'def f():\n    uid = request.args["id"]\n    cur.execute("SELECT * FROM t WHERE id = " + uid)\n'),
    ("sql", 'def f():\n    uid = request.args.get("id")\n    q = f"SELECT * FROM t WHERE id = {uid}"\n    cur.execute(q)\n'),
    ("sql", 'def f():\n    n = input("name")\n    q = "SELECT * FROM t WHERE n = \'{}\'".format(n)\n    cur.execute(q)\n'),
    ("sql", 'def f():\n    n = request.form["n"]\n    q = "SELECT * FROM t WHERE n = \'%s\'" % n\n    cur.execute(q)\n'),
    ("sql", 'def f():\n    a = request.args["a"]\n    b = a\n    c = b.strip()\n    cur.execute("SELECT " + c)\n'),
    ("sql", 'def f():\n    q = "SELECT * FROM t WHERE n = \'"\n    q += request.args["n"]\n    cur.execute(q)\n'),
    ("command", 'def f():\n    host = request.args["host"]\n    os.system("ping " + host)\n'),
    ("command", 'def f():\n    d = sys.argv[1]\n    subprocess.run(f"ls {d}", shell=True)\n'),
    ("code", 'def f():\n    e = input()\n    eval(e)\n'),
    ("command", 'x = input()\nos.popen(str(x))\n'),
]

SAFE = [
    'def f():\n    uid = int(request.args["id"])\n    cur.execute(f"SELECT * FROM t WHERE id = {uid}")\n',
    'def f():\n    uid = request.args["id"]\n    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))\n',
    'def f():\n    h = shlex.quote(request.args["host"])\n    os.system("ping " + h)\n',
    'def f():\n    u = request.args["u"]\n    u = "admin"\n    cur.execute("SELECT * FROM t WHERE n = \'" + u + "\'")\n',
    'def f(name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
    'def f():\n    subprocess.run(["ls", request.args["d"]])\n',
    'def f():\n    eval(ast.literal_eval(input()))\n',
    'def f():\n    cur.execute("SELECT 1")\n',
]


@pytest.mark.parametrize("kind,code", VULNERABLE)
def test_vulnerable_code_shows_full_path(kind, code):
    flows = analyze_source(code, "a.py")
    assert len(flows) == 1
    f = flows[0]
    assert f.kind == kind
    roles = [s.role for s in f.evidence]
    assert roles[0] == "source" and roles[-1] == "sink"
    assert all(r in ("source", "propagation", "sink") for r in roles)


@pytest.mark.parametrize("code", SAFE)
def test_sanitised_or_safe_code_shows_nothing(code):
    assert analyze_source(code, "a.py") == []


def test_evidence_has_lines_and_code():
    code = 'def f():\n    uid = request.args["id"]\n    cur.execute("S " + uid)\n'
    ev = analyze_source(code, "a.py")[0].evidence
    assert [(s.role, s.line) for s in ev] == [("source", 2), ("propagation", 2), ("sink", 3)]
    assert ev[0].code.startswith("uid = request.args")
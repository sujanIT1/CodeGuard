import ast

import pytest

from engine.taint.rules import is_sanitiser, sink_kind, source_label


def expr(code):
    return ast.parse(code).body[0].value


@pytest.mark.parametrize("code", [
    "input('x')", "request.args.get('q')", "request.args['q']", "request.form['n']",
    "request.get_json()", "request.GET.get('id')", "sys.argv[1]", "request.json['a']",
])
def test_sources_are_recognised(code):
    assert source_label(expr(code)) is not None


@pytest.mark.parametrize("code", ["'hello'", "name", "config.get('x')", "requests.get(url)", "int(5)"])
def test_non_sources_are_ignored(code):
    assert source_label(expr(code)) is None


@pytest.mark.parametrize("code,kind", [
    ("cur.execute(q)", "sql"), ("conn.executemany(q, rows)", "sql"),
    ("os.system(c)", "command"), ("os.popen(c)", "command"),
    ("subprocess.run(c, shell=True)", "command"), ("subprocess.getoutput(c)", "command"),
    ("eval(s)", "code"), ("exec(s)", "code"),
])
def test_sinks_are_recognised(code, kind):
    assert sink_kind(expr(code)) == kind


@pytest.mark.parametrize("code", [
    "subprocess.run(['ls'], shell=False)", "subprocess.run(['ls'])", "print(x)", "os.path.join(a, b)",
])
def test_safe_calls_are_not_sinks(code):
    assert sink_kind(expr(code)) is None


def test_sanitisers_depend_on_sink_kind():
    assert is_sanitiser(expr("shlex.quote(x)"), "command")
    assert not is_sanitiser(expr("shlex.quote(x)"), "sql")
    assert is_sanitiser(expr("int(x)"), "sql")
    assert is_sanitiser(expr("ast.literal_eval(x)"), "code")
    assert not is_sanitiser(expr("str(x)"), "command")
from engine.detectors.security.sql_injection import SqlInjectionDetector


def run(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return SqlInjectionDetector().run(tmp_path, ["a.py"])


def lines_of(findings):
    return sorted(f.line_start for f in findings)


def test_direct_patterns_are_found(tmp_path):
    code = (
        'def f(cur, name):\n'
        '    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n'   # 2 concat
        '    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n'        # 3 f-string
        '    cur.execute("SELECT * FROM users WHERE name = \'%s\'" % name)\n'      # 4 percent
        '    cur.execute("SELECT * FROM users WHERE name = \'{}\'".format(name))\n'  # 5 format
    )
    findings = run(tmp_path, code)
    assert lines_of(findings) == [2, 3, 4, 5]
    assert findings[0].message.startswith("sql-injection:")
    assert findings[0].category.value == "security"


def test_query_built_in_a_variable_is_found(tmp_path):
    code = (
        'def f(cur, name):\n'
        '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n'
        '    cur.execute(query)\n'
    )
    assert lines_of(run(tmp_path, code)) == [3]


def test_augmented_assignment_and_sqlalchemy_text(tmp_path):
    code = (
        'def f(cur, name, session):\n'
        '    q = "SELECT * FROM users"\n'
        '    q += " WHERE name = \'" + name + "\'"\n'
        '    cur.execute(q)\n'                                          # 4
        '    session.execute(text(f"DELETE FROM t WHERE id = {name}"))\n'  # 5
    )
    assert lines_of(run(tmp_path, code)) == [4, 5]


def test_safe_queries_are_ignored(tmp_path):
    code = (
        'def f(cur, name, sql, query_from_config):\n'
        '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
        '    cur.execute("SELECT * FROM users WHERE name = %s", (name,))\n'
        '    q = "SELECT * FROM users WHERE id = ?"\n'
        '    cur.execute(q, (1,))\n'
        '    cur.execute("SELECT 1" + " FROM dual")\n'
        '    cur.execute(f"SELECT * FROM users")\n'
        '    cur.execute(sql)\n'
        '    cur.execute(query_from_config)\n'
        '    executor.execute("run " + name)\n'
        '    cur.execute(build_query(name))\n'
    )
    assert run(tmp_path, code) == []


def test_invalid_files_are_skipped(tmp_path):
    (tmp_path / "bad.py").write_text("cur.execute(\n")
    assert SqlInjectionDetector().run(tmp_path, ["bad.py", "missing.py"]) == []
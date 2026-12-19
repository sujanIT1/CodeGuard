import db


def make_conn():
    conn = db.connect()
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice')")
    conn.execute("INSERT INTO users VALUES (2, 'bob')")
    return conn


def test_find_user_returns_the_matching_row():
    assert db.find_user(make_conn(), "alice") == [(1, "alice")]


def test_find_user_unknown_name_returns_nothing():
    assert db.find_user(make_conn(), "carol") == []


def test_find_by_id():
    assert db.find_by_id(make_conn(), 2) == [(2, "bob")]


def test_hash_password_is_stable():
    assert db.hash_password("x") == db.hash_password("x")

import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path


def read_config(path):
    return json.loads(Path(path).read_text())


def find_user(conn, user_id):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def count_rows(conn):
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def list_files(folder):
    result = subprocess.run(["ls", folder], capture_output=True, text=True)
    return result.stdout.splitlines()


def safe_eval(text):
    import ast
    return ast.literal_eval(text)


def open_db(path):
    return sqlite3.connect(path)

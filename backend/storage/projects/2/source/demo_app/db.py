import hashlib
import os
import sqlite3


def connect(path=":memory:"):
    return sqlite3.connect(path)


def find_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cur.fetchall()


def find_by_id(conn, user_id):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

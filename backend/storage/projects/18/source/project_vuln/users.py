import os
import sqlite3

DB_PASSWORD = "Sup3rS3cretPass"  # VULN hardcoded-secret
API_TOKEN = os.environ.get("API_TOKEN")  # SAFE
TOKEN_TYPE = "bearer"  # SAFE


def find_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + username + "'")  # VULN sql-injection
    return cur.fetchall()


def find_by_id(conn, user_id):
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cur.execute(query)  # VULN sql-injection
    return cur.fetchall()


def find_user_safe(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))  # SAFE
    return cur.fetchall()


def connect():
    return sqlite3.connect("app.db")  # SAFE

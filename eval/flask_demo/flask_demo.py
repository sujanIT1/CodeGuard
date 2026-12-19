import sqlite3


def find(conn):
    uid = request.args["id"]
    conn.cursor().execute("SELECT * FROM users WHERE id = " + uid)

import sqlite3

from flask import Flask, request

app = Flask(__name__)
DB = sqlite3.connect("app.db")


@app.route("/user")
def get_user():
    uid = request.args["id"]
    cur = DB.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)  # EXPECT: sql-injection
    return str(cur.fetchall())


@app.route("/user/safe")
def get_user_safe():
    uid = request.args["id"]
    cur = DB.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return str(cur.fetchall())


@app.route("/user/number")
def get_user_number():
    uid = int(request.args["id"])
    return str(DB.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall())


@app.route("/search")
def search():
    name = request.form["name"]
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return str(DB.execute(query).fetchall())  # EXPECT: sql-injection


@app.route("/order")
def order():
    sort = request.args.get("sort", "id")
    return str(DB.execute("SELECT * FROM orders ORDER BY %s" % sort).fetchall())  # EXPECT: sql-injection


def run_query(sql_text):
    return DB.execute("SELECT * FROM logs WHERE msg = '" + sql_text + "'")  # EXPECT: sql-injection


if __name__ == "__main__":
    app.run(debug=True)  # EXPECT: debug-mode

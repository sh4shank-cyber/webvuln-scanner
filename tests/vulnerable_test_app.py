"""
vulnerable_test_app.py — A DELIBERATELY vulnerable Flask app, used only to
validate that vulnscan.py correctly detects SQLi, XSS, and broken-auth
patterns. Never deploy this anywhere real.
"""

import sqlite3
from flask import Flask, request, render_template_string, make_response

app = Flask(__name__)

DB = "/tmp/vulntest.db"


def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    conn.execute("INSERT INTO users (username, password) VALUES ('admin', 'secret123')")
    conn.commit()
    conn.close()


HOME_PAGE = """
<html><body>
<h1>Vulnerable Test App</h1>
<ul>
  <li><a href="/search?q=test">Search (SQLi)</a></li>
  <li><a href="/greet?name=World">Greet (Reflected XSS)</a></li>
  <li><a href="/login">Login (Broken Auth)</a></li>
</ul>
</body></html>
"""


@app.route("/")
def home():
    return HOME_PAGE


@app.route("/search")
def search():
    # VULNERABLE: raw string interpolation into SQL query
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB)
    try:
        cur = conn.execute(f"SELECT username FROM users WHERE username = '{q}'")
        rows = cur.fetchall()
        result = f"<p>Results: {rows}</p>"
    except sqlite3.OperationalError as e:
        result = f"<p>Database error: {e}</p>"
    conn.close()
    return HOME_PAGE + result


@app.route("/greet")
def greet():
    # VULNERABLE: unescaped reflection of user input
    name = request.args.get("name", "")
    return f"<html><body><h1>Hello, {name}!</h1></body></html>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        # VULNERABLE: no CSRF token field
        return """
        <html><body>
        <form method="post" action="/login">
          <input type="text" name="username" placeholder="username">
          <input type="password" name="password" placeholder="password">
          <input type="submit" value="Login">
        </form>
        </body></html>
        """

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB)
    cur = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cur.fetchone()
    conn.close()

    if user is None:
        # VULNERABLE: reveals whether the username exists (enumeration)
        msg = "No such user."
    elif user[2] != password:
        msg = "Invalid password."
    else:
        msg = "Logged in!"
        resp = make_response(f"<p>{msg}</p>")
        # VULNERABLE: session cookie without HttpOnly/Secure flags
        resp.set_cookie("session", "fake-session-token")
        return resp

    return f"<p>{msg}</p>"


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5055, debug=False)

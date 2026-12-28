"""
Tiny Notes app (Flask + SQLite).

Security-fix exercise: the first commit in this repo is a deliberately
vulnerable version; each later commit fixes one OWASP Top 10 flaw.
This file is the final, fixed version.
"""
import os
import secrets
import sqlite3

from flask import Flask, g, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# fix #5: no hardcoded secret, and debug mode follows an env var
# (so it defaults to OFF and must be explicitly turned on for local dev)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.debug = os.environ.get("FLASK_DEBUG") == "1"

DB_PATH = "notes.db"


def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_db(exception=None):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL
        );
        """
    )
    db.commit()
    db.close()


PAGE = """
<h1>Notes</h1>
{% if user %}
  <p>Logged in as {{ user }} (<a href="/logout">logout</a>)</p>
  <form method="post" action="/notes">
    <input name="content" placeholder="New note">
    <button type="submit">Add</button>
  </form>
  <ul>
  {# fix #4: no |safe - Jinja2 autoescapes the content, so a note can #}
  {# only ever appear as text, never run as a <script> on the page   #}
  {% for note in notes %}
    <li>#{{ note['id'] }}: {{ note['content'] }}
      (<a href="/notes/{{ note['id'] }}">view</a>)</li>
  {% endfor %}
  </ul>
{% else %}
  <form method="post" action="/login">
    <input name="username" placeholder="Username">
    <input name="password" type="password" placeholder="Password">
    <button type="submit">Log in</button>
  </form>
  <p><a href="/register">Register</a></p>
{% endif %}
"""


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        db = get_db()
        # fix #2: store a salted hash, never the plain-text password
        hashed = generate_password_hash(request.form["password"])
        db.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (request.form["username"], hashed),
        )
        db.commit()
        return redirect("/")
    return """<form method="post">
        <input name="username" placeholder="Username">
        <input name="password" type="password" placeholder="Password">
        <button type="submit">Register</button>
        </form>"""


@app.route("/login", methods=["POST"])
def login():
    db = get_db()
    username = request.form["username"]
    password = request.form["password"]
    # fix #1: parameterized query - input is always treated as data, never as SQL
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    # fix #2: compare against the stored hash, not a plain-text value
    if user and check_password_hash(user["password"], password):
        session["user_id"] = user["id"]
        session["username"] = user["username"]
    return redirect("/")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/")
def index():
    db = get_db()
    user_id = session.get("user_id")
    notes = []
    if user_id:
        notes = db.execute("SELECT * FROM notes WHERE user_id = ?", (user_id,)).fetchall()
    return render_template_string(PAGE, user=session.get("username"), notes=notes)


@app.route("/notes", methods=["POST"])
def add_note():
    user_id = session.get("user_id")
    if not user_id:
        return redirect("/")
    db = get_db()
    # flaw #4: note content rendered with |safe later -> stored XSS
    db.execute(
        "INSERT INTO notes (user_id, content) VALUES (?, ?)",
        (user_id, request.form["content"]),
    )
    db.commit()
    return redirect("/")


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user_id = session.get("user_id")
    if not user_id:
        return "Not found", 404
    db = get_db()
    # fix #3: only return the note if it belongs to the logged-in user
    note = db.execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id)
    ).fetchone()
    if note is None:
        return "Not found", 404
    # fix #4: no |safe here either - same autoescaping applies
    return render_template_string(
        "<p>Note #{{ note['id'] }} (user_id {{ note['user_id'] }}): {{ note['content'] }}</p>",
        note=note,
    )


if __name__ == "__main__":
    init_db()
    # fix #5: debug comes from FLASK_DEBUG (off by default), never hardcoded on
    app.run(debug=app.debug)

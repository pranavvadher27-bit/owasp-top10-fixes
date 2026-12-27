"""
Flaw #4 (OWASP A03:2021 - Injection / XSS): note content was rendered
with the Jinja2 |safe filter, which turns off autoescaping. A note
containing a <script> tag would run in any browser that viewed it
(stored XSS). Fixed by removing |safe so Jinja2 escapes the content.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import app as app_module


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "notes.db"
    monkeypatch.setattr(app_module, "DB_PATH", str(db_path))
    app_module.init_db()
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as client:
        yield client


def register_and_login(client, username, password):
    client.post("/register", data={"username": username, "password": password})
    client.post("/login", data={"username": username, "password": password})


def test_script_tag_in_note_is_escaped_on_list_page(client):
    register_and_login(client, "alice", "alicepassword")
    payload = "<script>alert('xss')</script>"
    resp = client.post("/notes", data={"content": payload}, follow_redirects=True)

    assert b"<script>alert" not in resp.data
    assert b"&lt;script&gt;" in resp.data


def test_script_tag_in_note_is_escaped_on_detail_page(client):
    register_and_login(client, "alice", "alicepassword")
    payload = "<script>alert('xss')</script>"
    client.post("/notes", data={"content": payload})
    resp = client.get("/notes/1")

    assert b"<script>alert" not in resp.data
    assert b"&lt;script&gt;" in resp.data

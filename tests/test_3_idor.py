"""
Flaw #3 (OWASP A01:2021 - Broken Access Control / IDOR): /notes/<id>
returned any note by id, with no check that it belonged to the
logged-in user. One user could read another user's private notes
just by guessing/incrementing the id in the URL. Fixed by also
filtering on user_id.
"""
import os
import re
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


def test_user_cannot_view_another_users_note(client):
    register_and_login(client, "alice", "alicepassword")
    resp = client.post("/notes", data={"content": "alice's private note"}, follow_redirects=True)
    note_id = int(re.search(rb"#(\d+):", resp.data).group(1))
    client.get("/logout")

    register_and_login(client, "mallory", "malpassword")
    resp = client.get(f"/notes/{note_id}")
    assert resp.status_code == 404
    assert b"alice's private note" not in resp.data


def test_user_can_view_their_own_note(client):
    register_and_login(client, "alice", "alicepassword")
    resp = client.post("/notes", data={"content": "alice's private note"}, follow_redirects=True)
    note_id = int(re.search(rb"#(\d+):", resp.data).group(1))

    resp = client.get(f"/notes/{note_id}")
    assert resp.status_code == 200
    assert b"alice" in resp.data.lower() or b"private note" in resp.data

"""
Flaw #2 (OWASP A02:2021 - Cryptographic Failures): passwords were
stored in the database as plain text, so a stolen database leaks
every password directly. Fixed by storing a salted hash instead.
"""
import os
import sqlite3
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
        yield client, str(db_path)


def test_password_is_not_stored_in_plain_text(client):
    test_client, db_path = client
    test_client.post("/register", data={"username": "bob", "password": "bobpassword"})

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT password FROM users WHERE username = ?", ("bob",)).fetchone()
    db.close()

    assert row is not None
    assert row[0] != "bobpassword"
    # werkzeug hashes look like "pbkdf2:sha256:...$salt$hash"
    assert row[0].startswith("pbkdf2:") or row[0].startswith("scrypt:")


def test_login_with_correct_password_still_works(client):
    test_client, _ = client
    test_client.post("/register", data={"username": "bob", "password": "bobpassword"})
    resp = test_client.post(
        "/login",
        data={"username": "bob", "password": "bobpassword"},
        follow_redirects=True,
    )
    assert b"Logged in as bob" in resp.data

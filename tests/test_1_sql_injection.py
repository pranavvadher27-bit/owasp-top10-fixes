"""
Flaw #1 (OWASP A03:2021 - Injection): the login query was built with
string formatting, so a username like admin' -- could log in without
knowing the password. Fixed by using a parameterized query.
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


def register(client, username, password):
    return client.post("/register", data={"username": username, "password": password})


def test_sql_injection_login_is_blocked(client):
    register(client, "alice", "alicepassword")

    # classic SQL injection payload that used to bypass the password check
    resp = client.post(
        "/login",
        data={"username": "alice' --", "password": "anything"},
        follow_redirects=True,
    )
    assert b"Logged in as alice" not in resp.data


def test_correct_login_still_works(client):
    register(client, "alice", "alicepassword")
    resp = client.post(
        "/login",
        data={"username": "alice", "password": "alicepassword"},
        follow_redirects=True,
    )
    assert b"Logged in as alice" in resp.data

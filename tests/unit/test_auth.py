"""Unit and API tests for SurfaceLens user registration, login, and sessions."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from surfacelens.backend import database
from surfacelens.backend.api import app
from surfacelens.backend.auth import (
    SESSION_COOKIE_NAME,
    hash_password,
    resolve_session,
    verify_password,
)


@pytest.fixture()
def isolated_auth_db(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "auth_test.db"
    database.init_db(db_file)
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", db_file)
    return db_file


def test_password_hash_and_verify():
    hashed = hash_password("Sup3rS3cret!")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("Sup3rS3cret!", hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password("Sup3rS3cret!", "invalid-format") is False


def test_login_and_signup_pages_served():
    client = TestClient(app)

    login_resp = client.get("/login")
    assert login_resp.status_code == 200
    assert "text/html" in login_resp.headers["content-type"]
    assert "Sign in to SurfaceLens" in login_resp.text
    assert "/auth/login" in login_resp.text

    signup_resp = client.get("/signup")
    assert signup_resp.status_code == 200
    assert "text/html" in signup_resp.headers["content-type"]
    assert "Create your account" in signup_resp.text
    assert "/auth/signup" in signup_resp.text


def test_signup_login_logout_flow(isolated_auth_db):
    client = TestClient(app)

    # Unauthenticated /auth/me returns 401
    me_unauth = client.get("/auth/me")
    assert me_unauth.status_code == 401

    # Sign up creates account and sets session cookie
    signup = client.post(
        "/auth/signup",
        json={
            "name": "Alex Rivera",
            "email": "Alex@Example.com",
            "password": "Password123!",
        },
    )
    assert signup.status_code == 201
    body = signup.json()
    assert body["user"]["name"] == "Alex Rivera"
    assert body["user"]["email"] == "alex@example.com"
    assert body["token"]
    assert SESSION_COOKIE_NAME in signup.cookies

    # Duplicate email returns 409 Conflict
    dup = client.post(
        "/auth/signup",
        json={
            "name": "Alex Clone",
            "email": "alex@example.com",
            "password": "Password123!",
        },
    )
    assert dup.status_code == 409

    # /auth/me works with cookie
    me_cookie = client.get("/auth/me")
    assert me_cookie.status_code == 200
    assert me_cookie.json()["authenticated"] is True
    assert me_cookie.json()["user"]["email"] == "alex@example.com"

    # Logout clears session
    logout = client.post("/auth/logout")
    assert logout.status_code == 200
    assert client.get("/auth/me").status_code == 401

    # Bad password rejected
    bad_login = client.post(
        "/auth/login",
        json={"email": "alex@example.com", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Valid login issues token that works via Bearer header
    good_login = client.post(
        "/auth/login",
        json={"email": "alex@example.com", "password": "Password123!", "remember": False},
    )
    assert good_login.status_code == 200
    bearer_token = good_login.json()["token"]

    bare_client = TestClient(app)
    me_bearer = bare_client.get("/auth/me", headers={"Authorization": f"Bearer {bearer_token}"})
    assert me_bearer.status_code == 200
    assert me_bearer.json()["user"]["email"] == "alex@example.com"


def test_signup_rejects_invalid_email(isolated_auth_db):
    client = TestClient(app)
    resp = client.post(
        "/auth/signup",
        json={"name": "Alex", "email": "not-an-email", "password": "Password123!"},
    )
    assert resp.status_code == 400
    assert "valid email" in resp.json()["detail"].lower()


def test_expired_session_is_rejected_and_cleaned(isolated_auth_db):
    db_file = isolated_auth_db
    user = database.create_user(
        "user-expired",
        "Expired User",
        "expired@example.com",
        hash_password("Password123!"),
        db_path=db_file,
    )
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    database.create_session("expired-tok", user["user_id"], past_iso, db_path=db_file)

    assert resolve_session("expired-tok", db_path=db_file) is None

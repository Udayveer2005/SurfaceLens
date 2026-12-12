"""Unit and API tests for SurfaceLens user registration, login, and sessions."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from surfacelens.backend import database
from surfacelens.backend.api import app, findings_db, scans_db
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


def test_account_page_served():
    client = TestClient(app)
    resp = client.get("/account")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "Account &amp; Admin" in resp.text or "Account & Admin" in resp.text
    assert "/auth/account" in resp.text


def test_dashboard_has_clear_all_and_select_all_keywords():
    client = TestClient(app)
    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert "clearHistoryBtn" in resp.text
    assert "clearAllScans()" in resp.text
    assert "selectAllKeywordsCheckbox" in resp.text
    assert "selectAllKeywords(" in resp.text


def test_user_scan_isolation_and_clear_all(isolated_auth_db, monkeypatch):
    # Work on isolated in-memory scan dict so global scans aren't touched
    test_scans: dict = {}
    test_findings: dict = {}
    monkeypatch.setattr("surfacelens.backend.api.scans_db", test_scans)
    monkeypatch.setattr("surfacelens.backend.api.findings_db", test_findings)

    # Seed one legacy unowned scan
    test_scans["legacy-unowned"] = {
        "scan_id": "legacy-unowned",
        "user_id": None,
        "status": "completed",
        "phase": "deep",
        "target_url": "http://legacy.test",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 3,
    }

    client_a = TestClient(app)
    signup_a = client_a.post(
        "/auth/signup",
        json={"name": "Admin User", "email": "admin@test.com", "password": "Password123!"},
    )
    assert signup_a.status_code == 201
    user_a = signup_a.json()["user"]
    assert user_a["role"] == "admin"

    # Newly created user must NOT see unowned legacy scans
    list_a = client_a.get("/scans")
    assert list_a.status_code == 200
    assert list_a.json()["scans"] == []

    # Accessing unowned scan as logged-in user returns 404
    assert client_a.get("/scans/legacy-unowned").status_code == 404

    # Seed scans owned by User A and User B
    client_b = TestClient(app)
    signup_b = client_b.post(
        "/auth/signup",
        json={"name": "Member User", "email": "member@test.com", "password": "Password123!"},
    )
    assert signup_b.status_code == 201
    user_b = signup_b.json()["user"]
    assert user_b["role"] == "member"

    test_scans["scan-a1"] = {
        "scan_id": "scan-a1",
        "user_id": user_a["user_id"],
        "status": "completed",
        "phase": "deep",
        "target_url": "http://a1.test",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 1,
    }
    test_scans["scan-a2"] = {
        "scan_id": "scan-a2",
        "user_id": user_a["user_id"],
        "status": "completed",
        "phase": "deep",
        "target_url": "http://a2.test",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 2,
    }
    test_scans["scan-b1"] = {
        "scan_id": "scan-b1",
        "user_id": user_b["user_id"],
        "status": "completed",
        "phase": "deep",
        "target_url": "http://b1.test",
        "created_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "total_findings": 1,
    }

    assert {s["scan_id"] for s in client_a.get("/scans").json()["scans"]} == {"scan-a1", "scan-a2"}
    assert {s["scan_id"] for s in client_b.get("/scans").json()["scans"]} == {"scan-b1"}
    assert client_b.get("/scans/scan-a1").status_code == 404

    # User A clears all their scan history -> User B and unowned scan stay untouched
    cleared = client_a.delete("/scans")
    assert cleared.status_code == 200
    assert cleared.json()["deleted_count"] == 2
    assert client_a.get("/scans").json()["scans"] == []
    assert "scan-b1" in test_scans
    assert "legacy-unowned" in test_scans

    # Member cannot hit admin cleanup endpoint (403), Admin can (200)
    assert client_b.post("/admin/cleanup-orphan-scans").status_code == 403
    cleanup = client_a.post("/admin/cleanup-orphan-scans")
    assert cleanup.status_code == 200
    assert cleanup.json()["deleted_count"] == 1
    assert "legacy-unowned" not in test_scans


def test_account_settings_and_admin_endpoints(isolated_auth_db):
    admin_client = TestClient(app)
    s1 = admin_client.post(
        "/auth/signup",
        json={"name": "First Admin", "email": "first@test.com", "password": "Password123!"},
    )
    assert s1.status_code == 201

    member_client = TestClient(app)
    s2 = member_client.post(
        "/auth/signup",
        json={"name": "Second Member", "email": "second@test.com", "password": "Password123!"},
    )
    assert s2.status_code == 201
    second_id = s2.json()["user"]["user_id"]

    # Update profile
    prof = member_client.patch(
        "/auth/profile",
        json={"name": "Second Updated", "email": "second.new@test.com"},
    )
    assert prof.status_code == 200
    assert prof.json()["user"]["name"] == "Second Updated"
    assert prof.json()["user"]["email"] == "second.new@test.com"

    # Save preferences
    prefs = member_client.put(
        "/auth/preferences",
        json={
            "default_allowlist": "http://localhost:8000",
            "default_bundled_list": "api",
            "default_max_requests": 1000,
            "default_delay": 0.1,
            "default_max_pages": 25,
        },
    )
    assert prefs.status_code == 200
    assert prefs.json()["user"]["preferences"]["default_bundled_list"] == "api"
    assert prefs.json()["user"]["preferences"]["default_max_pages"] == 25

    # Change password
    bad_pw = member_client.post(
        "/auth/change-password",
        json={"current_password": "wrong", "new_password": "NewPassword123!"},
    )
    assert bad_pw.status_code == 401
    good_pw = member_client.post(
        "/auth/change-password",
        json={"current_password": "Password123!", "new_password": "NewPassword123!"},
    )
    assert good_pw.status_code == 200

    # Admin overview includes both users; member overview omits admin_overview
    assert "admin_overview" in admin_client.get("/auth/account").json()
    assert "admin_overview" not in member_client.get("/auth/account").json()

    # Admin promotes member
    promote = admin_client.patch(f"/admin/users/{second_id}/role", json={"role": "admin"})
    assert promote.status_code == 200
    assert promote.json()["user"]["role"] == "admin"

    # Delete account with new password
    del_resp = member_client.request("DELETE", "/auth/account", json={"password": "NewPassword123!"})
    assert del_resp.status_code == 200
    assert member_client.get("/auth/me").status_code == 401

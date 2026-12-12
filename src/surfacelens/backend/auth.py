"""Authentication helpers for SurfaceLens (PBKDF2 password hashing and SQLite sessions)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from surfacelens.backend import database

SESSION_COOKIE_NAME = "surfacelens_session"
SESSION_TTL_HOURS = 24 * 7
_PBKDF2_ITERATIONS = 120_000
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a random salt."""
    used_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        used_salt.encode("utf-8"),
        _PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${used_salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    try:
        algorithm, iter_str, salt, expected = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
    except ValueError:
        return False

    actual = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(actual, expected)


def validate_signup_input(name: str, email: str, password: str) -> tuple[str, str]:
    """Validate and normalize signup fields; raises ValueError on bad input."""
    clean_name = name.strip()
    clean_email = email.strip().lower()
    if len(clean_name) < 2:
        raise ValueError("Full name must be at least 2 characters")
    if not _EMAIL_RE.match(clean_email):
        raise ValueError("Enter a valid email address")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    return clean_name, clean_email


def register_user(
    name: str,
    email: str,
    password: str,
    db_path: Path | None = None,
) -> tuple[dict, str]:
    """Register a new user and issue an authenticated session token."""
    target_db = db_path or database.DEFAULT_DB_PATH
    clean_name, clean_email = validate_signup_input(name, email, password)
    if database.get_user_by_email(clean_email, db_path=target_db) is not None:
        raise FileExistsError("An account with this email already exists")

    user_id = str(uuid4())
    pw_hash = hash_password(password)
    try:
        user = database.create_user(user_id, clean_name, clean_email, pw_hash, db_path=target_db)
    except sqlite3.IntegrityError as exc:
        raise FileExistsError("An account with this email already exists") from exc

    token = issue_session(user_id, db_path=target_db)
    return user, token


def authenticate_user(
    email: str,
    password: str,
    remember: bool = True,
    db_path: Path | None = None,
) -> tuple[dict, str] | None:
    """Verify email/password and return (public_user, session_token), or None."""
    target_db = db_path or database.DEFAULT_DB_PATH
    user_row = database.get_user_by_email(email, db_path=target_db)
    if not user_row or not verify_password(password, user_row["password_hash"]):
        return None

    ttl_hours = SESSION_TTL_HOURS if remember else 12
    token = issue_session(user_row["user_id"], ttl_hours=ttl_hours, db_path=target_db)
    public_user = {
        "user_id": user_row["user_id"],
        "name": user_row["name"],
        "email": user_row["email"],
        "created_at": user_row["created_at"],
    }
    return public_user, token


def issue_session(
    user_id: str,
    ttl_hours: int = SESSION_TTL_HOURS,
    db_path: Path | None = None,
) -> str:
    """Create and persist a new random session token."""
    target_db = db_path or database.DEFAULT_DB_PATH
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    database.create_session(token, user_id, expires_at, db_path=target_db)
    return token


def resolve_session(token: str | None, db_path: Path | None = None) -> dict | None:
    """Return the user dict for a session token, or None."""
    if not token:
        return None
    return database.get_session_user(token, db_path=db_path or database.DEFAULT_DB_PATH)


def revoke_session(token: str | None, db_path: Path | None = None) -> bool:
    """Revoke an existing session token."""
    if not token:
        return False
    return database.delete_session(token, db_path=db_path or database.DEFAULT_DB_PATH)


def update_profile(
    user_id: str,
    name: str,
    email: str,
    db_path: Path | None = None,
) -> dict:
    """Update a user's display name and email."""
    target_db = db_path or database.DEFAULT_DB_PATH
    clean_name = name.strip()
    clean_email = email.strip().lower()
    if len(clean_name) < 2:
        raise ValueError("Full name must be at least 2 characters")
    if not _EMAIL_RE.match(clean_email):
        raise ValueError("Enter a valid email address")

    existing = database.get_user_by_email(clean_email, db_path=target_db)
    if existing and existing["user_id"] != user_id:
        raise FileExistsError("An account with this email already exists")

    updated = database.update_user_profile(user_id, clean_name, clean_email, db_path=target_db)
    if updated is None:
        raise ValueError("User not found")
    return updated


def change_password(
    user_id: str,
    current_password: str,
    new_password: str,
    db_path: Path | None = None,
) -> None:
    """Verify current_password and update the user's stored password hash."""
    target_db = db_path or database.DEFAULT_DB_PATH
    user_row = database.get_user_with_hash_by_id(user_id, db_path=target_db)
    if not user_row or not verify_password(current_password, user_row["password_hash"]):
        raise PermissionError("Current password is incorrect")
    if len(new_password) < 8:
        raise ValueError("New password must be at least 8 characters")
    if new_password == current_password:
        raise ValueError("New password must differ from current password")

    database.update_user_password(user_id, hash_password(new_password), db_path=target_db)


def save_preferences(
    user_id: str,
    preferences: dict,
    db_path: Path | None = None,
) -> dict:
    """Validate and save scan default preferences for a user."""
    target_db = db_path or database.DEFAULT_DB_PATH
    bundled = preferences.get("default_bundled_list", "small")
    if bundled not in ("small", "api"):
        bundled = "small"

    try:
        max_requests = max(50, min(10000, int(preferences.get("default_max_requests", 300))))
    except (TypeError, ValueError):
        max_requests = 300

    try:
        delay = max(0.0, min(5.0, float(preferences.get("default_delay", 0.25))))
    except (TypeError, ValueError):
        delay = 0.25

    try:
        max_pages = max(1, min(100, int(preferences.get("default_max_pages", 10))))
    except (TypeError, ValueError):
        max_pages = 10

    allowlist = str(preferences.get("default_allowlist", "")).strip()

    cleaned = {
        "default_allowlist": allowlist,
        "default_bundled_list": bundled,
        "default_max_requests": max_requests,
        "default_delay": delay,
        "default_max_pages": max_pages,
    }
    updated = database.update_user_preferences(user_id, cleaned, db_path=target_db)
    if updated is None:
        raise ValueError("User not found")
    return updated


def remove_account(
    user_id: str,
    password: str,
    db_path: Path | None = None,
) -> list[str]:
    """Verify password and permanently delete user, sessions, and owned scans."""
    target_db = db_path or database.DEFAULT_DB_PATH
    user_row = database.get_user_with_hash_by_id(user_id, db_path=target_db)
    if not user_row or not verify_password(password, user_row["password_hash"]):
        raise PermissionError("Password is incorrect")
    return database.delete_user_account(user_id, db_path=target_db)

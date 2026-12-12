"""
SQLite persistence layer for SurfaceLens.

Stores scan metadata and findings as JSON blobs. Keeps complex nested
Pydantic models serializable without requiring a full ORM mapping.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from surfacelens.correlation.models import CorrelatedFinding
from surfacelens.models import Finding

DEFAULT_DB_PATH = Path("surfacelens.db")


def _json_serial(obj: Any) -> Any:
    """JSON serializer for objects not natively serializable."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "value"):  # Enum
        return obj.value
    if hasattr(obj, "model_dump"):  # Pydantic
        return obj.model_dump(mode="json")
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _serialize(obj: Any) -> str:
    """Serialize a Python object (dict, list, Pydantic model) to JSON string."""
    if hasattr(obj, "model_dump"):
        return json.dumps(obj.model_dump(mode="json"), default=_json_serial)
    return json.dumps(obj, default=_json_serial)


def _deserialize_scan(row: Any) -> dict:
    """Reconstruct a scan dict from a stored JSON blob."""
    raw = row["data"] if hasattr(row, "__getitem__") else row
    data = json.loads(raw)
    if "created_at" in data and isinstance(data["created_at"], str):
        try:
            data["created_at"] = datetime.fromisoformat(data["created_at"])
        except Exception:
            pass
    if "completed_at" in data and isinstance(data["completed_at"], str):
        try:
            data["completed_at"] = datetime.fromisoformat(data["completed_at"])
        except Exception:
            pass
    return data


def _deserialize_findings(raw_json: str, phase: str) -> list:
    """Reconstruct findings from a stored JSON blob.

    Returns CorrelatedFinding objects for completed deep scans,
    Finding objects for recon-only scans. Falls back to dict if validation fails.
    """
    items = json.loads(raw_json)
    result = []
    for item in items:
        if isinstance(item, dict):
            try:
                if phase in ("deep", "completed", "stopped"):
                    result.append(CorrelatedFinding.model_validate(item))
                else:
                    result.append(Finding.model_validate(item))
            except Exception:
                result.append(item)
        else:
            result.append(item)
    return result


@contextmanager
def _connect(db_path: Path):
    """Context manager for a SQLite connection with WAL mode."""
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    """Safely add a missing column to an existing SQLite table."""
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")


def init_db(db_path: Path | None = None) -> Path:
    """Create the database and tables if they don't exist. Returns the db path."""
    target_db = db_path or DEFAULT_DB_PATH
    with _connect(target_db) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                user_id TEXT,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL,
                phase TEXT NOT NULL DEFAULT 'recon',
                created_at TEXT NOT NULL,
                completed_at TEXT,
                data TEXT NOT NULL
            )
        """)
        _ensure_column(conn, "scans", "user_id", "user_id TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                scan_id TEXT PRIMARY KEY,
                phase TEXT NOT NULL DEFAULT 'recon',
                data TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                preferences TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
        """)
        _ensure_column(conn, "users", "role", "role TEXT NOT NULL DEFAULT 'member'")
        _ensure_column(conn, "users", "preferences", "preferences TEXT NOT NULL DEFAULT '{}'")
        # Ensure the earliest existing account has admin role if no admin exists yet
        admin_exists = conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
        if admin_exists is None:
            first_user = conn.execute(
                "SELECT user_id FROM users ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if first_user is not None:
                conn.execute("UPDATE users SET role = 'admin' WHERE user_id = ?", (first_user["user_id"],))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
    return target_db


def save_scan(scan_id: str, scan_data: dict, db_path: Path | None = None) -> None:
    """Upsert scan metadata into SQLite."""
    target_db = db_path or DEFAULT_DB_PATH
    status = scan_data.get("status", "")
    if hasattr(status, "value"):
        status = status.value
    phase = scan_data.get("phase", "recon")
    target_url = scan_data.get("target_url", "")
    user_id = scan_data.get("user_id")
    created_at = scan_data.get("created_at", datetime.now(timezone.utc))
    if isinstance(created_at, datetime):
        created_at = created_at.isoformat()
    completed_at = scan_data.get("completed_at")
    if isinstance(completed_at, datetime):
        completed_at = completed_at.isoformat()

    data_json = _serialize(scan_data)

    with _connect(target_db) as conn:
        conn.execute("""
            INSERT INTO scans (scan_id, user_id, target_url, status, phase, created_at, completed_at, data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                user_id = excluded.user_id,
                target_url = excluded.target_url,
                status = excluded.status,
                phase = excluded.phase,
                completed_at = excluded.completed_at,
                data = excluded.data
        """, (scan_id, user_id, target_url, status, phase, created_at, completed_at, data_json))


def load_scan(scan_id: str, db_path: Path | None = None) -> dict | None:
    """Load a single scan by ID. Returns None if not found."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute("SELECT data FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return _deserialize_scan(row)


def list_scans(limit: int = 50, db_path: Path | None = None) -> list[dict]:
    """List recent scans, ordered by creation time descending."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT data FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_deserialize_scan(row) for row in rows]


def delete_scan(scan_id: str, db_path: Path | None = None) -> bool:
    """Delete a scan and its findings. Returns True if the scan existed."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        return cursor.rowcount > 0


def delete_scans_by_owner(user_id: str | None, db_path: Path | None = None) -> list[str]:
    """Delete all scans owned by user_id (or unowned scans if None). Returns deleted IDs."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        if user_id is None:
            rows = conn.execute("SELECT scan_id FROM scans WHERE user_id IS NULL").fetchall()
            conn.execute("DELETE FROM scans WHERE user_id IS NULL")
        else:
            rows = conn.execute("SELECT scan_id FROM scans WHERE user_id = ?", (user_id,)).fetchall()
            conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        return [row["scan_id"] for row in rows]


def save_findings(scan_id: str, findings: list, phase: str = "recon",
                  db_path: Path | None = None) -> None:
    """Upsert findings for a scan."""
    items = []
    for f in findings:
        if hasattr(f, "model_dump"):
            items.append(f.model_dump(mode="json"))
        elif isinstance(f, dict):
            items.append(f)
        else:
            items.append(str(f))

    data_json = json.dumps(items, default=_json_serial)

    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute("""
            INSERT INTO findings (scan_id, phase, data)
            VALUES (?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                phase = excluded.phase,
                data = excluded.data
        """, (scan_id, phase, data_json))


def load_findings(scan_id: str, db_path: Path | None = None) -> list | None:
    """Load findings for a scan. Returns None if not found."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute(
            "SELECT data, phase FROM findings WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if row is None:
            return None
        return _deserialize_findings(row["data"], row["phase"])


def _row_to_public_user(row: sqlite3.Row | dict) -> dict:
    prefs_raw = row["preferences"] if "preferences" in row.keys() else "{}"
    try:
        prefs = json.loads(prefs_raw) if isinstance(prefs_raw, str) else (prefs_raw or {})
    except Exception:
        prefs = {}
    role = row["role"] if "role" in row.keys() else "member"
    return {
        "user_id": row["user_id"],
        "name": row["name"],
        "email": row["email"],
        "role": role or "member",
        "preferences": prefs,
        "created_at": row["created_at"],
    }


def create_user(
    user_id: str,
    name: str,
    email: str,
    password_hash: str,
    created_at: str | None = None,
    role: str | None = None,
    db_path: Path | None = None,
) -> dict:
    """Insert a new user record into SQLite and return the public user dict."""
    ts = created_at or datetime.now(timezone.utc).isoformat()
    norm_email = email.strip().lower()
    target_db = db_path or DEFAULT_DB_PATH
    with _connect(target_db) as conn:
        assigned_role = role
        if assigned_role is None:
            existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
            assigned_role = "admin" if existing == 0 else "member"
        conn.execute(
            """
            INSERT INTO users (user_id, name, email, password_hash, role, preferences, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, name.strip(), norm_email, password_hash, assigned_role, "{}", ts),
        )
    return {
        "user_id": user_id,
        "name": name.strip(),
        "email": norm_email,
        "role": assigned_role,
        "preferences": {},
        "created_at": ts,
    }


def get_user_by_email(email: str, db_path: Path | None = None) -> dict | None:
    """Fetch a user row (including password_hash) by email."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute(
            "SELECT user_id, name, email, password_hash, role, preferences, created_at FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
        if row is None:
            return None
        res = _row_to_public_user(row)
        res["password_hash"] = row["password_hash"]
        return res


def get_user_by_id(user_id: str, db_path: Path | None = None) -> dict | None:
    """Fetch public user fields by user_id."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute(
            "SELECT user_id, name, email, role, preferences, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        return _row_to_public_user(row) if row else None


def get_user_with_hash_by_id(user_id: str, db_path: Path | None = None) -> dict | None:
    """Fetch full user record including password_hash by user_id."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute(
            "SELECT user_id, name, email, password_hash, role, preferences, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            return None
        res = _row_to_public_user(row)
        res["password_hash"] = row["password_hash"]
        return res


def update_user_profile(user_id: str, name: str, email: str, db_path: Path | None = None) -> dict | None:
    """Update a user's display name and email."""
    norm_email = email.strip().lower()
    clean_name = name.strip()
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute(
            "UPDATE users SET name = ?, email = ? WHERE user_id = ?",
            (clean_name, norm_email, user_id),
        )
    return get_user_by_id(user_id, db_path=db_path)


def update_user_password(user_id: str, password_hash: str, db_path: Path | None = None) -> None:
    """Update a user's password hash."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE user_id = ?",
            (password_hash, user_id),
        )


def update_user_preferences(user_id: str, preferences: dict, db_path: Path | None = None) -> dict | None:
    """Update a user's JSON scan preferences."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute(
            "UPDATE users SET preferences = ? WHERE user_id = ?",
            (json.dumps(preferences), user_id),
        )
    return get_user_by_id(user_id, db_path=db_path)


def update_user_role(user_id: str, role: str, db_path: Path | None = None) -> dict | None:
    """Update a user's role ('admin' or 'member')."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute("UPDATE users SET role = ? WHERE user_id = ?", (role, user_id))
    return get_user_by_id(user_id, db_path=db_path)


def list_all_users(db_path: Path | None = None) -> list[dict]:
    """List all users ordered by creation time ascending (for admin panel)."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT user_id, name, email, role, preferences, created_at FROM users ORDER BY created_at ASC"
        ).fetchall()
        return [_row_to_public_user(row) for row in rows]


def delete_user_account(user_id: str, db_path: Path | None = None) -> list[str]:
    """Delete a user, their sessions, and all scans they own. Returns deleted scan IDs."""
    deleted_scans = delete_scans_by_owner(user_id, db_path=db_path)
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
    return deleted_scans


def create_session(
    token: str,
    user_id: str,
    expires_at: str,
    created_at: str | None = None,
    db_path: Path | None = None,
) -> None:
    """Persist an authenticated session token in SQLite."""
    ts = created_at or datetime.now(timezone.utc).isoformat()
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO sessions (token, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (token, user_id, ts, expires_at),
        )


def get_session_user(token: str, db_path: Path | None = None) -> dict | None:
    """Look up a non-expired session and return the associated public user dict."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        row = conn.execute(
            """
            SELECT u.user_id, u.name, u.email, u.role, u.preferences, u.created_at, s.expires_at
            FROM sessions s
            JOIN users u ON u.user_id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if row is None:
            return None
        if row["expires_at"] <= now_iso:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None
        return _row_to_public_user(row)


def list_user_sessions(user_id: str, current_token: str | None = None, db_path: Path | None = None) -> list[dict]:
    """List non-expired sessions for a user with masked token prefixes."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?", (user_id, now_iso))
        rows = conn.execute(
            "SELECT token, created_at, expires_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        return [
            {
                "session_prefix": row["token"][:8] + "...",
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "is_current": (row["token"] == current_token),
            }
            for row in rows
        ]


def delete_other_sessions(user_id: str, current_token: str, db_path: Path | None = None) -> int:
    """Revoke all sessions for user_id except current_token. Returns count deleted."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        cursor = conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token != ?",
            (user_id, current_token),
        )
        return cursor.rowcount


def delete_session(token: str, db_path: Path | None = None) -> bool:
    """Delete a session token. Returns True if a session existed."""
    with _connect(db_path or DEFAULT_DB_PATH) as conn:
        cursor = conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        return cursor.rowcount > 0

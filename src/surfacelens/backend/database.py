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


def init_db(db_path: Path = DEFAULT_DB_PATH) -> Path:
    """Create the database and tables if they don't exist. Returns the db path."""
    with _connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL,
                phase TEXT NOT NULL DEFAULT 'recon',
                created_at TEXT NOT NULL,
                completed_at TEXT,
                data TEXT NOT NULL
            )
        """)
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
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
    return db_path


def save_scan(scan_id: str, scan_data: dict, db_path: Path = DEFAULT_DB_PATH) -> None:
    """Upsert scan metadata into SQLite."""
    # Serialize the full scan dict as JSON
    status = scan_data.get("status", "")
    if hasattr(status, "value"):
        status = status.value
    phase = scan_data.get("phase", "recon")
    target_url = scan_data.get("target_url", "")
    created_at = scan_data.get("created_at", datetime.now(timezone.utc))
    if isinstance(created_at, datetime):
        created_at = created_at.isoformat()
    completed_at = scan_data.get("completed_at")
    if isinstance(completed_at, datetime):
        completed_at = completed_at.isoformat()

    data_json = _serialize(scan_data)

    with _connect(db_path) as conn:
        conn.execute("""
            INSERT INTO scans (scan_id, target_url, status, phase, created_at, completed_at, data)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                target_url = excluded.target_url,
                status = excluded.status,
                phase = excluded.phase,
                completed_at = excluded.completed_at,
                data = excluded.data
        """, (scan_id, target_url, status, phase, created_at, completed_at, data_json))


def load_scan(scan_id: str, db_path: Path = DEFAULT_DB_PATH) -> dict | None:
    """Load a single scan by ID. Returns None if not found."""
    with _connect(db_path) as conn:
        row = conn.execute("SELECT data FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return _deserialize_scan(row)


def list_scans(limit: int = 50, db_path: Path = DEFAULT_DB_PATH) -> list[dict]:
    """List recent scans, ordered by creation time descending."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT data FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_deserialize_scan(row) for row in rows]


def delete_scan(scan_id: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    """Delete a scan and its findings. Returns True if the scan existed."""
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        # Findings cascade-deleted due to FK constraint
        return cursor.rowcount > 0


def save_findings(scan_id: str, findings: list, phase: str = "recon",
                  db_path: Path = DEFAULT_DB_PATH) -> None:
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

    with _connect(db_path) as conn:
        conn.execute("""
            INSERT INTO findings (scan_id, phase, data)
            VALUES (?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                phase = excluded.phase,
                data = excluded.data
        """, (scan_id, phase, data_json))


def load_findings(scan_id: str, db_path: Path = DEFAULT_DB_PATH) -> list | None:
    """Load findings for a scan. Returns None if not found."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT data, phase FROM findings WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if row is None:
            return None
        return _deserialize_findings(row["data"], row["phase"])


def create_user(
    user_id: str,
    name: str,
    email: str,
    password_hash: str,
    created_at: str | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict:
    """Insert a new user record into SQLite and return the public user dict."""
    ts = created_at or datetime.now(timezone.utc).isoformat()
    norm_email = email.strip().lower()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO users (user_id, name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, name.strip(), norm_email, password_hash, ts),
        )
    return {
        "user_id": user_id,
        "name": name.strip(),
        "email": norm_email,
        "created_at": ts,
    }


def get_user_by_email(email: str, db_path: Path = DEFAULT_DB_PATH) -> dict | None:
    """Fetch a user row (including password_hash) by email."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, name, email, password_hash, created_at FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: str, db_path: Path = DEFAULT_DB_PATH) -> dict | None:
    """Fetch public user fields by user_id."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, name, email, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def create_session(
    token: str,
    user_id: str,
    expires_at: str,
    created_at: str | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    """Persist an authenticated session token in SQLite."""
    ts = created_at or datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sessions (token, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (token, user_id, ts, expires_at),
        )


def get_session_user(token: str, db_path: Path = DEFAULT_DB_PATH) -> dict | None:
    """Look up a non-expired session and return the associated public user dict."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT u.user_id, u.name, u.email, u.created_at, s.expires_at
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
        return {
            "user_id": row["user_id"],
            "name": row["name"],
            "email": row["email"],
            "created_at": row["created_at"],
        }


def delete_session(token: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    """Delete a session token. Returns True if a session existed."""
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        return cursor.rowcount > 0

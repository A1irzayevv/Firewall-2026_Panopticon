"""Minimal SQLite storage for scan jobs, user accounts and login sessions."""

import hashlib
import re
import secrets
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.models import ScanResult, ScanStatus, ScanSummary

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    step TEXT NOT NULL,
    error TEXT,
    result_json TEXT,
    created_at TEXT NOT NULL,
    owner TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Only a SHA-256 of each session id is stored, so a leaked database can't be used to log in
CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
"""

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")


def normalize_username(name: str) -> str:
    return name.strip().lower()


def _session_hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


class ScanDB:
    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(self._conn()) as c, c:
            c.executescript(SCHEMA)
            # Databases from before authentication: add the column. Old rows keep NULL and are
            # visible to nobody, since every read below filters on owner.
            columns = {r["name"] for r in c.execute("PRAGMA table_info(scans)")}
            if "owner" not in columns:
                c.execute("ALTER TABLE scans ADD COLUMN owner TEXT")
            c.execute("CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner, created_at)")
            # Scans interrupted by a restart will never finish; don't leave them spinning
            c.execute(
                "UPDATE scans SET status = 'failed', step = 'done', "
                "error = 'Scan was interrupted by a server restart. Start it again.' "
                "WHERE status IN ('queued', 'running')"
            )

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # ---------- Users ----------

    def create_user(self, username: str, password_hash: str) -> str:
        """Add a user; raises ValueError for a bad or taken username."""
        name = normalize_username(username)
        if not USERNAME_RE.match(name):
            raise ValueError("Username must be 2-32 characters: letters, digits, '.', '_' or '-'")
        try:
            with closing(self._conn()) as c, c:
                c.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                    (name, password_hash, datetime.now(UTC).isoformat()),
                )
        except sqlite3.IntegrityError as e:
            raise ValueError(f"User '{name}' already exists") from e
        return name

    def password_hash(self, username: str) -> str | None:
        name = normalize_username(username)
        with closing(self._conn()) as c:
            row = c.execute(
                "SELECT password_hash FROM users WHERE username = ?", (name,)
            ).fetchone()
        return row["password_hash"] if row else None

    def set_password(self, username: str, password_hash: str) -> bool:
        """Change a password and end that user's sessions. False if there's no such user."""
        name = normalize_username(username)
        with closing(self._conn()) as c, c:
            cur = c.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?", (password_hash, name)
            )
            c.execute("DELETE FROM sessions WHERE username = ?", (name,))
        return cur.rowcount > 0

    def delete_user(self, username: str) -> bool:
        """Remove a user and their sessions. Their scans stay, visible to nobody."""
        with closing(self._conn()) as c, c:
            cur = c.execute("DELETE FROM users WHERE username = ?", (normalize_username(username),))
        return cur.rowcount > 0

    def list_users(self) -> list[str]:
        with closing(self._conn()) as c:
            return [r["username"] for r in c.execute("SELECT username FROM users ORDER BY 1")]

    def count_users(self) -> int:
        with closing(self._conn()) as c:
            row = c.execute("SELECT COUNT(*) AS n FROM users").fetchone()
        return int(row["n"])

    # ---------- Sessions ----------

    def create_session(self, username: str, lifetime: timedelta) -> str:
        """Start a session; returns the random session id for the cookie."""
        session_id = secrets.token_urlsafe(32)
        expires = datetime.now(UTC) + lifetime
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM sessions WHERE expires_at < ?", (datetime.now(UTC).isoformat(),))
            c.execute(
                "INSERT INTO sessions (id_hash, username, expires_at) VALUES (?,?,?)",
                (_session_hash(session_id), normalize_username(username), expires.isoformat()),
            )
        return session_id

    def session_user(self, session_id: str) -> str | None:
        """The username for a live session, or None if unknown or expired."""
        with closing(self._conn()) as c:
            row = c.execute(
                "SELECT username FROM sessions WHERE id_hash = ? AND expires_at > ?",
                (_session_hash(session_id), datetime.now(UTC).isoformat()),
            ).fetchone()
        return row["username"] if row else None

    def delete_session(self, session_id: str) -> None:
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM sessions WHERE id_hash = ?", (_session_hash(session_id),))

    # ---------- Scans ----------

    def create(self, sha256: str, *, owner: str) -> str:
        scan_id = uuid.uuid4().hex[:12]
        with closing(self._conn()) as c, c:
            c.execute(
                "INSERT INTO scans (id, sha256, status, step, created_at, owner) "
                "VALUES (?,?,?,?,?,?)",
                (scan_id, sha256, "queued", "queued", datetime.now(UTC).isoformat(), owner),
            )
        return scan_id

    def update(
        self,
        scan_id: str,
        *,
        status: str | None = None,
        step: str | None = None,
        error: str | None = None,
        result: ScanResult | None = None,
    ) -> None:
        fields: dict[str, str] = {}
        if status:
            fields["status"] = status
        if step:
            fields["step"] = step
        if error is not None:
            fields["error"] = error
        if result is not None:
            fields["result_json"] = result.model_dump_json()
        if not fields:
            return
        sets = ", ".join(f"{k} = ?" for k in fields)
        with closing(self._conn()) as c, c:
            c.execute(f"UPDATE scans SET {sets} WHERE id = ?", (*fields.values(), scan_id))

    def get(self, scan_id: str, *, owner: str) -> ScanStatus | None:
        """The scan, only if it belongs to owner (others' scans look like they don't exist)."""
        with closing(self._conn()) as c:
            row = c.execute(
                "SELECT * FROM scans WHERE id = ? AND owner = ?", (scan_id, owner)
            ).fetchone()
        return self._row(row) if row else None

    def find_done_by_sha(
        self, sha256: str, scanner_version: str | None = None, *, owner: str
    ) -> ScanStatus | None:
        """Owner's latest finished scan of this APK; with scanner_version, only by those rules."""
        with closing(self._conn()) as c:
            rows = c.execute(
                "SELECT * FROM scans WHERE sha256 = ? AND owner = ? AND status = 'done' "
                "ORDER BY created_at DESC LIMIT 20",
                (sha256, owner),
            ).fetchall()
        for row in rows:
            status = self._row(row)
            if scanner_version is None or (
                status.result and status.result.scanner_version == scanner_version
            ):
                return status
        return None

    def list_recent(self, limit: int = 20, *, owner: str) -> list[ScanSummary]:
        with closing(self._conn()) as c:
            rows = c.execute(
                "SELECT * FROM scans WHERE owner = ? AND status != 'failed' "
                "ORDER BY created_at DESC LIMIT ?",
                (owner, limit),
            ).fetchall()
        out: list[ScanSummary] = []
        seen: set[str] = set()
        for row in rows:
            if row["sha256"] in seen:  # one entry per APK
                continue
            seen.add(row["sha256"])
            s = self._row(row)
            summary = ScanSummary(id=s.id, status=s.status, created_at=row["created_at"])
            if s.result:
                r = s.result
                summary.file_name = r.app.file_name
                summary.app_name = r.app.app_name
                summary.package = r.app.package
                summary.grade = r.grade
                summary.overall_score = r.overall_score
                summary.findings = len(r.findings)
                summary.critical = sum(f.severity == "critical" for f in r.findings)
                summary.high = sum(f.severity == "high" for f in r.findings)
            out.append(summary)
        return out

    @staticmethod
    def _row(row: sqlite3.Row) -> ScanStatus:
        result = ScanResult.model_validate_json(row["result_json"]) if row["result_json"] else None
        return ScanStatus(
            id=row["id"],
            sha256=row["sha256"],
            status=row["status"],
            step=row["step"],
            error=row["error"],
            result=result,
        )

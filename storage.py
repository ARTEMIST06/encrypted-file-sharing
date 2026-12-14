"""SQLite metadata store.

Only metadata lives in the database. The ciphertext itself is a file on
disk named by an unguessable random id, and the download token is stored
only as a SHA-256 hash — a database leak does not hand out working
download links, the same reason passwords are hashed at rest.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id             TEXT PRIMARY KEY,
    original_name  TEXT NOT NULL,
    content_type   TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    nonce          BLOB NOT NULL,
    token_hash     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    max_downloads  INTEGER,
    download_count INTEGER NOT NULL DEFAULT 0
);
"""


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    """256 bits of entropy, URL-safe. Shown to the uploader exactly once."""
    return secrets.token_urlsafe(32)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FileStore:
    """Thread-safe-enough wrapper: one short-lived connection per call.

    SQLite connections are not shared across threads here; each method
    opens its own, which keeps Flask's threaded dev server safe without
    a connection pool. Fine for this scale, and honest about it.
    """

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def create(
        self,
        *,
        file_id: str,
        original_name: str,
        content_type: str,
        size_bytes: int,
        nonce: bytes,
        token: str,
        expires_at: datetime,
        max_downloads: int | None,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO files
                   (id, original_name, content_type, size_bytes, nonce,
                    token_hash, created_at, expires_at, max_downloads)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    file_id,
                    original_name,
                    content_type,
                    size_bytes,
                    nonce,
                    hash_token(token),
                    utcnow().isoformat(),
                    expires_at.isoformat(),
                    max_downloads,
                ),
            )

    def get(self, file_id: str) -> sqlite3.Row | None:
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM files WHERE id = ?", (file_id,)
            ).fetchone()

    def token_matches(self, row: sqlite3.Row, token: str | None) -> bool:
        if not token:
            return False
        # Constant-time comparison: a plain == leaks how many leading
        # characters matched through response timing.
        return secrets.compare_digest(row["token_hash"], hash_token(token))

    def record_download(self, file_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE files SET download_count = download_count + 1 WHERE id = ?",
                (file_id,),
            )

    def delete(self, file_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM files WHERE id = ?", (file_id,))

    def expired_ids(self, now: datetime | None = None) -> list[str]:
        now = now or utcnow()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id FROM files WHERE expires_at <= ?", (now.isoformat(),)
            ).fetchall()
        return [row["id"] for row in rows]


def expiry_from_hours(hours: float, now: datetime | None = None) -> datetime:
    return (now or utcnow()) + timedelta(hours=hours)

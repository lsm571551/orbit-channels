"""SQLite persistence for the service's per-channel sessions.

A service that only keeps voucher state in memory loses the latest signed
voucher when it restarts: the agent has moved on and the service can no longer
settle what it already delivered. ``SessionStore`` writes the latest accepted
voucher (and the request/settlement counters) to a SQLite file on every change,
so a restarted :class:`orbit_channels.server.Paywall` resumes exactly where it
stopped — it will not double-count the last request (the same nonce is still
rejected) and it can still settle the last voucher it accepted.

Only the Python standard library is used (``sqlite3``).
"""

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    channel_id        TEXT PRIMARY KEY,
    cumulative        INTEGER NOT NULL,
    nonce             INTEGER NOT NULL,
    settled           INTEGER NOT NULL,
    requests          INTEGER NOT NULL,
    latest_cumulative INTEGER,
    latest_nonce      INTEGER,
    latest_signature  BLOB,
    closed            INTEGER NOT NULL DEFAULT 0,
    closing           INTEGER NOT NULL DEFAULT 0,
    close_until       INTEGER,
    expires_at        INTEGER,
    updated_at        REAL NOT NULL
)
"""


class SessionStore:
    """A tiny, thread-safe SQLite store keyed by channel id."""

    def __init__(self, path: str) -> None:
        self.path = str(path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def save(self, session: Any) -> None:
        """Insert or update one session (duck-typed: ``server.Session``)."""
        latest = getattr(session, "latest", None)
        row = (
            session.channel_id,
            int(session.cumulative),
            int(session.nonce),
            int(session.settled),
            int(session.requests),
            int(latest.cumulative) if latest is not None else None,
            int(latest.nonce) if latest is not None else None,
            bytes(latest.signature) if latest is not None else None,
            1 if session.closed else 0,
            1 if getattr(session, "closing", False) else 0,
            getattr(session, "close_until", None),
            getattr(session, "expires_at", None),
            time.time(),
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions (
                    channel_id, cumulative, nonce, settled, requests,
                    latest_cumulative, latest_nonce, latest_signature,
                    closed, closing, close_until, expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(channel_id) DO UPDATE SET
                    cumulative = excluded.cumulative,
                    nonce = excluded.nonce,
                    settled = excluded.settled,
                    requests = excluded.requests,
                    latest_cumulative = excluded.latest_cumulative,
                    latest_nonce = excluded.latest_nonce,
                    latest_signature = excluded.latest_signature,
                    closed = excluded.closed,
                    closing = excluded.closing,
                    close_until = excluded.close_until,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                row,
            )
            self._conn.commit()

    def load_all(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM sessions").fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

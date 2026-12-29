"""SHA-256 hash-chained SQLite audit ledger for tamper-evident agent governance."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone

from briefing_ops.models import AuditEvent

GENESIS_HASH = "0" * 64
_DB_LOCKS: dict[int, threading.RLock] = {}
_DB_LOCKS_GUARD = threading.Lock()


def get_conn_lock(conn: sqlite3.Connection) -> threading.RLock:
    """Return a shared reentrant lock per sqlite3.Connection object."""
    key = id(conn)
    with _DB_LOCKS_GUARD:
        lock = _DB_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _DB_LOCKS[key] = lock
        return lock


def _compute_hash(
    timestamp: str,
    event_type: str,
    actor: str,
    role: str,
    account_id: str | None,
    detail: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "role": role,
            "account_id": account_id or "",
            "detail": detail,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only hash-chained audit ledger persisted in SQLite with transaction locking."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._lock = get_conn_lock(conn)

    def append_event(
        self,
        event_type: str,
        actor: str,
        role: str,
        detail: str,
        account_id: str | None = None,
    ) -> AuditEvent:
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE;")
            try:
                last = self.conn.execute(
                    "SELECT event_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1;"
                ).fetchone()
                prev_hash = last["event_hash"] if last else GENESIS_HASH
                ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
                ev_hash = _compute_hash(ts, event_type, actor, role, account_id, detail, prev_hash)
                cur = self.conn.execute(
                    """
                    INSERT INTO audit_ledger
                    (timestamp, event_type, actor, role, account_id, detail, prev_hash, event_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, event_type, actor, role, account_id, detail, prev_hash, ev_hash),
                )
                self.conn.commit()
                return AuditEvent(
                    seq_id=int(cur.lastrowid),
                    timestamp=ts,
                    event_type=event_type,
                    actor=actor,
                    role=role,
                    account_id=account_id,
                    detail=detail,
                    prev_hash=prev_hash,
                    event_hash=ev_hash,
                )
            except Exception:
                self.conn.rollback()
                raise

    def fetch_events(self, limit: int = 200) -> list[AuditEvent]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM audit_ledger ORDER BY seq_id ASC LIMIT ?;",
                (max(1, min(limit, 1000)),),
            ).fetchall()
        return [
            AuditEvent(
                seq_id=r["seq_id"],
                timestamp=r["timestamp"],
                event_type=r["event_type"],
                actor=r["actor"],
                role=r["role"],
                account_id=r["account_id"],
                detail=r["detail"],
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
            )
            for r in rows
        ]

    def verify_chain(self) -> tuple[bool, int, str, int | None]:
        """Return (valid, total_rows, head_hash, first_broken_seq_id)."""
        with self._lock:
            rows = self.conn.execute("SELECT * FROM audit_ledger ORDER BY seq_id ASC;").fetchall()
        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return False, len(rows), head_hash, int(r["seq_id"])
            recomputed = _compute_hash(
                r["timestamp"],
                r["event_type"],
                r["actor"],
                r["role"],
                r["account_id"],
                r["detail"],
                r["prev_hash"],
            )
            if recomputed != r["event_hash"]:
                return False, len(rows), head_hash, int(r["seq_id"])
            expected_prev = r["event_hash"]
            head_hash = r["event_hash"]
        return True, len(rows), head_hash, None

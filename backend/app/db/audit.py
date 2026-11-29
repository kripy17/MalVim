"""MalVim Cryptographically Signed Immutable Audit Log.

Provides an append-only, tamper-evident SQLite audit log recording every session creation,
file detonation, export, and administrative action with HMAC-SHA256 signatures.
Zero external database dependencies; uses Python standard library sqlite3 in WAL mode.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

from ..core.config import settings

logger = logging.getLogger("malvim.db.audit")


def compute_audit_hmac(
    timestamp: float,
    user_id: str,
    action: str,
    endpoint: str,
    status_code: int,
    secret: str = settings.JWT_SECRET,
) -> str:
    """Calculate tamper-evident HMAC-SHA256 signature for an audit log entry."""
    message = f"{timestamp}:{user_id}:{action}:{endpoint}:{status_code}"
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class AuditLogger:
    """Tamper-evident append-only audit logger backed by SQLite."""

    _instance: AuditLogger | None = None

    def __init__(self, db_path: Path | str | None = None) -> None:
        env_db = os.environ.get("MALVIM_VAULT_DB_PATH")
        default_path = Path(env_db) if env_db else settings.VAULT_DB_PATH
        self.db_path = Path(db_path) if db_path is not None else default_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @classmethod
    def get_instance(cls, db_path: Path | str | None = None) -> AuditLogger:
        """Retrieve or initialize singleton instance."""
        env_db = os.environ.get("MALVIM_VAULT_DB_PATH")
        default_path = Path(env_db) if env_db else settings.VAULT_DB_PATH
        target_path = Path(db_path) if db_path is not None else default_path
        if cls._instance is None or cls._instance.db_path != target_path:
            cls._instance = cls(db_path=target_path)
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Reset singleton instance (used in pytest isolation fixtures)."""
        cls._instance = None

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager yielding SQLite connection in WAL mode with row factory."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Create audit_logs table and performance indexes if not present."""
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    target_sha256 TEXT,
                    ip_address TEXT,
                    status_code INTEGER NOT NULL,
                    hmac_signature TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action)")
        logger.debug("Initialized audit_logs table at %s", self.db_path)

    def log(
        self,
        user_id: str,
        role: str,
        action: str,
        endpoint: str,
        status_code: int = 200,
        target_sha256: str | None = None,
        ip_address: str | None = None,
        timestamp: float | None = None,
    ) -> dict[str, Any]:
        """Record an append-only audit event with cryptographic HMAC-SHA256 signature."""
        ts = timestamp if timestamp is not None else time.time()
        signature = compute_audit_hmac(
            timestamp=ts,
            user_id=user_id,
            action=action,
            endpoint=endpoint,
            status_code=status_code,
        )

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, user_id, role, action, endpoint,
                    target_sha256, ip_address, status_code, hmac_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    user_id,
                    role,
                    action,
                    endpoint,
                    target_sha256 or "",
                    ip_address or "",
                    status_code,
                    signature,
                ),
            )
            log_id = cursor.lastrowid

        entry = {
            "id": log_id,
            "timestamp": ts,
            "timestamp_iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "user_id": user_id,
            "role": role,
            "action": action,
            "endpoint": endpoint,
            "target_sha256": target_sha256 or "",
            "ip_address": ip_address or "",
            "status_code": status_code,
            "hmac_signature": signature,
            "verified": True,
        }
        logger.info(
            "Audit event logged: id=%s user=%s role=%s action=%s endpoint=%s status=%s",
            log_id,
            user_id,
            role,
            action,
            endpoint,
            status_code,
        )
        return entry

    def verify_entry(self, entry: dict[str, Any] | sqlite3.Row) -> bool:
        """Verify the cryptographic HMAC-SHA256 signature of an audit record."""
        ts = float(entry["timestamp"])
        uid = str(entry["user_id"])
        act = str(entry["action"])
        ep = str(entry["endpoint"])
        sc = int(entry["status_code"])
        sig = str(entry["hmac_signature"])

        expected = compute_audit_hmac(
            timestamp=ts,
            user_id=uid,
            action=act,
            endpoint=ep,
            status_code=sc,
        )
        return hmac.compare_digest(sig, expected)

    def get_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        """Retrieve recent audit logs with live cryptographic verification status."""
        safe_limit = max(1, min(limit, 1000))
        results: list[dict[str, Any]] = []

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, user_id, role, action, endpoint,
                       target_sha256, ip_address, status_code, hmac_signature
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        for row in rows:
            is_valid = self.verify_entry(row)
            ts = float(row["timestamp"])
            results.append({
                "id": row["id"],
                "timestamp": ts,
                "timestamp_iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                "user_id": row["user_id"],
                "role": row["role"],
                "action": row["action"],
                "endpoint": row["endpoint"],
                "target_sha256": row["target_sha256"],
                "ip_address": row["ip_address"],
                "status_code": row["status_code"],
                "hmac_signature": row["hmac_signature"],
                "verified": is_valid,
            })
        return results

    def tamper_check_all(self) -> dict[str, Any]:
        """Perform full cryptographic integrity sweep across all audit log entries."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, user_id, role, action, endpoint, status_code, hmac_signature FROM audit_logs ORDER BY id ASC"
            ).fetchall()

        total = len(rows)
        tampered_ids: list[int] = []

        for row in rows:
            if not self.verify_entry(row):
                tampered_ids.append(row["id"])

        return {
            "total_records": total,
            "verified_records": total - len(tampered_ids),
            "tampered_records_count": len(tampered_ids),
            "tampered_ids": tampered_ids,
            "all_verified": len(tampered_ids) == 0,
        }

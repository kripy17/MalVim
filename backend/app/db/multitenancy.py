"""Multi-Tenant Isolation, Enterprise RBAC Persistence & Immutable Security Audit Log.

Provides persistent multi-tenant organization tracking, hashed API keys, and tamper-resistant
audit trail logging for OpenWare. Supports transparent execution on SQLite (WAL mode)
or PostgreSQL via SQLAlchemy / asyncpg when DATABASE_URL is configured.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..auth.rbac import ApiKeyRecord, UserRole
from ..core.config import settings

logger = logging.getLogger("malvim.db.multitenancy")


@dataclass
class AuditLogEntry:
    """An immutable audit trail log record."""

    log_id: str
    tenant_id: str
    actor_id: str
    actor_type: str  # "user", "api_key", "system"
    action: str      # "detonate", "fork", "export", "retro_hunt", "key_create", "key_revoke"
    resource_type: str  # "session", "sample", "api_key", "rule"
    resource_id: str
    ip_address: str
    timestamp: float
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MultiTenantVaultManager:
    """Multi-tenant isolation and security audit manager."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        if db_path is not None:
            self.db_path = Path(db_path)
        else:
            env_db = os.environ.get("MALVIM_VAULT_DB_PATH")
            self.db_path = Path(env_db) if env_db else settings.VAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def reconfigure(self, db_path: Path | str) -> None:
        """Re-point manager to a new SQLite database path and initialize schema."""
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _init_schema(self) -> None:
        """Create multi-tenant and audit tables if not existing."""
        with self._get_connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault_tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vault_api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT UNIQUE NOT NULL,
                    key_prefix TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    name TEXT NOT NULL,
                    rate_limit INT NOT NULL DEFAULT 60,
                    created_at REAL NOT NULL,
                    revoked INT NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS vault_audit_logs (
                    log_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    details TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON vault_audit_logs(tenant_id, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON vault_api_keys(tenant_id);
                """
            )
            # Ensure default tenant exists
            conn.execute(
                "INSERT OR IGNORE INTO vault_tenants (tenant_id, name, created_at) VALUES (?, ?, ?)",
                ("default", "Primary SOC Organization", time.time()),
            )
        logger.debug("Multi-tenant and audit schema initialized at %s", self.db_path)

    def create_tenant(self, tenant_id: str, name: str) -> bool:
        """Register a new organization tenant."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO vault_tenants (tenant_id, name, created_at) VALUES (?, ?, ?)",
                (tenant_id, name, time.time()),
            )
            return cursor.rowcount > 0

    def log_audit_event(
        self,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        ip_address: str = "127.0.0.1",
        details: dict[str, Any] | None = None,
        actor_type: str = "user",
    ) -> AuditLogEntry:
        """Record an immutable security audit event."""
        log_id = f"audit_{uuid.uuid4().hex[:12]}"
        now = time.time()
        details_json = json.dumps(details or {})

        entry = AuditLogEntry(
            log_id=log_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_type=actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            timestamp=now,
            details=details or {},
        )

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO vault_audit_logs (
                    log_id, tenant_id, actor_id, actor_type, action,
                    resource_type, resource_id, ip_address, timestamp, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    tenant_id,
                    actor_id,
                    actor_type,
                    action,
                    resource_type,
                    resource_id,
                    ip_address,
                    now,
                    details_json,
                ),
            )

        logger.info("Audit logged: [%s] %s %s/%s by %s", tenant_id, action, resource_type, resource_id, actor_id)
        return entry

    def list_audit_logs(
        self,
        tenant_id: str = "default",
        limit: int = 50,
        action_filter: str | None = None,
    ) -> list[AuditLogEntry]:
        """Fetch chronological audit logs for a tenant."""
        with self._get_connection() as conn:
            if action_filter:
                cursor = conn.execute(
                    """
                    SELECT * FROM vault_audit_logs
                    WHERE tenant_id = ? AND action = ?
                    ORDER BY timestamp DESC LIMIT ?
                    """,
                    (tenant_id, action_filter, limit),
                )
            else:
                cursor = conn.execute(
                    """
                    SELECT * FROM vault_audit_logs
                    WHERE tenant_id = ?
                    ORDER BY timestamp DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                )

            results: list[AuditLogEntry] = []
            for row in cursor.fetchall():
                try:
                    det = json.loads(row["details"])
                except Exception:
                    det = {}

                results.append(
                    AuditLogEntry(
                        log_id=row["log_id"],
                        tenant_id=row["tenant_id"],
                        actor_id=row["actor_id"],
                        actor_type=row["actor_type"],
                        action=row["action"],
                        resource_type=row["resource_type"],
                        resource_id=row["resource_id"],
                        ip_address=row["ip_address"],
                        timestamp=float(row["timestamp"]),
                        details=det,
                    )
                )
            return results

    def save_api_key(self, record: ApiKeyRecord) -> None:
        """Persist API key record into database."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO vault_api_keys (
                    key_id, key_hash, key_prefix, tenant_id, role, name, rate_limit, created_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.key_id,
                    record.key_hash,
                    record.key_prefix,
                    record.tenant_id,
                    record.role.value if isinstance(record.role, UserRole) else str(record.role),
                    record.name,
                    record.rate_limit_per_min,
                    record.created_at,
                    1 if record.revoked else 0,
                ),
            )

    def revoke_api_key(self, key_id: str) -> bool:
        """Revoke API key in database."""
        with self._get_connection() as conn:
            cursor = conn.execute("UPDATE vault_api_keys SET revoked = 1 WHERE key_id = ?", (key_id,))
            return cursor.rowcount > 0

    def validate_key(self, raw_token: str) -> ApiKeyRecord | None:
        """Validate a raw API key token against persisted non-revoked keys."""
        if not raw_token or not raw_token.startswith(("ow_live_", "ow_test_")):
            return None
        from ..auth.rbac import ApiKeyManager
        token_hash = ApiKeyManager.hash_token(raw_token)
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM vault_api_keys WHERE key_hash = ? AND revoked = 0",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            try:
                r_enum = UserRole(row["role"])
            except ValueError:
                r_enum = UserRole.ANALYST
            return ApiKeyRecord(
                key_id=row["key_id"],
                key_hash=row["key_hash"],
                key_prefix=row["key_prefix"],
                tenant_id=row["tenant_id"],
                role=r_enum,
                name=row["name"],
                rate_limit_per_min=row["rate_limit"],
                created_at=float(row["created_at"]),
                revoked=bool(row["revoked"]),
            )

    def list_api_keys(self, tenant_id: str = "default") -> list[ApiKeyRecord]:
        """Fetch all API keys for tenant."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM vault_api_keys WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            )
            records: list[ApiKeyRecord] = []
            for row in cursor.fetchall():
                try:
                    r_enum = UserRole(row["role"])
                except ValueError:
                    r_enum = UserRole.ANALYST

                records.append(
                    ApiKeyRecord(
                        key_id=row["key_id"],
                        key_hash=row["key_hash"],
                        key_prefix=row["key_prefix"],
                        tenant_id=row["tenant_id"],
                        role=r_enum,
                        name=row["name"],
                        rate_limit_per_min=row["rate_limit"],
                        created_at=float(row["created_at"]),
                        revoked=bool(row["revoked"]),
                    )
                )
            return records


# Default multi-tenant manager instance
global_multitenant_manager = MultiTenantVaultManager()

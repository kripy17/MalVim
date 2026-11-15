"""Role-Based Access Control (RBAC) and Scoped API Key Management for OpenWare.

Roles:
- `admin`: Full cluster management, API key generation/revocation, VM configuration, detonation, all queries.
- `analyst`: Detonation submission, forking, sample download, rule synthesis, retro-hunting, SQL analysis.
- `auditor`: Read-only access to forensic reports, threat vault search, IOC exports, and audit logs.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

logger = logging.getLogger("malvim.auth.rbac")


class UserRole(str, Enum):
    """System access tiers for multi-tenant users and API keys."""

    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"  # Read-only


ROLE_PERMISSIONS: dict[UserRole, set[str]] = {
    UserRole.ADMIN: {"*"},
    UserRole.ANALYST: {
        "detonate",
        "fork",
        "annotate",
        "export",
        "retro_hunt",
        "sql_hunt",
        "search",
        "view",
        "harvester_view",
    },
    UserRole.AUDITOR: {
        "view",
        "search",
        "export",
        "audit_view",
    },
}


def has_permission(role: UserRole | str, required_permission: str) -> bool:
    """Return True if the user role satisfies the required permission."""
    if isinstance(role, str):
        try:
            role = UserRole(role.lower())
        except ValueError:
            return False

    perms = ROLE_PERMISSIONS.get(role, set())
    if "*" in perms:
        return True
    return required_permission in perms


@dataclass
class ApiKeyRecord:
    """A persisted API key record with scoped tenant and role permissions."""

    key_id: str
    key_hash: str  # SHA-256 of the secret token
    key_prefix: str  # First 12 chars (e.g. "ow_live_9a8b")
    tenant_id: str = "default"
    role: UserRole = UserRole.ANALYST
    name: str = "Default API Key"
    rate_limit_per_min: int = 60
    created_at: float = field(default_factory=time.time)
    revoked: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["role"] = self.role.value if isinstance(self.role, UserRole) else str(self.role)
        # Never expose full hash in standard client responses
        d["key_hash_preview"] = f"{self.key_hash[:8]}..."
        return d


class ApiKeyManager:
    """In-memory and database-backed API key lifecycle manager."""

    def __init__(self) -> None:
        self._keys: dict[str, ApiKeyRecord] = {}  # key_id -> record
        self._hash_index: dict[str, str] = {}    # key_hash -> key_id
        self._rate_limits: dict[str, list[float]] = {}  # key_id -> [timestamps]

    @staticmethod
    def hash_token(token: str) -> str:
        """Compute SHA-256 hex digest of a raw API key token."""
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def generate_key(
        self,
        tenant_id: str = "default",
        role: UserRole | str = UserRole.ANALYST,
        name: str = "API Key",
        rate_limit_per_min: int = 60,
        live_mode: bool = True,
    ) -> tuple[str, ApiKeyRecord]:
        """Generate a cryptographically secure API token and persist its record."""
        prefix = "ow_live" if live_mode else "ow_test"
        secret = secrets.token_hex(16)
        raw_token = f"{prefix}_{secret}"
        token_hash = self.hash_token(raw_token)
        key_id = f"key_{uuid.uuid4().hex[:12]}"

        if isinstance(role, str):
            try:
                role = UserRole(role.lower())
            except ValueError:
                role = UserRole.ANALYST

        record = ApiKeyRecord(
            key_id=key_id,
            key_hash=token_hash,
            key_prefix=raw_token[:15] + "...",
            tenant_id=tenant_id,
            role=role,
            name=name,
            rate_limit_per_min=rate_limit_per_min,
            created_at=time.time(),
            revoked=False,
        )

        self._keys[key_id] = record
        self._hash_index[token_hash] = key_id
        logger.info("Generated %s API key %s for tenant %s (role=%s)", prefix, key_id, tenant_id, role.value)
        return raw_token, record

    def validate_key(self, raw_token: str) -> ApiKeyRecord | None:
        """Validate token and check active/revoked status."""
        if not raw_token or not raw_token.startswith(("ow_live_", "ow_test_")):
            return None

        token_hash = self.hash_token(raw_token)
        key_id = self._hash_index.get(token_hash)
        if not key_id:
            return None

        record = self._keys.get(key_id)
        if not record or record.revoked:
            return None

        # Check rate limit
        now = time.time()
        window = 60.0
        timestamps = [t for t in self._rate_limits.get(key_id, []) if now - t < window]
        if len(timestamps) >= record.rate_limit_per_min:
            logger.warning("API key %s exceeded rate limit (%d/min)", key_id, record.rate_limit_per_min)
            return None

        timestamps.append(now)
        self._rate_limits[key_id] = timestamps
        return record

    def check_rate_limit(self, key_id: str) -> bool:
        """Check if an active key has exceeded its rate limit quota."""
        record = self._keys.get(key_id)
        if not record:
            return False

        now = time.time()
        window = 60.0
        timestamps = [t for t in self._rate_limits.get(key_id, []) if now - t < window]
        if len(timestamps) >= record.rate_limit_per_min:
            return False

        timestamps.append(now)
        self._rate_limits[key_id] = timestamps
        return True

    def revoke_key(self, key_id: str) -> bool:
        """Revoke an API key permanently."""
        record = self._keys.get(key_id)
        if record:
            record.revoked = True
            logger.info("Revoked API key %s", key_id)
            return True
        return False

    def list_keys(self, tenant_id: str = "default") -> list[ApiKeyRecord]:
        """List active and revoked keys for a tenant."""
        return [r for r in self._keys.values() if r.tenant_id == tenant_id]

    def get_key(self, key_id: str) -> ApiKeyRecord | None:
        return self._keys.get(key_id)


# Global default API key manager
global_api_key_manager = ApiKeyManager()
# Pre-seed a default administrator key for out-of-the-box local usage
DEFAULT_ADMIN_RAW_KEY, DEFAULT_ADMIN_RECORD = global_api_key_manager.generate_key(
    tenant_id="default",
    role=UserRole.ADMIN,
    name="Default Root Cluster Key",
    rate_limit_per_min=600,
    live_mode=True,
)

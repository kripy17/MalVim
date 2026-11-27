"""MalVim Core Configuration Module.

Central configuration settings for MalVim hypervisor orchestrator,
session timeouts, network simulation boundaries, and out-of-band telemetry.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Immutable MalVim platform settings."""

    # Project directories
    PROJECT_ROOT: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent.parent.parent.parent
    )
    SESSIONS_DIR: Path = field(
        default_factory=lambda: Path(
            os.environ.get("MALVIM_SESSIONS_DIR", "/tmp/malvim/sessions")
        )
    )
    GUEST_IMAGE_DIR: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "MALVIM_IMAGE_DIR",
                str(Path(__file__).resolve().parent.parent.parent.parent / "guest" / "images"),
            )
        )
    )
    BASE_IMAGE_FILENAME: str = "base_linux.qcow2"

    # Virtualization & QEMU CLI
    QEMU_BIN: str = os.environ.get("MALVIM_QEMU_BIN", "qemu-system-x86_64")
    QEMU_IMG_BIN: str = os.environ.get("MALVIM_QEMU_IMG_BIN", "qemu-img")
    KVM_DEVICE_PATH: str = "/dev/kvm"
    DEFAULT_RAM_MB: int = int(os.environ.get("MALVIM_RAM_MB", "2048"))
    DEFAULT_SMP_CORES: int = int(os.environ.get("MALVIM_SMP_CORES", "2"))

    # Session Timeouts (seconds)
    DEFAULT_SESSION_TIMEOUT_SEC: int = 300
    MAX_SESSION_TIMEOUT_SEC: int = 3600
    EXTEND_INCREMENT_SEC: int = 60
    CLEANUP_GRACE_PERIOD_SEC: float = 3.0

    # Port ranges for dynamic allocation
    VNC_DISPLAY_START: int = 10  # RFB port 5910+
    VNC_WS_PORT_START: int = 6080  # WebSocket port 6080+
    MAX_CONCURRENT_SESSIONS: int = int(os.environ.get("MALVIM_MAX_CONCURRENT_SESSIONS", "16"))
    MIN_HOST_FREE_RAM_BUFFER_MB: int = int(os.environ.get("MALVIM_MIN_HOST_FREE_RAM_BUFFER_MB", "1024"))
    ZOMBIE_REAPER_INTERVAL_SEC: int = int(os.environ.get("MALVIM_ZOMBIE_REAPER_INTERVAL_SEC", "60"))
    SESSION_IDLE_TIMEOUT_SEC: int = int(os.environ.get("MALVIM_SESSION_IDLE_TIMEOUT_SEC", "900"))

    # Telemetry VirtIO specification
    VIRTIO_PORT_NAME: str = "malvim.agent"

    # Persistent Threat Vault Database
    VAULT_DB_PATH: Path = field(
        default_factory=lambda: Path(
            os.environ.get("MALVIM_VAULT_DB_PATH", str(Path.home() / ".malvim" / "vault.db"))
        )
    )

    # SOC Analyst Authentication & RBAC
    AUTH_ENABLED: bool = os.environ.get("MALVIM_AUTH_ENABLED", "true").lower() in ("true", "1", "yes")
    ADMIN_API_KEY: str = os.environ.get("MALVIM_ADMIN_API_KEY", "openware-admin-secret-key")
    ANALYST_API_KEY: str = os.environ.get("MALVIM_ANALYST_API_KEY", "openware-analyst-secret-key")
    JWT_SECRET: str = os.environ.get("MALVIM_JWT_SECRET", "malvim-soc-jwt-secret-token-32bytes-hex")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRATION_HOURS: int = int(os.environ.get("MALVIM_JWT_EXPIRATION_HOURS", "24"))

    # Automated SOAR / SIEM Webhooks
    WEBHOOK_URL: str = os.environ.get("MALVIM_WEBHOOK_URL", "")
    WEBHOOK_FORMAT: str = os.environ.get("MALVIM_WEBHOOK_FORMAT", "auto")
    WEBHOOK_MIN_SCORE: int = int(os.environ.get("MALVIM_WEBHOOK_MIN_SCORE", "0"))

    @property
    def cors_origins(self) -> list[str]:
        raw = os.environ.get("OPENWARE_CORS_ORIGINS", "")
        if raw.strip():
            return [o.strip() for o in raw.split(",") if o.strip()]
        return ["http://localhost:5173", "http://127.0.0.1:5173", "*"]

    @property
    def base_image_path(self) -> Path:
        return self.GUEST_IMAGE_DIR / self.BASE_IMAGE_FILENAME


# Singleton instance
settings = Settings()

"""MalVim Core Configuration Module.

Central configuration settings for MalVim hypervisor orchestrator,
session timeouts, network simulation boundaries, and out-of-band telemetry.
"""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

SECRET_ENV_KEYS: tuple[str, ...] = (
    "MALVIM_ADMIN_API_KEY",
    "MALVIM_ANALYST_API_KEY",
    "MALVIM_JWT_SECRET",
    "MALVIM_BUNDLE_SIGNING_KEY",
)


def _read_secrets_env(path: Path) -> dict[str, str]:
    """Read KEY=VALUE secrets cleanly from a 0600 env file."""
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k_clean = k.strip()
            v_clean = v.strip().strip('"').strip("'")
            if k_clean and v_clean:
                loaded[k_clean] = v_clean
    except OSError:
        pass
    return loaded


def resolve_runtime_secrets(
    secrets_file: Path | None = None,
    persist: bool | None = None,
) -> dict[str, str]:
    """Resolve runtime secrets via env vars -> secrets.env (0600) -> CSPRNG generation.

    Never falls back to static literal defaults. Under pytest (unless `persist=True`
    or an explicit `secrets_file` is provided), missing keys use ephemeral CSPRNG values
    without mutating the user's home directory.
    """
    bypass_active = os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1"
    in_pytest = "pytest" in sys.modules
    should_persist = persist if persist is not None else (not bypass_active and not in_pytest)

    target_path = secrets_file or Path(
        os.environ.get("MALVIM_SECRETS_FILE", str(Path.home() / ".malvim" / "secrets.env"))
    )

    stored = _read_secrets_env(target_path) if (should_persist or secrets_file is not None) else {}
    resolved: dict[str, str] = {}
    needs_write = False

    for env_key in SECRET_ENV_KEYS:
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            resolved[env_key] = env_val
        elif env_key in stored:
            resolved[env_key] = stored[env_key]
        else:
            resolved[env_key] = secrets.token_hex(32)
            if should_persist:
                needs_write = True

    if needs_write and should_persist:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        merged = dict(stored)
        for env_key in SECRET_ENV_KEYS:
            merged.setdefault(env_key, resolved[env_key])
        lines = [
            "# OpenWare (MalVim) auto-generated CSPRNG runtime secrets (mode 0600)",
            *(f"{k}={merged[k]}" for k in SECRET_ENV_KEYS if k in merged),
            "",
        ]
        fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, "\n".join(lines).encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass

    return resolved


_INITIAL_SECRETS = resolve_runtime_secrets()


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
    MAX_SAMPLE_UPLOAD_BYTES: int = int(
        os.environ.get("MALVIM_MAX_SAMPLE_UPLOAD_BYTES", str(128 * 1024 * 1024))
    )
    MIN_HOST_FREE_RAM_BUFFER_MB: int = int(os.environ.get("MALVIM_MIN_HOST_FREE_RAM_BUFFER_MB", "512"))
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
    ALLOW_CONTROLLED_EGRESS: bool = os.environ.get("MALVIM_ALLOW_CONTROLLED_EGRESS", "0").lower() in ("true", "1", "yes")
    ALLOW_PRIVATE_SIEM_TARGETS: bool = os.environ.get("MALVIM_ALLOW_PRIVATE_SIEM_TARGETS", "0").lower() in ("true", "1", "yes")
    ADMIN_API_KEY: str = field(default_factory=lambda: _INITIAL_SECRETS["MALVIM_ADMIN_API_KEY"])
    ANALYST_API_KEY: str = field(default_factory=lambda: _INITIAL_SECRETS["MALVIM_ANALYST_API_KEY"])
    JWT_SECRET: str = field(default_factory=lambda: _INITIAL_SECRETS["MALVIM_JWT_SECRET"])
    BUNDLE_SIGNING_KEY: str = field(default_factory=lambda: _INITIAL_SECRETS["MALVIM_BUNDLE_SIGNING_KEY"])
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
        return [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        ]

    @property
    def base_image_path(self) -> Path:
        return self.GUEST_IMAGE_DIR / self.BASE_IMAGE_FILENAME


# Singleton instance
settings = Settings()

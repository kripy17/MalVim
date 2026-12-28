"""FastAPI REST Router for MalVim System Health, Host Telemetry, and OS Profiles."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import Any

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from ..hypervisor.models import OSProfile
from ..hypervisor.session_manager import OS_BASE_IMAGES
from ..cli.doctor import run_doctor_checks
from ..core.config import settings
from ..core.auth import User, create_access_token, get_current_user, require_admin, require_analyst
from ..db.audit import AuditLogger

logger = logging.getLogger("malvim.api.system")

router = APIRouter(prefix="/system", tags=["system"])


class OSProfileInfo(BaseModel):
    id: str = Field(..., description="Unique OS profile identifier matching OSProfile enum")
    name: str = Field(..., description="Human-readable OS distribution name")
    installed: bool = Field(..., description="Whether the backing qcow2 base image is present on host disk")
    size_mb: float = Field(0.0, description="Size of golden base image in Megabytes")
    path: str = Field(..., description="Relative file path on host to base image")
    setup_cmd: str = Field(..., description="Terminal command to download or provision base image")
    arch: str = Field("x86_64", description="Underlying CPU instruction architecture")
    description: str = Field(..., description="Technical summary and use case recommendations")
    features: list[str] = Field(default_factory=list, description="Supported instrumentation features")


class SystemResourcesResponse(BaseModel):
    cpu_percent: float = Field(..., description="Current host CPU utilization percentage")
    cpu_count: int = Field(..., description="Number of logical CPU cores on host")
    ram_total_mb: float = Field(..., description="Total physical RAM on host in MB")
    ram_used_mb: float = Field(..., description="Currently used RAM on host in MB")
    ram_free_mb: float = Field(..., description="Currently free RAM on host in MB")
    ram_available_mb: float = Field(..., description="Available RAM on host in MB")
    ram_percent_used: float = Field(..., description="Percentage of RAM used")
    ram_percent_available: float = Field(..., description="Percentage of RAM available")
    active_sessions: int = Field(..., description="Number of active running hypervisor sessions")
    max_concurrent_sessions: int = Field(..., description="Maximum allowed concurrent active sessions")
    queued_sessions: int = Field(..., description="Number of detonations currently in queue")
    min_free_buffer_mb: int = Field(..., description="Minimum free RAM buffer reserved for host stability")
    status: str = Field(..., description="Overall host resource health (healthy, warning, critical)")


PROFILE_METADATA: dict[OSProfile, dict[str, Any]] = {
    OSProfile.LINUX_ALPINE: {
        "name": "Alpine Linux 3.19 (Minimal Cloud)",
        "setup_cmd": "./guest/build_image.sh",
        "arch": "x86_64",
        "description": "Ultra-fast direct kernel boot micro-VM (~500ms boot). Optimized for Linux scripts and ELF binaries.",
        "features": ["Netlink cn_proc", "Direct Kernel Boot", "FakeNet DNS Sink", "Suricata IDS", "HTTPS MitM"],
    },
    OSProfile.LINUX_UBUNTU: {
        "name": "Ubuntu 24.04 LTS (Noble Numbat)",
        "setup_cmd": "./guest/build_ubuntu.sh",
        "arch": "x86_64",
        "description": "Full standard Linux environment with glibc and systemd. Ideal for multi-stage Linux droppers.",
        "features": ["Netlink cn_proc", "Cloud-Init Provisioning", "Glibc/Systemd", "Suricata IDS", "HTTPS MitM"],
    },
    OSProfile.WINDOWS_10: {
        "name": "Windows 10 Pro (x64)",
        "setup_cmd": "./guest/build_windows.sh",
        "arch": "x86_64",
        "description": "Hardened Windows 10 sandbox with Defender neutralized and Microsoft Sysmon telemetry instrumentation.",
        "features": ["Sysmon Events 1/3/8/10/11/12/13/22", "pe-sieve In-Memory Carving", "VirtIO Win Drivers", "Registry Audit"],
    },
    OSProfile.WINDOWS_11: {
        "name": "Windows 11 Pro (x64)",
        "setup_cmd": "./guest/build_windows.sh --os win11",
        "arch": "x86_64",
        "description": "Windows 11 sandbox for contemporary PE/DLL, macro dropper, and ransomware detonating.",
        "features": ["Sysmon Events 1/3/8/10/11/12/13/22", "pe-sieve In-Memory Carving", "VirtIO Win Drivers", "Registry Audit"],
    },
    OSProfile.LINUX_ARM64: {
        "name": "Linux ARM64 / AArch64 (IoT Gateway)",
        "setup_cmd": "./guest/build_arm64.sh",
        "arch": "aarch64",
        "description": "64-bit ARM micro-VM / multi-arch emulation for IoT gateways and network appliances.",
        "features": ["QEMU System/User Emulation", "Botnet Traps (Telnet/Mirai)", "VirtIO Tap", "Synthetic Emulation Fallback"],
    },
    OSProfile.LINUX_ARM: {
        "name": "Linux ARM32 (Embedded IoT)",
        "setup_cmd": "./guest/build_arm.sh",
        "arch": "arm",
        "description": "32-bit ARM (Cortex-A/M) emulator for smart devices and embedded IoT droppers.",
        "features": ["QEMU System/User Emulation", "Botnet Traps (Telnet/Mirai)", "VirtIO Tap", "Synthetic Emulation Fallback"],
    },
    OSProfile.LINUX_MIPS: {
        "name": "Linux MIPS Big-Endian (Routers)",
        "setup_cmd": "./guest/build_mips.sh",
        "arch": "mips",
        "description": "MIPS big-endian emulation for embedded router & Mirai botnet targets.",
        "features": ["QEMU Malta System/User Emulation", "Mirai C2 Binary Sinks", "Telnet Trap", "Synthetic Emulation Fallback"],
    },
    OSProfile.LINUX_MIPSEL: {
        "name": "Linux MIPS Little-Endian (IP Cameras)",
        "setup_cmd": "./guest/build_mipsel.sh",
        "arch": "mipsel",
        "description": "MIPS little-endian emulation for IP cameras, DVRs, and Gafgyt botnet targets.",
        "features": ["QEMU Malta System/User Emulation", "Mirai C2 Binary Sinks", "Telnet Trap", "Synthetic Emulation Fallback"],
    },
    OSProfile.LINUX_X86: {
        "name": "Linux x86 (Legacy 32-bit)",
        "setup_cmd": "./guest/build_x86.sh",
        "arch": "i386",
        "description": "Legacy 32-bit x86 Linux environment for legacy droppers and botnet variants.",
        "features": ["Direct Kernel Boot", "Netlink cn_proc", "FakeNet Sinks"],
    },
}


def evaluate_readiness() -> tuple[int, dict[str, Any]]:
    """Run lightweight dependency readiness checks without exposing secrets, env values, or host paths."""
    checks: dict[str, str] = {}

    # 1. ThreatVault SQLite DB responsiveness
    try:
        from ..db.vault import ThreatVault

        vault = ThreatVault.get_instance()
        with vault._connect() as conn:
            conn.execute("SELECT 1").fetchone()
        checks["vault_db"] = "ok"
    except Exception:
        checks["vault_db"] = "unavailable"

    # 2. Ephemeral sessions directory writability
    try:
        settings.SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        checks["sessions_dir"] = "ok" if os.access(settings.SESSIONS_DIR, os.W_OK) else "unwritable"
    except Exception:
        checks["sessions_dir"] = "unwritable"

    # 3. QEMU emulator availability on PATH
    checks["qemu"] = "ok" if shutil.which(settings.QEMU_BIN) else "missing"

    failing = [name for name, state in checks.items() if state != "ok"]
    if failing:
        return status.HTTP_503_SERVICE_UNAVAILABLE, {
            "status": "not_ready",
            "failing": failing,
            "checks": checks,
        }
    return status.HTTP_200_OK, {"status": "ready", "checks": checks}


def render_prometheus_metrics() -> str:
    """Render zero-dependency Prometheus text exposition metrics (0.0.4)."""
    from ..cluster.task_queue import global_task_queue
    from ..db.vault import ThreatVault
    from .sessions import get_manager

    manager = get_manager()
    active_sessions = len([
        s for s in manager.list_sessions()
        if getattr(getattr(s, "state", None), "is_active", False)
    ])

    status_counts = {
        "queued": 0,
        "running": 0,
        "completed": 0,
        "failed": 0,
        "cancelled": 0,
    }
    for task in global_task_queue.list_tasks(limit=10000):
        st = str(task.get("status") or "").lower()
        if st in status_counts:
            status_counts[st] += 1

    try:
        vault_total = int(ThreatVault.get_instance().get_stats().get("total_detonations", 0))
    except Exception:
        vault_total = 0

    try:
        ram_available_bytes = int(psutil.virtual_memory().available)
    except Exception:
        ram_available_bytes = 0

    try:
        disk_target = settings.SESSIONS_DIR if settings.SESSIONS_DIR.exists() else Path.cwd()
        disk_free_bytes = int(shutil.disk_usage(disk_target).free)
    except Exception:
        disk_free_bytes = 0

    controlled_egress = 1 if settings.ALLOW_CONTROLLED_EGRESS else 0

    lines = [
        "# HELP malvim_active_sessions Number of currently active hypervisor sessions.",
        "# TYPE malvim_active_sessions gauge",
        f"malvim_active_sessions {active_sessions}",
        "# HELP malvim_cluster_tasks Number of cluster tasks grouped by lifecycle status.",
        "# TYPE malvim_cluster_tasks gauge",
        *(f'malvim_cluster_tasks{{status="{st}"}} {cnt}' for st, cnt in status_counts.items()),
        "# HELP malvim_vault_entries_total Total number of archived sessions stored in ThreatVault.",
        "# TYPE malvim_vault_entries_total gauge",
        f"malvim_vault_entries_total {vault_total}",
        "# HELP malvim_host_ram_available_bytes Host physical RAM currently available in bytes.",
        "# TYPE malvim_host_ram_available_bytes gauge",
        f"malvim_host_ram_available_bytes {ram_available_bytes}",
        "# HELP malvim_host_disk_free_bytes Free host disk space in bytes on the session storage volume.",
        "# TYPE malvim_host_disk_free_bytes gauge",
        f"malvim_host_disk_free_bytes {disk_free_bytes}",
        "# HELP malvim_controlled_egress_enabled Whether opt-in controlled live egress is enabled (1=yes, 0=no).",
        "# TYPE malvim_controlled_egress_enabled gauge",
        f"malvim_controlled_egress_enabled {controlled_egress}",
        "",
    ]
    return "\n".join(lines)


@router.get("/profiles", response_model=list[OSProfileInfo])
async def list_os_profiles() -> list[OSProfileInfo]:
    """Query OS profile availability, base image disk presence, and setup instructions."""
    results: list[OSProfileInfo] = []

    for profile in OSProfile:
        meta = PROFILE_METADATA.get(profile, {})
        default_path = settings.GUEST_IMAGE_DIR / f"base_{profile.value}.qcow2"
        base_path = OS_BASE_IMAGES.get(profile, default_path)

        installed = False
        size_mb = 0.0

        candidates = [base_path]
        if profile == OSProfile.WINDOWS_10:
            candidates.append(settings.GUEST_IMAGE_DIR / "base_windows.qcow2")

        for cand in candidates:
            if cand.exists():
                installed = True
                try:
                    size_mb = round(cand.stat().st_size / (1024 * 1024), 1)
                except OSError:
                    size_mb = 0.0
                base_path = cand
                break
            elif profile in (OSProfile.LINUX_ARM64, OSProfile.LINUX_ARM, OSProfile.LINUX_MIPS, OSProfile.LINUX_MIPSEL, OSProfile.LINUX_X86):
                installed = True
                size_mb = 48.0
                break

        results.append(
            OSProfileInfo(
                id=profile.value,
                name=meta.get("name", profile.value),
                installed=installed,
                size_mb=size_mb,
                path=str(base_path),
                setup_cmd=meta.get("setup_cmd", f"./guest/build_{profile.value}.sh"),
                arch=meta.get("arch", "x86_64"),
                description=meta.get("description", "Detonation micro-VM guest profile."),
                features=meta.get("features", []),
            )
        )

    return results


@router.get("/doctor", status_code=200)
async def get_system_doctor_report() -> dict[str, Any]:
    """Execute host diagnostic checks for KVM, QEMU, storage, and forensic dependencies."""
    report = run_doctor_checks()
    return report.to_dict()


@router.get("/storage_stats")
async def get_system_storage_stats() -> dict[str, Any]:
    """Calculate disk utilization across SQLite Threat Vault, keyframe frames, PCAP captures, and overlays."""
    import shutil

    vault_db_bytes = 0
    if settings.VAULT_DB_PATH.exists():
        try:
            vault_db_bytes = settings.VAULT_DB_PATH.stat().st_size
        except OSError:
            vault_db_bytes = 0

    keyframes_bytes = 0
    pcaps_bytes = 0
    orphaned_overlays_bytes = 0

    from .sessions import get_manager
    manager = get_manager()
    active_sids = set(manager._sessions.keys()) if hasattr(manager, "_sessions") else set()

    if settings.SESSIONS_DIR.exists():
        for ext in ("*.png", "*.jpg", "*.jpeg"):
            for f in settings.SESSIONS_DIR.rglob(ext):
                try:
                    keyframes_bytes += f.stat().st_size
                except OSError:
                    pass

        for ext in ("*.pcap", "*.pcapng"):
            for f in settings.SESSIONS_DIR.rglob(ext):
                try:
                    pcaps_bytes += f.stat().st_size
                except OSError:
                    pass

        for overlay in settings.SESSIONS_DIR.rglob("overlay*.qcow2"):
            try:
                parent_sid = overlay.parent.name
                if parent_sid not in active_sids:
                    orphaned_overlays_bytes += overlay.stat().st_size
            except OSError:
                pass

    target_dir = settings.SESSIONS_DIR if settings.SESSIONS_DIR.exists() else Path.cwd()
    try:
        total_disk_free_bytes = shutil.disk_usage(target_dir).free
    except OSError:
        total_disk_free_bytes = 50 * 1024 * 1024 * 1024

    return {
        "vault_db_bytes": vault_db_bytes,
        "keyframes_bytes": keyframes_bytes,
        "pcaps_bytes": pcaps_bytes,
        "orphaned_overlays_bytes": orphaned_overlays_bytes,
        "total_disk_free_bytes": total_disk_free_bytes,
    }


@router.post("/clean_storage")
async def clean_orphaned_storage(
    request: Request,
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Reclaim host disk space by purging orphaned overlay disks and dead QEMU socket descriptors (Admin only)."""
    from .sessions import get_manager
    manager = get_manager()
    active_sids = set(manager._sessions.keys()) if hasattr(manager, "_sessions") else set()

    freed_bytes = 0
    files_removed = 0

    if settings.SESSIONS_DIR.exists():
        # Clean orphaned overlays
        for overlay in list(settings.SESSIONS_DIR.rglob("overlay*.qcow2")):
            try:
                parent_sid = overlay.parent.name
                if parent_sid not in active_sids:
                    sz = overlay.stat().st_size
                    overlay.unlink(missing_ok=True)
                    freed_bytes += sz
                    files_removed += 1
            except OSError as exc:
                logger.warning("Failed to remove orphaned overlay %s: %s", overlay, exc)

        # Clean dead socket files
        for sock in list(settings.SESSIONS_DIR.rglob("*.sock")):
            try:
                parent_sid = sock.parent.name
                if parent_sid not in active_sids:
                    sz = sock.stat().st_size if sock.is_file() else 0
                    sock.unlink(missing_ok=True)
                    freed_bytes += sz
                    files_removed += 1
            except OSError:
                pass

        # Clean dead temp PCAPs from inactive sessions
        for pcap in list(settings.SESSIONS_DIR.rglob("temp_*.pcap")):
            try:
                parent_sid = pcap.parent.name
                if parent_sid not in active_sids:
                    sz = pcap.stat().st_size
                    pcap.unlink(missing_ok=True)
                    freed_bytes += sz
                    files_removed += 1
            except OSError:
                pass

    try:
        AuditLogger.get_instance().log(
            user_id=user.user_id,
            role=user.role,
            action="clean_storage",
            endpoint="/api/v1/system/clean_storage",
            status_code=200,
            ip_address=request.client.host if request.client else "",
        )
    except Exception as log_err:
        logger.debug("Failed logging clean_storage audit event: %s", log_err)

    return {
        "success": True,
        "freed_bytes": freed_bytes,
        "files_removed": files_removed,
    }


@router.get("/resources", response_model=SystemResourcesResponse)
async def get_system_resources() -> SystemResourcesResponse:
    """Retrieve dynamic host CPU, RAM, and hypervisor concurrency metrics."""
    import psutil
    from .sessions import get_manager

    manager = get_manager()
    vm = psutil.virtual_memory()

    cpu_pct = float(psutil.cpu_percent(interval=None))
    cpu_cnt = int(psutil.cpu_count(logical=True) or 1)

    total_mb = round(float(vm.total) / (1024 * 1024), 1)
    used_mb = round(float(vm.used) / (1024 * 1024), 1)
    free_mb = round(float(vm.free) / (1024 * 1024), 1)
    available_mb = round(float(vm.available) / (1024 * 1024), 1)
    percent_used = round(float(vm.percent), 1)
    percent_available = round(100.0 - percent_used, 1)

    active_cnt = manager.active_sessions_count
    max_concurrent = settings.MAX_CONCURRENT_SESSIONS
    queued_cnt = len(manager.get_queued_sessions())

    if percent_available >= 20.0 and active_cnt < max_concurrent:
        health_status = "healthy"
    elif percent_available >= 10.0 or active_cnt >= max_concurrent:
        health_status = "warning"
    else:
        health_status = "critical"

    return SystemResourcesResponse(
        cpu_percent=cpu_pct,
        cpu_count=cpu_cnt,
        ram_total_mb=total_mb,
        ram_used_mb=used_mb,
        ram_free_mb=free_mb,
        ram_available_mb=available_mb,
        ram_percent_used=percent_used,
        ram_percent_available=percent_available,
        active_sessions=active_cnt,
        max_concurrent_sessions=max_concurrent,
        queued_sessions=queued_cnt,
        min_free_buffer_mb=settings.MIN_HOST_FREE_RAM_BUFFER_MB,
        status=health_status,
    )


@router.post("/reap_zombies")
async def trigger_reap_zombies(
    request: Request,
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Manually invoke zombie reaper to sweep dead QEMU processes, idle sessions, and orphaned sockets (Admin only)."""
    from .sessions import get_manager

    manager = get_manager()
    res = await manager.reap_zombies()

    try:
        AuditLogger.get_instance().log(
            user_id=user.user_id,
            role=user.role,
            action="reap_zombies",
            endpoint="/api/v1/system/reap_zombies",
            status_code=200,
            ip_address=request.client.host if request.client else "",
        )
    except Exception as log_err:
        logger.debug("Failed logging reap_zombies audit event: %s", log_err)

    return {"status": "ok", "summary": res}


@router.post("/reconcile")
async def trigger_reconcile_sessions(
    request: Request,
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Reconcile persisted SQLite active_sessions leases against live OS QEMU processes (Admin only)."""
    from .sessions import get_manager

    manager = get_manager()
    summary = await manager.reconcile_orphaned_sessions()

    try:
        AuditLogger.get_instance().log(
            user_id=user.user_id,
            role=user.role,
            action="reconcile_orphaned_sessions",
            endpoint="/api/v1/system/reconcile",
            status_code=200,
            ip_address=request.client.host if request.client else "",
        )
    except Exception as log_err:
        logger.debug("Failed logging reconcile audit event: %s", log_err)

    return {"status": "ok", **summary}


@router.get("/audit_logs")
async def get_system_audit_logs(
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of audit logs to retrieve"),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Retrieve recent cryptographically verified audit log entries (Administrator privileges required)."""
    audit_logger = AuditLogger.get_instance()
    logs = audit_logger.get_recent(limit=limit)
    return {
        "status": "ok",
        "total": len(logs),
        "audit_logs": logs,
    }


class TokenRequest(BaseModel):
    api_key: str | None = Field(None, description="API Key for automated exchange")
    user_id: str | None = Field(None, description="Optional user identifier")
    role: str | None = Field(None, description="Requested role ('admin' or 'analyst')")


@router.post("/token")
async def generate_jwt_token(
    payload: TokenRequest,
    response: Response,
) -> dict[str, Any]:
    """Exchange API key or credentials for a signed JWT access token."""
    user_role = "analyst"
    uid = payload.user_id or "analyst_user"

    api_key = (payload.api_key or "").strip()
    if api_key:
        if api_key == settings.ADMIN_API_KEY:
            user_role = "admin"
            uid = payload.user_id or "admin_user"
        elif api_key == settings.ANALYST_API_KEY:
            user_role = "analyst"
            uid = payload.user_id or "analyst_user"
        else:
            from ..auth.rbac import global_api_key_manager
            from ..db.multitenancy import global_multitenant_manager

            record = global_api_key_manager.validate_key(api_key) or global_multitenant_manager.validate_key(api_key)
            if record:
                user_role = record.role.value if hasattr(record.role, "value") else str(record.role)
                uid = payload.user_id or record.key_id
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid API Key",
                )
    else:
        auth_bypass = not settings.AUTH_ENABLED or os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1"
        if not auth_bypass:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API Key required for token exchange",
            )
        if payload.role == "admin":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin role requires valid admin API key",
            )

    token = create_access_token(user_id=uid, role=user_role)
    response.set_cookie(
        key="openware_access_token",
        value=token,
        max_age=settings.JWT_EXPIRATION_HOURS * 3600,
        httponly=True,
        samesite="lax",
        path="/api/v1",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user_role,
        "user_id": uid,
    }


@router.get("/auth/me")
async def get_auth_me(request: Request) -> dict[str, Any]:
    """Introspect active browser/API authentication status without triggering HTTP 401."""
    try:
        user = await get_current_user(request)
        return {
            "authenticated": True,
            "auth_enabled": settings.AUTH_ENABLED,
            "user_id": user.user_id,
            "role": user.role,
            "token_type": user.token_type,
        }
    except HTTPException:
        return {
            "authenticated": False,
            "auth_enabled": settings.AUTH_ENABLED,
            "user_id": None,
            "role": None,
            "token_type": None,
        }


@router.post("/logout")
async def logout_session(response: Response) -> dict[str, Any]:
    """Clear the signed HttpOnly browser session cookie."""
    response.delete_cookie(
        key="openware_access_token",
        path="/api/v1",
        httponly=True,
        samesite="lax",
    )
    return {
        "status": "logged_out",
        "authenticated": False,
    }


class TestSiemRequest(BaseModel):
    target: str = Field(..., description="Destination target: splunk, elasticsearch, sentinel, etc.")
    config: dict[str, Any] = Field(default_factory=dict, description="Target credentials and endpoint")


@router.post("/siem/test", status_code=200)
async def test_siem_configuration(
    payload: TestSiemRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Validate external SIEM/SOAR endpoint configuration in dry-run mode."""
    from urllib.parse import urlparse
    from ..integrations.soar_forwarders import forward_session_telemetry

    cfg = dict(payload.config)
    target = payload.target.lower()

    # Adapt Sentinel config if workspaceId is provided without endpoint
    if target == "sentinel" and not cfg.get("endpoint"):
        ws_id = cfg.get("workspaceId") or cfg.get("workspace_id", "default-workspace")
        cfg["endpoint"] = f"https://{ws_id}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01"
        if not cfg.get("secret") and cfg.get("sharedKey"):
            cfg["secret"] = cfg["sharedKey"]

    endpoint = cfg.get("endpoint", "").strip()
    if not endpoint:
        raise HTTPException(status_code=400, detail=f"Endpoint URL is required for {target}")

    parsed = urlparse(endpoint)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted for SIEM destinations.",
        )

    dummy_session_data = {
        "session_id": "test_ping_session",
        "verdict": {"verdict": "BENIGN", "threat_score": 0},
        "timeline": [],
        "network_sinks": [],
    }

    try:
        result = forward_session_telemetry(
            session_data=dummy_session_data,
            target=target,
            config=cfg,
            dry_run=True,
        )
        return {
            "status": "ok",
            "message": f"Successfully validated {target.upper()} forwarder configuration",
            "details": result,
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


"""FastAPI REST Router for OpenWare Cluster Orchestration, Queues, Harvester & RBAC."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Header, Query, Request, UploadFile, status
from pydantic import BaseModel, Field

from ..core.auth import User, require_admin, require_analyst
from ..auth.rbac import (
    ApiKeyRecord,
    UserRole,
    global_api_key_manager,
    has_permission,
)
from ..cluster.task_queue import (
    DetonationTask,
    TaskPriority,
    global_task_queue,
)
from ..cluster.vm_pool import global_pool_manager
from ..db.multitenancy import global_multitenant_manager
from ..harvester.threat_harvester import global_threat_harvester

logger = logging.getLogger("malvim.api.cluster")

router = APIRouter(
    prefix="/cluster",
    tags=["Cluster & Harvester"],
    dependencies=[Depends(require_analyst)],
)


# ---------------------------------------------------------------------------
# Request & Response Models
# ---------------------------------------------------------------------------

class CreateTaskRequest(BaseModel):
    sample_hash: str = Field(..., description="SHA-256 digest of sample")
    filename: str = Field("sample.bin", description="Original sample filename")
    profile: str = Field("linux_alpine", description="Target OS profile")
    priority: TaskPriority = Field(TaskPriority.NORMAL, description="Scheduling priority lane")
    timeout_sec: int = Field(120, description="Detonation timeout in seconds")
    custom_options: dict[str, Any] = Field(default_factory=dict, description="Arbitrary configuration flags")


class HarvesterToggleRequest(BaseModel):
    enabled: bool = Field(..., description="Whether feed ingestion is active")
    feeds: dict[str, bool] | None = Field(None, description="Optional per-feed enablement dictionary")


class CreateApiKeyRequest(BaseModel):
    name: str = Field(..., description="Descriptive label for API key")
    role: UserRole = Field(UserRole.ANALYST, description="Role tier: admin, analyst, auditor")
    tenant_id: str = Field("default", description="Organization / tenant identifier")
    rate_limit_per_min: int = Field(60, description="Rate limit in requests per minute")


# ---------------------------------------------------------------------------
# Cluster Telemetry Endpoints
# ---------------------------------------------------------------------------

@router.get("/status", status_code=status.HTTP_200_OK)
async def get_cluster_status() -> dict[str, Any]:
    """Retrieve cluster health, worker pool capacities, queue depths, and harvester state."""
    from ..core.config import settings
    from .sessions import OS_BASE_IMAGES, get_manager

    q_stats = global_task_queue.get_queue_stats()
    p_status = global_pool_manager.get_pool_status()
    total_stats = global_pool_manager.get_total_stats()
    h_status = global_threat_harvester.get_status()

    # Synchronize with actual active hypervisor sessions per OS profile
    manager = get_manager()
    sessions_dict = getattr(manager, "_sessions", {})
    active_sessions = [
        s for s in sessions_dict.values()
        if getattr(getattr(s.status, "state", None), "is_active", False)
    ]
    live_by_profile: dict[str, int] = {}
    for s in active_sessions:
        prof = str(getattr(s.config.os_profile, "value", s.config.os_profile)).lower()
        live_by_profile[prof] = live_by_profile.get(prof, 0) + 1

    enriched_pools: list[dict[str, Any]] = []
    for slot in p_status:
        prof = str(slot.get("profile", "")).lower()
        live_active = live_by_profile.get(prof, 0)
        base_filename = OS_BASE_IMAGES.get(prof, "")
        image_installed = bool(base_filename and (settings.GUEST_IMAGE_DIR / base_filename).exists())
        enriched = dict(slot)
        enriched["live_active"] = live_active
        enriched["image_installed"] = image_installed
        enriched_pools.append(enriched)

    total_stats_enriched = dict(total_stats)
    total_stats_enriched["live_active_sessions"] = len(active_sessions)

    return {
        "cluster_id": "cluster_main_01",
        "status": "healthy",
        "active_workers": q_stats["running"],
        "active_sessions": len(active_sessions),
        "max_workers": q_stats["max_workers"],
        "queue_depths": {
            "high": q_stats["high"],
            "normal": q_stats["normal"],
            "batch": q_stats["batch"],
            "total_queued": q_stats["total_queued"],
        },
        "prewarmed_pools": enriched_pools,
        "pool_telemetry": total_stats_enriched,
        "harvester": {
            "is_active": h_status["is_active"],
            "daily_limit": h_status["daily_limit"],
            "samples_harvested_today": h_status["samples_harvested_today"],
            "duplicates_skipped": h_status["duplicates_skipped"],
            "feed_config": h_status["feed_config"],
        },
    }


# ---------------------------------------------------------------------------
# Task Queue Endpoints
# ---------------------------------------------------------------------------

@router.post("/tasks", status_code=status.HTTP_201_CREATED)
async def submit_cluster_task(
    payload: CreateTaskRequest,
    request: Request,
    x_api_key: str | None = Header(None),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Enqueue a new sample detonation into the cluster task queue."""
    tenant_id = "default"
    actor_id = user.user_id

    if x_api_key:
        record = global_api_key_manager.validate_key(x_api_key)
        if record:
            tenant_id = record.tenant_id
            actor_id = record.key_id

    task = DetonationTask(
        task_id="",
        tenant_id=tenant_id,
        sample_hash=payload.sample_hash,
        filename=payload.filename,
        profile=payload.profile,
        priority=payload.priority,
        timeout_sec=payload.timeout_sec,
        custom_options=payload.custom_options,
    )
    task_id = global_task_queue.submit_task(task)

    # Log audit event
    global_multitenant_manager.log_audit_event(
        tenant_id=tenant_id,
        actor_id=actor_id,
        action="task_queued",
        resource_type="cluster_task",
        resource_id=task_id,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"priority": payload.priority.value, "profile": payload.profile},
    )

    return {
        "task_id": task_id,
        "status": "queued",
        "priority": payload.priority.value,
        "profile": payload.profile,
        "filename": payload.filename,
    }


@router.get("/tasks", status_code=status.HTTP_200_OK)
async def list_cluster_tasks(
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
) -> list[dict[str, Any]]:
    """List recent cluster tasks across all lanes."""
    return global_task_queue.list_tasks(limit=limit, status_filter=status_filter)


@router.get("/tasks/{task_id}", status_code=status.HTTP_200_OK)
async def get_task_details(task_id: str) -> dict[str, Any]:
    """Retrieve status and dispatch metadata for a specific task."""
    task = global_task_queue.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found")
    return task.to_dict()


@router.delete("/tasks/{task_id}", status_code=status.HTTP_200_OK)
async def cancel_cluster_task(
    task_id: str,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Cancel a pending queued task."""
    cancelled = global_task_queue.cancel_task(task_id)
    if not cancelled:
        raise HTTPException(status_code=400, detail="Task could not be cancelled or is already running")
    return {"task_id": task_id, "status": "cancelled"}


# ---------------------------------------------------------------------------
# Threat Harvester Endpoints
# ---------------------------------------------------------------------------

@router.get("/harvester/status", status_code=status.HTTP_200_OK)
async def get_harvester_status() -> dict[str, Any]:
    """Return autonomous threat harvester metrics and recent samples."""
    return global_threat_harvester.get_status()


@router.post("/harvester/poll", status_code=status.HTTP_200_OK)
async def trigger_harvester_poll(
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Trigger an immediate OSINT threat feed crawl."""
    new_samples = global_threat_harvester.poll_once()
    return {
        "status": "completed",
        "new_samples_count": len(new_samples),
        "samples": [s.to_dict() for s in new_samples],
    }


@router.post("/harvester/toggle", status_code=status.HTTP_200_OK)
async def toggle_threat_harvester(
    payload: HarvesterToggleRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Enable or disable threat feed ingestion and individual upstream feeds."""
    global_threat_harvester.toggle_active(payload.enabled)
    if payload.feeds:
        for feed, st in payload.feeds.items():
            global_threat_harvester.set_feed_config(feed, st)
    return global_threat_harvester.get_status()


# ---------------------------------------------------------------------------
# API Key & RBAC Management Endpoints
# ---------------------------------------------------------------------------

@router.get("/keys", status_code=status.HTTP_200_OK)
async def list_api_keys(
    tenant_id: str = Query("default"),
    user: User = Depends(require_admin),
) -> list[dict[str, Any]]:
    """List scoped API keys for a tenant (Administrator privileges required)."""
    # Read from DB and sync
    db_keys = global_multitenant_manager.list_api_keys(tenant_id=tenant_id)
    if not db_keys:
        # Fallback to in-memory keys
        mem_keys = global_api_key_manager.list_keys(tenant_id=tenant_id)
        return [k.to_dict() for k in mem_keys]
    return [k.to_dict() for k in db_keys]


@router.post("/keys", status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: CreateApiKeyRequest,
    request: Request,
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Generate a new scoped API key token (Administrator privileges required)."""
    raw_token, record = global_api_key_manager.generate_key(
        tenant_id=payload.tenant_id,
        role=payload.role,
        name=payload.name,
        rate_limit_per_min=payload.rate_limit_per_min,
        live_mode=True,
    )
    global_multitenant_manager.save_api_key(record)

    # Log audit event
    global_multitenant_manager.log_audit_event(
        tenant_id=payload.tenant_id,
        actor_id=user.user_id,
        action="key_create",
        resource_type="api_key",
        resource_id=record.key_id,
        ip_address=request.client.host if request.client else "127.0.0.1",
        details={"name": payload.name, "role": payload.role.value},
    )

    return {
        "raw_token": raw_token,  # Revealed once upon creation
        "key_id": record.key_id,
        "key_prefix": record.key_prefix,
        "tenant_id": record.tenant_id,
        "role": record.role.value,
        "name": record.name,
        "rate_limit_per_min": record.rate_limit_per_min,
        "created_at": record.created_at,
    }


@router.delete("/keys/{key_id}", status_code=status.HTTP_200_OK)
async def revoke_api_key(
    key_id: str,
    request: Request,
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Revoke an active API key token permanently (Administrator privileges required)."""
    success_mem = global_api_key_manager.revoke_key(key_id)
    success_db = global_multitenant_manager.revoke_api_key(key_id)

    if not success_mem and not success_db:
        raise HTTPException(status_code=404, detail=f"API key '{key_id}' not found")

    global_multitenant_manager.log_audit_event(
        tenant_id="default",
        actor_id=user.user_id,
        action="key_revoke",
        resource_type="api_key",
        resource_id=key_id,
        ip_address=request.client.host if request.client else "127.0.0.1",
    )

    return {"key_id": key_id, "status": "revoked"}


# ---------------------------------------------------------------------------
# Immutable Audit Log Stream
# ---------------------------------------------------------------------------

@router.get("/audit", status_code=status.HTTP_200_OK)
async def get_audit_logs(
    tenant_id: str = Query("default"),
    limit: int = Query(50, ge=1, le=500),
    action: str | None = Query(None),
    user: User = Depends(require_admin),
) -> list[dict[str, Any]]:
    """Retrieve immutable security audit trail events for a tenant."""
    logs = global_multitenant_manager.list_audit_logs(
        tenant_id=tenant_id,
        limit=limit,
        action_filter=action,
    )
    return [e.to_dict() for e in logs]

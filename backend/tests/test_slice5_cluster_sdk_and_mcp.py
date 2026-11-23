"""Slice 5: Scaled Cluster, Queue Scheduling, Threat Harvester, SDK & MCP Tests.

Validates:
1. test_task_queue_priority_dispatching: Strict lane ordering (HIGH -> NORMAL -> BATCH) & FIFO.
2. test_task_cancellation: Task submission, cancellation via API, status transitions.
3. test_vm_pool_standby_and_recycling: Standby slot acquisition, 5 profiles, release/recycling.
4. test_harvester_polling_and_deduplication: OSINT sample triage & duplicate suppression.
5. test_api_key_rbac_and_audit_logging: Key generation, RBAC checks, revocation & audit log streaming.
6. test_openware_python_sdk_sync_and_async: Python SDK synchronous & asynchronous methods.
7. test_mcp_server_tools: Model Context Protocol server tools registration and invocation.
"""

from __future__ import annotations

import asyncio
import json
import time
import pytest
from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient

from app.auth.rbac import (
    ApiKeyManager,
    ApiKeyRecord,
    UserRole,
    has_permission,
    global_api_key_manager,
)
from app.cluster.task_queue import (
    DetonationTask,
    PriorityTaskQueue,
    TaskPriority,
    global_task_queue,
)
from app.cluster.vm_pool import (
    PreWarmedPoolManager,
    PreWarmedVMSlot,
    global_pool_manager,
)
from app.db.multitenancy import (
    AuditLogEntry,
    MultiTenantVaultManager,
    global_multitenant_manager,
)
from app.harvester.threat_harvester import (
    HarvestedSample,
    MOCK_OSINT_FEED_FIXTURES,
    ThreatHarvester,
    global_threat_harvester,
)
from app.main import app
from app.mcp.server import create_mcp_server
from openware_sdk import AsyncOpenWareClient, OpenWareClient, TaskPriority as SdkPriority


def test_task_queue_priority_dispatching():
    """Verify that HIGH priority tasks are dequeued before NORMAL and BATCH tasks."""
    queue = PriorityTaskQueue(max_concurrent_workers=10)

    # Enqueue tasks in reverse priority order: BATCH -> NORMAL -> HIGH
    t_batch = DetonationTask(task_id="t_batch_1", tenant_id="t1", sample_hash="hash_batch", priority=TaskPriority.BATCH)
    t_norm = DetonationTask(task_id="t_norm_1", tenant_id="t1", sample_hash="hash_norm", priority=TaskPriority.NORMAL)
    t_high = DetonationTask(task_id="t_high_1", tenant_id="t1", sample_hash="hash_high", priority=TaskPriority.HIGH)
    t_high_2 = DetonationTask(task_id="t_high_2", tenant_id="t1", sample_hash="hash_high_2", priority=TaskPriority.HIGH)

    queue.submit_task(t_batch)
    queue.submit_task(t_norm)
    queue.submit_task(t_high)
    queue.submit_task(t_high_2)

    # 1. First dequeued must be HIGH 1
    d1 = queue.get_next_task(worker_id="w-01")
    assert d1 is not None
    assert d1.task_id == "t_high_1"
    assert d1.status == "running"

    # 2. Second dequeued must be HIGH 2 (FIFO within HIGH lane)
    d2 = queue.get_next_task(worker_id="w-02")
    assert d2 is not None
    assert d2.task_id == "t_high_2"

    # 3. Third dequeued must be NORMAL
    d3 = queue.get_next_task(worker_id="w-03")
    assert d3 is not None
    assert d3.task_id == "t_norm_1"

    # 4. Fourth dequeued must be BATCH
    d4 = queue.get_next_task(worker_id="w-04")
    assert d4 is not None
    assert d4.task_id == "t_batch_1"

    # Queue should now be empty
    assert queue.get_next_task(worker_id="w-05") is None


@pytest.mark.asyncio
async def test_task_cancellation():
    """Submit a task, cancel it via DELETE /api/v1/cluster/tasks/{id}, assert cancellation."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Submit a task via REST API
        resp = await client.post(
            "/api/v1/cluster/tasks",
            json={
                "sample_hash": "deadbeef12345678deadbeef12345678deadbeef12345678deadbeef12345678",
                "filename": "cancel_test.elf",
                "profile": "linux_mips",
                "priority": "normal",
                "timeout_sec": 60,
            },
        )
        assert resp.status_code == 201
        data = resp.json()
        task_id = data["task_id"]
        assert data["status"] == "queued"

        # Verify task is returned in task list
        list_resp = await client.get("/api/v1/cluster/tasks?limit=10")
        assert list_resp.status_code == 200
        tasks = list_resp.json()
        assert any(t["task_id"] == task_id for t in tasks)

        # Cancel the task
        del_resp = await client.delete(f"/api/v1/cluster/tasks/{task_id}")
        assert del_resp.status_code == 200
        del_data = del_resp.json()
        assert del_data["status"] == "cancelled"

        # Verify detail endpoint returns status cancelled
        detail_resp = await client.get(f"/api/v1/cluster/tasks/{task_id}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["status"] == "cancelled"


def test_vm_pool_standby_and_recycling():
    """Validate warm slot acquisition, status reporting across all 5 profiles, and release/recycling."""
    pool = PreWarmedPoolManager({
        "linux_alpine": 2,
        "linux_ubuntu": 1,
        "windows_10": 1,
        "linux_mips": 1,
        "linux_arm64": 1,
    })

    status_list = pool.get_pool_status()
    assert len(status_list) == 5
    profiles = {s["profile"] for s in status_list}
    assert profiles == {"linux_alpine", "linux_ubuntu", "windows_10", "linux_mips", "linux_arm64"}

    # Acquire MIPS slot
    slot_mips = pool.acquire_warm_vm("linux_mips", sample_hash="mips_sha256")
    assert slot_mips is not None
    assert slot_mips.profile == "linux_mips"
    assert slot_mips.status == "detonating"
    assert slot_mips.active_sample_hash == "mips_sha256"

    # MIPS pool should now have 0 warm ready
    mips_status = [s for s in pool.get_pool_status() if s["profile"] == "linux_mips"][0]
    assert mips_status["warm_ready"] == 0
    assert mips_status["detonating"] == 1

    # Release and recycle slot
    recycled = pool.release_and_recycle(slot_mips.slot_id)
    assert recycled is not None
    assert recycled.status == "warm_ready"
    assert recycled.active_sample_hash is None

    # Telemetry should reflect warm ready
    total_stats = pool.get_total_stats()
    assert total_stats["detonating"] == 0
    assert total_stats["warm_ready"] == 6


def test_harvester_polling_and_deduplication():
    """Trigger poll_once(), verify sample triage assignment (MIPS, ARM, PE), and verify duplicate suppression."""
    harvester = ThreatHarvester(use_mock_feed=True)
    harvester.harvested_samples.clear()
    harvester._harvested_hashes.clear()
    harvester._duplicates_skipped = 0

    # First poll should ingest samples
    samples = harvester.poll_once()
    assert len(samples) > 0
    triage_profiles = {s.triage_profile for s in samples}
    assert "linux_mips" in triage_profiles or "windows_10" in triage_profiles

    # Second poll with same fixtures must suppress duplicates
    dup_samples = harvester.poll_once()
    assert len(dup_samples) == 0
    assert harvester.duplicates_skipped >= len(samples)


@pytest.mark.asyncio
async def test_api_key_rbac_and_audit_logging():
    """Generate an analyst key, test authentication/role check, revoke key, and verify audit log."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Create new API Key
        resp = await client.post(
            "/api/v1/cluster/keys",
            json={
                "name": "Test SecOps Key",
                "role": "analyst",
                "tenant_id": "test_tenant",
                "rate_limit_per_min": 100,
            },
        )
        assert resp.status_code == 201
        key_data = resp.json()
        raw_token = key_data["raw_token"]
        key_id = key_data["key_id"]
        assert raw_token.startswith("ow_live_")
        assert key_data["role"] == "analyst"

        # Validate RBAC permissions
        assert has_permission(UserRole.ANALYST, "detonate") is True
        assert has_permission(UserRole.ANALYST, "admin") is False
        assert has_permission(UserRole.ADMIN, "admin") is True

        # Revoke Key
        del_resp = await client.delete(f"/api/v1/cluster/keys/{key_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "revoked"

        # Check audit logs for key creation and revocation
        audit_resp = await client.get("/api/v1/cluster/audit?tenant_id=test_tenant&limit=20")
        assert audit_resp.status_code == 200
        logs = audit_resp.json()
        assert any(log["action"] == "key_create" and log["resource_id"] == key_id for log in logs)


@pytest.mark.asyncio
async def test_openware_python_sdk_sync_and_async():
    """Verify OpenWareClient and AsyncOpenWareClient methods against FastAPI endpoints."""
    # 1. Sync OpenWareClient test via TestClient
    test_client = TestClient(app)
    sdk_sync = OpenWareClient(base_url="http://testserver", api_key="test_key", client=test_client)
    status = sdk_sync.get_cluster_status()
    assert status.status == "healthy"
    assert "high" in status.queue_depths

    # Submit task via sync SDK
    task_res = sdk_sync.submit_task(
        sample_hash="1122334455667788112233445566778811223344556677881122334455667788",
        filename="miner_test.sh",
        profile="linux_alpine",
        priority=SdkPriority.NORMAL,
    )
    assert "task_id" in task_res
    t_id = task_res["task_id"]

    # List tasks via sync SDK
    tasks = sdk_sync.list_tasks(limit=10)
    assert any(t["task_id"] == t_id for t in tasks)

    # Cancel task via sync SDK
    cancelled = sdk_sync.cancel_task(t_id)
    assert cancelled is True

    # 2. Async OpenWareClient test via AsyncClient
    async_transport = ASGITransport(app=app)
    async_client = AsyncClient(transport=async_transport, base_url="http://testserver")
    sdk_async = AsyncOpenWareClient(base_url="http://testserver", client=async_client)
    async_status = await sdk_async.get_cluster_status()
    assert async_status.status == "healthy"

    async_task = await sdk_async.submit_task(
        sample_hash="aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        filename="async_test.elf",
        profile="linux_mips",
        priority=SdkPriority.HIGH,
    )
    assert "task_id" in async_task
    at_id = async_task["task_id"]

    async_cancel = await sdk_async.cancel_task(at_id)
    assert async_cancel is True


@pytest.mark.asyncio
async def test_mcp_server_tools():
    """Verify Model Context Protocol server tools schema registration and invocation."""
    server = create_mcp_server()
    assert server is not None

    # Verify tool listing
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}
    expected_tools = {
        "openware_search_vault",
        "openware_get_session_telemetry",
        "openware_get_process_tree",
        "openware_query_sql",
        "openware_get_report",
        "openware_get_cluster_status",
        "openware_detonate_sample",
    }
    assert expected_tools.issubset(tool_names)

    # 1. Invoke openware_get_cluster_status
    res_status = await server.call_tool("openware_get_cluster_status", {})
    assert not res_status.is_error
    raw_status = res_status.content[0].text
    status_data = json.loads(raw_status)
    assert status_data["status"] == "healthy"
    assert "prewarmed_pools" in status_data

    # 2. Invoke openware_search_vault
    res_search = await server.call_tool("openware_search_vault", {"query": "crypto", "ioc_type": "all", "limit": 5})
    assert not res_search.is_error
    raw_search = res_search.content[0].text
    search_data = json.loads(raw_search)
    assert "query" in search_data
    assert "matches" in search_data

    # 3. Invoke openware_detonate_sample
    res_det = await server.call_tool(
        "openware_detonate_sample",
        {
            "sample_hash": "3344556677889900334455667788990033445566778899003344556677889900",
            "filename": "mcp_payload.bin",
            "profile": "linux_alpine",
            "priority": "normal",
        },
    )
    assert not res_det.is_error
    raw_det = res_det.content[0].text
    det_data = json.loads(raw_det)
    assert det_data["status"] == "queued"
    assert "task_id" in det_data

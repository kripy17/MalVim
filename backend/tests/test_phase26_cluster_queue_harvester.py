"""Phase 26 (Milestone v2.3) Scaled Cluster, Task Queue, Multi-Tenancy & Threat Harvester Tests.

Verifies:
1. PriorityTaskQueue: 3 priority lanes (HIGH, NORMAL, BATCH), strict ordering, FIFO, throttling, and cancellation.
2. PreWarmedPoolManager: Multi-arch standby microVM pools, sub-500ms time-to-detonation, slot claim and recycle.
3. RBAC & ApiKeyManager: Key generation with ow_live_ prefix, SHA-256 hashing, rate limiting, and permission verification.
4. MultiTenantVaultManager: SQLite WAL multi-tenancy, immutable audit logging, and API key persistence.
5. ThreatHarvester: Autonomous 24/7 OSINT feeds, deduplication, auto-triage profile assignment, and batch queue dispatch.
6. OpenWare Standalone Python SDK: Client initialization, request headers, models, and async client interface.
7. REST API Endpoints:
   - GET /api/v1/cluster/status
   - POST /api/v1/cluster/tasks
   - GET /api/v1/cluster/tasks
   - GET /api/v1/cluster/tasks/{task_id}
   - DELETE /api/v1/cluster/tasks/{task_id}
   - GET /api/v1/cluster/harvester/status
   - POST /api/v1/cluster/harvester/poll
   - POST /api/v1/cluster/harvester/toggle
   - GET /api/v1/cluster/keys
   - POST /api/v1/cluster/keys
   - DELETE /api/v1/cluster/keys/{key_id}
   - GET /api/v1/cluster/audit
"""

from __future__ import annotations

import asyncio
import time
import uuid
import pytest
from httpx import AsyncClient, ASGITransport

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
from openware_sdk import (
    AsyncOpenWareClient,
    ClusterStatus,
    DetonationOptions,
    DetonationResult,
    OpenWareClient,
    TaskPriority as SdkTaskPriority,
)


# ---------------------------------------------------------------------------
# 1. Priority Task Queue Tests
# ---------------------------------------------------------------------------

def test_task_queue_priority_ordering():
    """Verify tasks are dispatched in strict priority order (HIGH -> NORMAL -> BATCH)."""
    queue = PriorityTaskQueue(max_concurrent_workers=10)

    # Submit tasks in mixed order
    batch_id = queue.submit_task({
        "sample_hash": "batch_hash_001",
        "priority": "batch",
        "filename": "batch.bin",
    })
    normal_id = queue.submit_task({
        "sample_hash": "normal_hash_001",
        "priority": "normal",
        "filename": "normal.bin",
    })
    high_id = queue.submit_task({
        "sample_hash": "high_hash_001",
        "priority": "high",
        "filename": "high.bin",
    })

    # Strict priority dispatch: HIGH must be first
    t1 = queue.get_next_task(worker_id="w1")
    assert t1 is not None
    assert t1.task_id == high_id
    assert t1.priority == TaskPriority.HIGH
    assert t1.status == "running"

    # NORMAL must be second
    t2 = queue.get_next_task(worker_id="w2")
    assert t2 is not None
    assert t2.task_id == normal_id
    assert t2.priority == TaskPriority.NORMAL

    # BATCH must be third
    t3 = queue.get_next_task(worker_id="w3")
    assert t3 is not None
    assert t3.task_id == batch_id
    assert t3.priority == TaskPriority.BATCH

    # Queue should now be empty
    assert queue.get_next_task() is None


def test_task_queue_concurrency_throttling():
    """Verify queue enforces max_concurrent_workers limit."""
    queue = PriorityTaskQueue(max_concurrent_workers=2)

    t1_id = queue.submit_task({"sample_hash": "h1", "priority": "high"})
    t2_id = queue.submit_task({"sample_hash": "h2", "priority": "high"})
    t3_id = queue.submit_task({"sample_hash": "h3", "priority": "high"})

    # Claim first 2 workers
    w1 = queue.get_next_task(worker_id="worker_1")
    w2 = queue.get_next_task(worker_id="worker_2")
    assert w1 is not None and w2 is not None

    # Third task must be throttled
    w3 = queue.get_next_task(worker_id="worker_3")
    assert w3 is None

    stats = queue.get_queue_stats()
    assert stats["running"] == 2
    assert stats["high"] == 1
    assert stats["total_queued"] == 1

    # Mark first task completed, capacity should free up
    queue.mark_completed(t1_id, session_id="sess_done_1")
    w3_retry = queue.get_next_task(worker_id="worker_3")
    assert w3_retry is not None
    assert w3_retry.task_id == t3_id


def test_task_queue_cancellation():
    """Verify queued tasks can be cancelled cleanly."""
    queue = PriorityTaskQueue(max_concurrent_workers=4)
    t_id = queue.submit_task({"sample_hash": "h_cancel", "priority": "normal"})

    assert queue.cancel_task(t_id) is True
    # Dequeue should skip the cancelled task
    assert queue.get_next_task() is None

    task = queue.get_task(t_id)
    assert task is not None
    assert task.status == "cancelled"


# ---------------------------------------------------------------------------
# 2. Pre-Warmed MicroVM Pool Tests
# ---------------------------------------------------------------------------

def test_prewarmed_pool_initialization_and_claim():
    """Verify pre-warmed pool provides instant standby slots across profiles."""
    pool = PreWarmedPoolManager()
    status = pool.get_pool_status()
    assert len(status) == 5  # alpine, ubuntu, win10, mips, arm64

    # Acquire an Alpine slot
    slot = pool.acquire_warm_vm("linux_alpine", sample_hash="deadbeef1234")
    assert slot is not None
    assert slot.profile == "linux_alpine"
    assert slot.status == "detonating"
    assert slot.active_sample_hash == "deadbeef1234"
    assert slot.warmup_duration_ms < 500.0  # Sub-500ms time-to-detonation

    # Total stats reflect 1 detonating
    total = pool.get_total_stats()
    assert total["detonating"] == 1
    assert total["avg_time_to_detonation_ms"] < 500.0

    # Recycle the slot
    recycled = pool.release_and_recycle(slot.slot_id)
    assert recycled is not None
    assert recycled.status == "warm_ready"
    assert recycled.active_sample_hash is None


def test_prewarmed_pool_multiarch_claim():
    """Verify warm VM acquisition for MIPS and ARM64 IoT architectures."""
    pool = PreWarmedPoolManager()

    mips_slot = pool.acquire_warm_vm("linux_mips")
    assert mips_slot is not None
    assert mips_slot.profile == "linux_mips"

    arm_slot = pool.acquire_warm_vm("linux_arm64")
    assert arm_slot is not None
    assert arm_slot.profile == "linux_arm64"


# ---------------------------------------------------------------------------
# 3. RBAC & ApiKeyManager Tests
# ---------------------------------------------------------------------------

def test_rbac_permission_matrix():
    """Verify RBAC role permission boundaries for admin, analyst, and auditor."""
    # Admin has wildcard access
    assert has_permission(UserRole.ADMIN, "detonate") is True
    assert has_permission(UserRole.ADMIN, "keys_manage") is True
    assert has_permission(UserRole.ADMIN, "cluster_manage") is True

    # Analyst has detonation and analysis access, but not key/cluster admin
    assert has_permission(UserRole.ANALYST, "detonate") is True
    assert has_permission(UserRole.ANALYST, "retro_hunt") is True
    assert has_permission(UserRole.ANALYST, "keys_manage") is False
    assert has_permission(UserRole.ANALYST, "cluster_manage") is False

    # Auditor is strictly read-only
    assert has_permission(UserRole.AUDITOR, "view") is True
    assert has_permission(UserRole.AUDITOR, "audit_view") is True
    assert has_permission(UserRole.AUDITOR, "detonate") is False
    assert has_permission(UserRole.AUDITOR, "fork") is False


def test_api_key_lifecycle_and_rate_limiting():
    """Verify API key creation, prefixing, SHA-256 hashing, rate limiting, and revocation."""
    mgr = ApiKeyManager()

    # Generate key
    raw_token, record = mgr.generate_key(
        tenant_id="tenant_alpha",
        role=UserRole.ANALYST,
        name="CI/CD Ingestion Key",
        rate_limit_per_min=5,
    )
    assert raw_token.startswith("ow_live_")
    assert record.key_prefix.startswith("ow_live_")
    assert record.key_hash == ApiKeyManager.hash_token(raw_token)
    assert record.role == UserRole.ANALYST

    # Validation succeeds (consumes 1 of 5 quota)
    val_record = mgr.validate_key(raw_token)
    assert val_record is not None
    assert val_record.key_id == record.key_id

    # Rate limiting enforces threshold (4 more requests up to 5/min limit)
    for _ in range(4):
        assert mgr.check_rate_limit(record.key_id) is True
    # 6th request within same minute should fail
    assert mgr.check_rate_limit(record.key_id) is False

    # Revocation invalidates key immediately
    assert mgr.revoke_key(record.key_id) is True
    assert mgr.validate_key(raw_token) is None


# ---------------------------------------------------------------------------
# 4. Multi-Tenant Vault & Audit Log Tests
# ---------------------------------------------------------------------------

def test_multitenant_vault_audit_logging(tmp_path):
    """Verify SQLite WAL audit logging, tenant isolation, and query filtering."""
    db_file = tmp_path / "test_tenant_vault.db"
    mgr = MultiTenantVaultManager(db_path=db_file)

    # Create tenant
    mgr.create_tenant("org_cyber", "Cyber Defense Corp")

    # Save API key
    key_record = ApiKeyRecord(
        key_id="key_test_123",
        key_hash=ApiKeyManager.hash_token("test_secret"),
        key_prefix="ow_live_test",
        tenant_id="org_cyber",
        role=UserRole.ANALYST,
        name="SOC Analyst Key",
    )
    mgr.save_api_key(key_record)

    # Log audit events
    mgr.log_audit_event(
        tenant_id="org_cyber",
        actor_id="key_test_123",
        action="detonate",
        resource_type="sample",
        resource_id="sha256_deadbeef",
        ip_address="192.168.1.50",
        details={"profile": "windows_10"},
    )
    mgr.log_audit_event(
        tenant_id="org_cyber",
        actor_id="admin_user",
        action="key_create",
        resource_type="api_key",
        resource_id="key_test_456",
        ip_address="10.0.0.1",
    )

    # Query audit logs
    logs = mgr.list_audit_logs(tenant_id="org_cyber", limit=10)
    assert len(logs) == 2
    assert logs[0].action in ("detonate", "key_create")

    # Filter by action
    detonate_logs = mgr.list_audit_logs(tenant_id="org_cyber", action_filter="detonate")
    assert len(detonate_logs) == 1
    assert detonate_logs[0].action == "detonate"
    assert detonate_logs[0].resource_id == "sha256_deadbeef"


# ---------------------------------------------------------------------------
# 5. Threat Harvester Tests
# ---------------------------------------------------------------------------

def test_threat_harvester_mock_crawl_and_deduplication():
    """Verify threat harvester polls OSINT feeds, deduplicates samples, and auto-triages profiles."""
    harvester = ThreatHarvester(use_mock_feed=True, daily_limit=50)

    # First crawl fetches mock fixtures
    samples = harvester.poll_once()
    assert len(samples) == len(MOCK_OSINT_FEED_FIXTURES)
    assert harvester.samples_harvested_today == len(MOCK_OSINT_FEED_FIXTURES)

    # Verify auto-triage profile assignment
    mips_sample = next(s for s in samples if s.file_type == "elf" and "mips" in s.sample_name)
    assert mips_sample.triage_profile == "linux_mips"

    pe_sample = next(s for s in samples if s.file_type == "pe")
    assert pe_sample.triage_profile == "windows_10"

    # Second crawl should skip duplicates
    second_run = harvester.poll_once()
    assert len(second_run) == 0
    assert harvester.duplicates_skipped >= len(MOCK_OSINT_FEED_FIXTURES)


def test_threat_harvester_queue_dispatch():
    """Verify threat harvester enqueues new samples into the batch priority lane."""
    queue = PriorityTaskQueue(max_concurrent_workers=5)
    harvester = ThreatHarvester(use_mock_feed=True)

    dispatched = harvester.poll_and_enqueue(queue=queue)
    assert len(dispatched) == len(MOCK_OSINT_FEED_FIXTURES)

    stats = queue.get_queue_stats()
    assert stats["batch"] == len(MOCK_OSINT_FEED_FIXTURES)
    assert stats["high"] == 0
    assert stats["normal"] == 0


# ---------------------------------------------------------------------------
# 6. Standalone Python SDK Tests
# ---------------------------------------------------------------------------

def test_openware_python_sdk_initialization():
    """Verify OpenWareClient and AsyncOpenWareClient initialization and header generation."""
    client = OpenWareClient(base_url="https://sandbox.internal:8443", api_key="ow_live_abcdef123456")
    assert client.base_url == "https://sandbox.internal:8443"
    assert client.api_key == "ow_live_abcdef123456"

    headers = client._headers()
    assert headers["X-API-Key"] == "ow_live_abcdef123456"
    assert "OpenWare-Python-SDK" in headers["User-Agent"]

    async_client = AsyncOpenWareClient(base_url="http://localhost:8000")
    assert async_client.base_url == "http://localhost:8000"
    assert async_client.api_key is None
    assert "X-API-Key" not in async_client._headers()


# ---------------------------------------------------------------------------
# 7. Cluster REST API Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_api_cluster_status():
    """Verify GET /api/v1/cluster/status returns valid health, queues, and pool telemetry."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        resp = await ac.get("/api/v1/cluster/status")
        assert resp.status_code == 200
        data = resp.json()

        assert data["status"] == "healthy"
        assert "queue_depths" in data
        assert "prewarmed_pools" in data
        assert "harvester" in data
        assert isinstance(data["prewarmed_pools"], list)


@pytest.mark.asyncio
async def test_api_cluster_task_lifecycle():
    """Verify task submission, listing, detail retrieval, and cancellation via REST API."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. Submit a task
        create_resp = await ac.post(
            "/api/v1/cluster/tasks",
            json={
                "sample_hash": "a1b2c3d4e5f67890123456789012345678901234567890123456789012345678",
                "filename": "suspicious_loader.elf",
                "profile": "linux_alpine",
                "priority": "high",
                "timeout_sec": 90,
            },
        )
        assert create_resp.status_code == 201
        c_data = create_resp.json()
        task_id = c_data["task_id"]
        assert task_id.startswith("task_")
        assert c_data["priority"] == "high"

        # 2. List tasks
        list_resp = await ac.get("/api/v1/cluster/tasks")
        assert list_resp.status_code == 200
        tasks = list_resp.json()
        assert any(t["task_id"] == task_id for t in tasks)

        # 3. Get task details
        get_resp = await ac.get(f"/api/v1/cluster/tasks/{task_id}")
        assert get_resp.status_code == 200
        d_data = get_resp.json()
        assert d_data["task_id"] == task_id
        assert d_data["filename"] == "suspicious_loader.elf"

        # 4. Cancel task
        del_resp = await ac.delete(f"/api/v1/cluster/tasks/{task_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "cancelled"


@pytest.mark.asyncio
async def test_api_cluster_harvester_endpoints():
    """Verify GET /harvester/status, POST /harvester/poll, and POST /harvester/toggle."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Get status
        st_resp = await ac.get("/api/v1/cluster/harvester/status")
        assert st_resp.status_code == 200
        assert "is_active" in st_resp.json()

        # Trigger poll
        poll_resp = await ac.post("/api/v1/cluster/harvester/poll")
        assert poll_resp.status_code == 200
        p_data = poll_resp.json()
        assert p_data["status"] == "completed"
        assert "new_samples_count" in p_data

        # Toggle harvester
        toggle_resp = await ac.post(
            "/api/v1/cluster/harvester/toggle",
            json={"enabled": True, "feeds": {"MalwareBazaar": True, "ThreatFox": True}},
        )
        assert toggle_resp.status_code == 200
        assert toggle_resp.json()["is_active"] is True


@pytest.mark.asyncio
async def test_api_cluster_api_keys_and_audit():
    """Verify API key creation (ow_live_ prefix), listing, revocation, and immutable audit stream."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. Create API Key
        key_resp = await ac.post(
            "/api/v1/cluster/keys",
            json={
                "name": "Integration Test Key",
                "role": "analyst",
                "tenant_id": "default",
                "rate_limit_per_min": 120,
            },
        )
        assert key_resp.status_code == 201
        k_data = key_resp.json()
        assert k_data["raw_token"].startswith("ow_live_")
        key_id = k_data["key_id"]

        # 2. List API Keys
        list_resp = await ac.get("/api/v1/cluster/keys?tenant_id=default")
        assert list_resp.status_code == 200
        keys = list_resp.json()
        assert any(k["key_id"] == key_id for k in keys)

        # 3. Check audit log has key_create entry
        audit_resp = await ac.get("/api/v1/cluster/audit?tenant_id=default")
        assert audit_resp.status_code == 200
        audit_entries = audit_resp.json()
        assert len(audit_entries) >= 1
        assert any(e["action"] == "key_create" and e["resource_id"] == key_id for e in audit_entries)

        # 4. Revoke API Key
        del_resp = await ac.delete(f"/api/v1/cluster/keys/{key_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "revoked"

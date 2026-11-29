"""Unit and Integration Tests for Phase H2: Host Resource Governor, Pre-Flight RAM Checks & Concurrency Queue."""

import asyncio
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import (
    DetonationQueue,
    HypervisorError,
    HypervisorSession,
    SessionManager,
    get_required_profile_ram_mb,
)
from app.main import app


@pytest.fixture
def temp_sessions_dir():
    with tempfile.TemporaryDirectory(prefix="malvim_test_h2_") as tmp:
        yield Path(tmp)


def test_get_required_profile_ram_mb():
    """Verify minimum RAM calculation per OS profile."""
    # Alpine defaults to 512MB
    assert get_required_profile_ram_mb(OSProfile.LINUX_ALPINE) == 512
    assert get_required_profile_ram_mb(OSProfile.LINUX_ALPINE, 2048) == 512
    assert get_required_profile_ram_mb(OSProfile.LINUX_ALPINE, 1024) == 1024

    # Ubuntu defaults to 1024MB
    assert get_required_profile_ram_mb(OSProfile.LINUX_UBUNTU) == 1024

    # Windows requires at least 4096MB
    assert get_required_profile_ram_mb(OSProfile.WINDOWS_10) == 4096
    assert get_required_profile_ram_mb(OSProfile.WINDOWS_10, 2048) == 4096
    assert get_required_profile_ram_mb(OSProfile.WINDOWS_11, 8192) == 8192


@pytest.mark.asyncio
async def test_alpine_boots_on_low_host_ram(temp_sessions_dir):
    """Verify linux_alpine requires 512 + 512 = 1024 MB total and boots on ~1900 MB free RAM."""
    manager = SessionManager(sessions_dir=temp_sessions_dir)

    mock_vm = MagicMock()
    mock_vm.total = 8 * 1024 * 1024 * 1024
    mock_vm.available = 1900 * 1024 * 1024  # 1900 MB available
    mock_vm.used = 6 * 1024 * 1024 * 1024
    mock_vm.free = 500 * 1024 * 1024
    mock_vm.percent = 75.0

    with patch("psutil.virtual_memory", return_value=mock_vm):
        has_ram, ram_info = manager.check_host_resources(OSProfile.LINUX_ALPINE, 512)
        assert has_ram is True
        assert ram_info["profile_ram_mb"] == 512
        assert ram_info["min_buffer_mb"] == 512
        assert ram_info["required_mb"] == 1024
        assert ram_info["available_mb"] == 1900.0

    await manager.shutdown_all()


def test_detonation_queue_ordering():
    """Verify FIFO ordering and position tracking in DetonationQueue."""
    queue = DetonationQueue()
    cfg1 = SessionConfig(session_id="sess_q1")
    cfg2 = SessionConfig(session_id="sess_q2")
    s1 = HypervisorSession(cfg1, vnc_display=0, ws_port=0)
    s2 = HypervisorSession(cfg2, vnc_display=0, ws_port=0)

    loop = asyncio.new_event_loop()
    try:
        pos1 = loop.run_until_complete(queue.enqueue(s1, reason="insufficient_host_memory"))
        pos2 = loop.run_until_complete(queue.enqueue(s2, reason="max_concurrent_sessions"))

        assert pos1 == 1
        assert pos2 == 2
        assert s1.status.queue_position == 1
        assert s2.status.queue_position == 2
        assert len(queue) == 2

        items = queue.list_queued()
        assert len(items) == 2
        assert items[0]["session_id"] == "sess_q1"
        assert items[0]["position"] == 1
        assert items[1]["session_id"] == "sess_q2"
        assert items[1]["position"] == 2

        popped = loop.run_until_complete(queue.pop_next())
        assert popped == s1
        assert s1.status.queue_position == 0
        assert s2.status.queue_position == 1
        assert len(queue) == 1
    finally:
        loop.close()


@pytest.mark.asyncio
async def test_preflight_ram_check_low_memory_enqueues(temp_sessions_dir):
    """When host free RAM < required_vm_ram + MIN_HOST_FREE_RAM_BUFFER_MB, session is enqueued."""
    manager = SessionManager(sessions_dir=temp_sessions_dir)

    # Mock psutil virtual_memory to report very low available RAM (e.g. 200MB)
    mock_vm = MagicMock()
    mock_vm.total = 16 * 1024 * 1024 * 1024
    mock_vm.available = 200 * 1024 * 1024  # 200MB available
    mock_vm.used = 15 * 1024 * 1024 * 1024
    mock_vm.free = 100 * 1024 * 1024
    mock_vm.percent = 98.7

    with patch("psutil.virtual_memory", return_value=mock_vm):
        has_ram, ram_info = manager.check_host_resources(OSProfile.WINDOWS_10, 4096)
        assert not has_ram
        assert ram_info["available_mb"] == 200.0
        assert ram_info["required_mb"] == 4096 + settings.MIN_HOST_FREE_RAM_BUFFER_MB

        # Create session with enqueue_if_busy=True
        cfg = SessionConfig(
            session_id="sess_low_ram",
            os_profile=OSProfile.WINDOWS_10,
            ram_mb=4096,
            custom_sessions_dir=temp_sessions_dir,
        )
        sess = await manager.create_session(cfg, enqueue_if_busy=True)

        assert sess.status.state == SessionState.QUEUED
        assert sess.status.queue_position == 1
        assert sess.status.queue_reason == "insufficient_host_memory"
        assert len(manager.get_queued_sessions()) == 1

        # With enqueue_if_busy=False, it raises HypervisorError
        cfg_reject = SessionConfig(
            session_id="sess_reject",
            os_profile=OSProfile.WINDOWS_10,
            ram_mb=4096,
            custom_sessions_dir=temp_sessions_dir,
        )
        with pytest.raises(HypervisorError) as exc_info:
            await manager.create_session(cfg_reject, enqueue_if_busy=False)
        assert "insufficient_host_memory" in str(exc_info.value)

    await manager.shutdown_all()


@pytest.mark.asyncio
async def test_concurrency_limit_enqueues_and_auto_promotes(temp_sessions_dir):
    """When active sessions reach MAX_CONCURRENT_SESSIONS, new ones are queued and auto-promoted upon termination."""
    orig_max = settings.MAX_CONCURRENT_SESSIONS
    object.__setattr__(settings, "MAX_CONCURRENT_SESSIONS", 2)
    mock_vm = MagicMock()
    mock_vm.total = 32 * 1024 * 1024 * 1024
    mock_vm.available = 16 * 1024 * 1024 * 1024
    mock_vm.used = 16 * 1024 * 1024 * 1024
    mock_vm.free = 16 * 1024 * 1024 * 1024
    mock_vm.percent = 50.0

    try:
        with patch("psutil.virtual_memory", return_value=mock_vm):
            manager = SessionManager(sessions_dir=temp_sessions_dir)

            # Create 2 sessions that immediately go active
            cfg1 = SessionConfig(session_id="sess_c1", custom_sessions_dir=temp_sessions_dir)
            cfg2 = SessionConfig(session_id="sess_c2", custom_sessions_dir=temp_sessions_dir)

            s1 = await manager.create_session(cfg1)
            s2 = await manager.create_session(cfg2)

            # Mark them as active
            s1.status.state = SessionState.RUNNING
            s2.status.state = SessionState.RUNNING
            assert manager.active_sessions_count == 2

            # 3rd session should be enqueued due to concurrency limit
            cfg3 = SessionConfig(session_id="sess_c3", custom_sessions_dir=temp_sessions_dir)
            s3 = await manager.create_session(cfg3)

            assert s3.status.state == SessionState.QUEUED
            assert s3.status.queue_position == 1
            assert s3.status.queue_reason == "max_concurrent_sessions_reached"
            assert len(manager.get_queued_sessions()) == 1

            # Now terminate s1; this releases a slot and triggers queue worker
            from unittest.mock import AsyncMock
            with patch.object(s3, "initialize", new_callable=AsyncMock), patch.object(s3, "spawn", new_callable=AsyncMock):
                await manager.terminate_session("sess_c1")

                # Allow queue worker event loop tick to promote s3
                for _ in range(20):
                    if s3.status.queue_position == 0 and len(manager.get_queued_sessions()) == 0:
                        break
                    await asyncio.sleep(0.05)

                assert len(manager.get_queued_sessions()) == 0
                assert s3.vnc_display > 0
                assert s3.ws_port > 0

            await manager.shutdown_all()
    finally:
        object.__setattr__(settings, "MAX_CONCURRENT_SESSIONS", orig_max)


@pytest.mark.asyncio
async def test_zombie_reaper_sweeps_idle_and_dead_processes(temp_sessions_dir):
    """Zombie watchdog sweeps dead QEMU processes and inactive idle sessions."""
    manager = SessionManager(sessions_dir=temp_sessions_dir)

    cfg = SessionConfig(session_id="sess_zombie", custom_sessions_dir=temp_sessions_dir)
    sess = await manager.create_session(cfg)
    sess.status.state = SessionState.RUNNING

    # Set last activity far in the past (> 900s)
    sess.last_activity_epoch = time.time() - 1200

    report = await manager.reap_zombies()
    assert "sess_zombie" in report["reaped_idle_sessions"]
    assert sess.status.state == SessionState.COMPLETED

    await manager.shutdown_all()


@pytest.mark.asyncio
async def test_api_system_resources_and_queue_endpoints():
    """Verify GET /api/v1/system/resources and GET /api/v1/sessions/queue."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. System resources endpoint
        resp = await client.get("/api/v1/system/resources")
        assert resp.status_code == 200
        data = resp.json()

        assert "cpu_percent" in data
        assert "ram_total_mb" in data
        assert "ram_available_mb" in data
        assert "ram_percent_available" in data
        assert "active_sessions" in data
        assert "max_concurrent_sessions" in data
        assert "queued_sessions" in data
        assert data["status"] in ("healthy", "warning", "critical")

        # 2. Sessions queue endpoint
        q_resp = await client.get("/api/v1/sessions/queue")
        assert q_resp.status_code == 200
        q_data = q_resp.json()

        assert "total_queued" in q_data
        assert "queue" in q_data
        assert "active_sessions" in q_data
        assert isinstance(q_data["queue"], list)

        # 3. Zombie reaper endpoint
        z_resp = await client.post("/api/v1/system/reap_zombies")
        assert z_resp.status_code == 200
        z_data = z_resp.json()
        assert z_data["status"] == "ok"
        assert "summary" in z_data


@pytest.mark.asyncio
async def test_detonate_api_returns_queued_on_constrained_resources():
    """Verify POST /api/v1/sessions/detonate returns status 'queued' when host RAM is constrained."""
    transport = ASGITransport(app=app)
    mock_vm = MagicMock()
    mock_vm.total = 16 * 1024 * 1024 * 1024
    mock_vm.available = 100 * 1024 * 1024  # 100MB
    mock_vm.used = 15.9 * 1024 * 1024 * 1024
    mock_vm.free = 50 * 1024 * 1024
    mock_vm.percent = 99.3

    with patch("psutil.virtual_memory", return_value=mock_vm):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            files = {"file": ("malicious.elf", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 40, "application/octet-stream")}
            data = {"os_profile": "linux_alpine", "timeout_sec": "60"}

            resp = await client.post("/api/v1/sessions/detonate", files=files, data=data)
            assert resp.status_code == 201
            res_json = resp.json()

            assert res_json["status"] == "queued"
            assert res_json["queue_position"] >= 1
            assert res_json["reason"] == "insufficient_host_memory"
            assert res_json["vnc_url"] == ""

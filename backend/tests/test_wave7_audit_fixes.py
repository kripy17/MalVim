"""Tests for Wave 7 Deep Gap Closure & Full-Stack Hardening.

Covers:
1. /api/v1/intel/feeds discovery endpoint
2. HypervisorSession process control state persistence and get_process_tree status annotation
"""

import pytest
from unittest.mock import MagicMock, AsyncMock
from fastapi.testclient import TestClient
from pathlib import Path

from app.main import app
from app.hypervisor.session_manager import HypervisorSession
from app.hypervisor.models import SessionConfig, OSProfile
from app.telemetry.models import GuestEvent, ActorInfo


client = TestClient(app)


def test_intel_feeds_endpoint():
    """Verify /api/v1/intel/feeds returns complete discovery metadata."""
    resp = client.get("/api/v1/intel/feeds")
    assert resp.status_code == 200
    data = resp.json()

    assert data["status"] == "operational"
    assert "generated_at_iso" in data
    assert "total_indicators" in data
    assert isinstance(data["total_indicators"], int)

    # Check blocklist_edl feed
    assert "blocklist_edl" in data
    assert data["blocklist_edl"]["url"] == "/api/v1/intel/blocklist.txt"
    assert data["blocklist_edl"]["format"] == "text/plain"
    assert "Palo Alto EDL" in data["blocklist_edl"]["compatibility"]

    # Check search_api
    assert "search_api" in data
    assert data["search_api"]["url"] == "/api/v1/intel/search"
    assert data["search_api"]["format"] == "application/json"

    # Check stats_api
    assert "stats_api" in data
    assert data["stats_api"]["url"] == "/api/v1/intel/stats"
    assert data["stats_api"]["format"] == "application/json"

    # Check feeds array representation
    assert "feeds" in data
    feed_ids = [f["id"] for f in data["feeds"]]
    assert "blocklist_edl" in feed_ids
    assert "search_api" in feed_ids
    assert "stats_api" in feed_ids


@pytest.mark.asyncio
async def test_process_control_lifecycle_tracking(tmp_path: Path):
    """Verify HypervisorSession tracks controlled process states and annotates process tree."""
    config = SessionConfig(
        session_id="test_wave7_proc_session",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=60,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=99,
        ws_port=6099,
        base_sessions_dir=tmp_path,
    )

    # Initially empty controlled processes
    assert session._controlled_processes == {}

    # Mock virtio reader
    session._virtio_reader = MagicMock()
    session._virtio_reader.send_command = AsyncMock(return_value=True)

    # 1. Suspend process 100
    res = await session.control_process(100, "suspend")
    assert res is True
    assert session._controlled_processes[100] == "suspended"

    # 2. Resume process 100
    res = await session.control_process(100, "resume")
    assert res is True
    assert session._controlled_processes[100] == "active"

    # 3. Kill process 200
    res = await session.kill_process(200)
    assert res is True
    assert session._controlled_processes[200] == "killed"

    # 4. Kill subtree at PID 300
    res = await session.control_process(300, "kill_tree")
    assert res is True
    assert session._controlled_processes[300] == "tree_terminated"

    # 5. Populate synthetic process events and verify get_process_tree annotates correctly
    session.events_history = [
        GuestEvent(
            session_id=session.session_id,
            relative_sec=1.0,
            category="process",
            action="execve",
            actor=ActorInfo(pid=100, ppid=1, exe="/tmp/stealer.elf", cmdline="/tmp/stealer.elf"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=2.0,
            category="process",
            action="execve",
            actor=ActorInfo(pid=200, ppid=1, exe="/bin/sh", cmdline="sh /tmp/dropper.sh"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=3.0,
            category="process",
            action="execve",
            actor=ActorInfo(pid=300, ppid=1, exe="/usr/bin/python", cmdline="python worker.py"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=4.0,
            category="process",
            action="fork",
            actor=ActorInfo(pid=301, ppid=300, exe="/bin/sh", cmdline="sh -c curl"),
            severity="info",
        ),
    ]

    # Re-suspend 100 for tree test
    await session.control_process(100, "suspend")

    tree = session.get_process_tree()
    node_map = {n.pid: n for n in tree}

    # PID 100 should be marked suspended
    assert 100 in node_map
    assert node_map[100].status == "suspended"

    # PID 200 should be marked killed
    assert 200 in node_map
    assert node_map[200].status == "killed"

    # PID 300 should be marked tree_terminated
    assert 300 in node_map
    assert node_map[300].status == "tree_terminated"

    # PID 301 (child of 300) should inherit tree_terminated status
    assert len(node_map[300].children) == 1
    child = node_map[300].children[0]
    assert child.pid == 301
    assert child.status == "tree_terminated"

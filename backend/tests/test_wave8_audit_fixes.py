"""Automated unit tests for Wave 8:
DAG Visual Lifecycle Synchronization, Hotkey Scope Isolation & UI De-duplication.
"""

import pytest
from pathlib import Path
from unittest.mock import MagicMock, AsyncMock

from app.hypervisor.models import SessionConfig, OSProfile
from app.hypervisor.session_manager import HypervisorSession
from app.telemetry.models import GuestEvent, ActorInfo, NetworkSinkEntry


@pytest.mark.asyncio
async def test_process_lifecycle_status_propagation_and_tree_sync(tmp_path: Path):
    """Verify that HypervisorSession correctly tracks suspended and tree_terminated statuses."""
    config = SessionConfig(
        session_id="test_wave8_proc_session",
        os_profile=OSProfile.WINDOWS_10,
        timeout_sec=60,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=99,
        ws_port=6099,
        base_sessions_dir=tmp_path,
    )
    session._virtio_reader = MagicMock()
    session._virtio_reader.send_command = AsyncMock(return_value=True)

    session.events_history = [
        GuestEvent(
            session_id=session.session_id,
            relative_sec=1.0,
            category="process",
            action="execve",
            actor=ActorInfo(pid=100, ppid=1, exe="/bin/sample.exe", cmdline="sample.exe"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=2.0,
            category="process",
            action="fork",
            actor=ActorInfo(pid=101, ppid=100, exe="/bin/cmd.exe", cmdline="cmd.exe"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=3.0,
            category="process",
            action="fork",
            actor=ActorInfo(pid=102, ppid=101, exe="/bin/powershell.exe", cmdline="powershell.exe"),
            severity="info",
        ),
        GuestEvent(
            session_id=session.session_id,
            relative_sec=4.0,
            category="process",
            action="fork",
            actor=ActorInfo(pid=103, ppid=100, exe="/bin/conhost.exe", cmdline="conhost.exe"),
            severity="info",
        ),
    ]

    # Initial tree: all processes running
    initial_tree = session.get_process_tree()
    node_map = {n.pid: n for n in initial_tree}
    assert 100 in node_map
    assert node_map[100].status == "running"

    # Suspend PID 103 (sibling)
    await session.control_process(103, "suspend")
    tree_after_suspend = session.get_process_tree()
    node_map = {n.pid: n for n in tree_after_suspend}
    root = node_map[100]
    child2 = next(c for c in root.children if c.pid == 103)
    assert child2.status == "suspended"

    # Terminate subtree rooted at PID 101 (child1 + grandchild)
    await session.control_process(101, "kill_tree")
    tree_after_kill = session.get_process_tree()
    node_map = {n.pid: n for n in tree_after_kill}
    root = node_map[100]
    child1 = next(c for c in root.children if c.pid == 101)
    grandchild = next(c for c in child1.children if c.pid == 102)
    assert child1.status == "tree_terminated"
    assert grandchild.status == "tree_terminated"

    # Resume PID 103
    await session.control_process(103, "resume")
    tree_after_resume = session.get_process_tree()
    node_map = {n.pid: n for n in tree_after_resume}
    root = node_map[100]
    child2 = next(c for c in root.children if c.pid == 103)
    assert child2.status == "active"


def test_ja3_fingerprint_sink_metadata_integrity():
    """Verify network sink JA3 and TLS metadata structure."""
    sink = NetworkSinkEntry(
        id="sink_flow_test_01",
        timestamp="2026-11-25T18:00:00Z",
        type="https",
        request="POST /api/exfil",
        ja3="771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
        sni="c2.threat-actor.org",
        tls_decrypted=True,
    )

    d = sink.to_dict()
    assert d["ja3"].startswith("771,")
    assert d["sni"] == "c2.threat-actor.org"
    assert d["tls_decrypted"] is True

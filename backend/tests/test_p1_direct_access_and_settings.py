"""Tests for Phase P1: Direct Guest Access Bridge (SSH & RDP)."""

import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from app.main import app
from app.hypervisor.models import OSProfile, SessionConfig, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.api.sessions import get_manager


def test_session_ports_allocation(tmp_path):
    """Verify HypervisorSession correctly allocates loopback SSH and RDP ports from vnc_display."""
    config = SessionConfig(
        session_id="sess_test_p1_ports",
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=7,
        ws_port=6087,
        base_sessions_dir=tmp_path,
    )

    assert session.vnc_display == 7
    assert session.vnc_port == 5907
    assert session.ssh_port == 2207
    assert session.rdp_port == 33897

    assert session.status.ssh_port == 2207
    assert session.status.rdp_port == 33897


def test_qemu_args_hostfwd_linux(tmp_path):
    """Verify Linux QEMU command line contains loopback hostfwd for SSH port 22."""
    config = SessionConfig(
        session_id="sess_test_linux_fwd",
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=3,
        ws_port=6083,
        base_sessions_dir=tmp_path,
    )
    args = session.build_qemu_args()
    args_str = " ".join(args)

    assert f"hostfwd=tcp:127.0.0.1:{session.ssh_port}-:22" in args_str
    assert "hostfwd=tcp:127.0.0.1:" in args_str
    assert "3389" not in args_str


def test_qemu_args_hostfwd_windows(tmp_path):
    """Verify Windows QEMU command line contains loopback hostfwd for RDP port 3389."""
    config = SessionConfig(
        session_id="sess_test_win_fwd",
        os_profile=OSProfile.WINDOWS_10,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=4,
        ws_port=6084,
        base_sessions_dir=tmp_path,
    )
    args = session.build_qemu_args()
    args_str = " ".join(args)

    assert f"hostfwd=tcp:127.0.0.1:{session.rdp_port}-:3389" in args_str
    assert "-:22" not in args_str


def test_api_connect_endpoints(tmp_path):
    """Verify REST API /connect/rdp and /connect/ssh endpoints return valid data and download profiles."""
    client = TestClient(app)

    # 404 for non-existent session
    resp_rdp_404 = client.get("/api/v1/sessions/nonexistent_sess_123/connect/rdp")
    assert resp_rdp_404.status_code == 404

    resp_ssh_404 = client.get("/api/v1/sessions/nonexistent_sess_123/connect/ssh")
    assert resp_ssh_404.status_code == 404

    # Register an active mock session in SessionManager
    manager = get_manager()
    sess_id = "sess_p1_active_test"
    config = SessionConfig(
        session_id=sess_id,
        os_profile=OSProfile.WINDOWS_10,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=9,
        ws_port=6089,
        base_sessions_dir=tmp_path,
    )
    manager._sessions[sess_id] = session

    try:
        # Test RDP endpoint
        resp_rdp = client.get(f"/api/v1/sessions/{sess_id}/connect/rdp")
        assert resp_rdp.status_code == 200
        assert "application/x-rdp" in resp_rdp.headers.get("content-type", "")
        assert f'attachment; filename="openware-{sess_id}.rdp"' in resp_rdp.headers.get("content-disposition", "")
        content = resp_rdp.text
        assert f"full address:s:127.0.0.1:{session.rdp_port}" in content
        assert "username:s:Administrator" in content
        assert "screen mode id:i:2" in content

        # Test SSH endpoint
        resp_ssh = client.get(f"/api/v1/sessions/{sess_id}/connect/ssh")
        assert resp_ssh.status_code == 200
        data = resp_ssh.json()
        assert data["session_id"] == sess_id
        assert data["host"] == "127.0.0.1"
        assert data["port"] == session.ssh_port
        assert "ssh_command" in data
        assert f"-p {session.ssh_port}" in data["ssh_command"]
        assert "127.0.0.1" in data["ssh_command"]
    finally:
        # Cleanup mock
        manager._sessions.pop(sess_id, None)

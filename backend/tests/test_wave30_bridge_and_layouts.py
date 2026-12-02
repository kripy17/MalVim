"""Wave 30 Tests: Direct SSH/RDP Guest Bridge, Reachability Probe & Provisioning Configs."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket

from fastapi.testclient import TestClient

from app.api.sessions import get_manager
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession
from app.main import app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_connect_ssh_unified_root_credentials(tmp_path: Path) -> None:
    """Verify Linux Alpine and Ubuntu profiles both expose unified root / malvim SSH access."""
    client = TestClient(app)
    manager = get_manager()

    for idx, profile in enumerate((OSProfile.LINUX_ALPINE, OSProfile.LINUX_UBUNTU), start=1):
        sess_id = f"sess_w30_ssh_{idx}"
        config = SessionConfig(
            session_id=sess_id,
            os_profile=profile,
            custom_sessions_dir=tmp_path,
        )
        session = HypervisorSession(
            config=config,
            vnc_display=30 + idx,
            ws_port=6110 + idx,
            base_sessions_dir=tmp_path,
        )
        manager._sessions[sess_id] = session
        try:
            resp = client.get(f"/api/v1/sessions/{sess_id}/connect/ssh")
            assert resp.status_code == 200
            data = resp.json()
            assert data["user"] == "root"
            assert data["password_hint"] == "malvim"
            assert f"root@127.0.0.1" in data["ssh_command"]
            assert f"-p {session.ssh_port}" in data["ssh_command"]
        finally:
            manager._sessions.pop(sess_id, None)


def test_connect_status_probe_ssh_banner_and_closed_port(tmp_path: Path) -> None:
    """Verify /connect/status returns live reachability for SSH banner vs RST/closed loopback."""
    client = TestClient(app)
    resp_404 = client.get("/api/v1/sessions/nonexistent_w30/connect/status")
    assert resp_404.status_code == 404

    manager = get_manager()
    sess_id = "sess_w30_probe_ssh"
    config = SessionConfig(
        session_id=sess_id,
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=35,
        ws_port=6115,
        base_sessions_dir=tmp_path,
    )
    open_port = _find_free_port()
    session.ssh_port = open_port
    session.status.ssh_port = open_port
    manager._sessions[sess_id] = session

    async def _run_with_banner_server() -> tuple[dict, dict, dict]:
        async def handle_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async def handle_immediate_eof(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            # Simulates QEMU SLIRP closing immediately when guest port 22 is closed
            writer.close()
            await writer.wait_closed()

        srv_ok = await asyncio.start_server(handle_banner, "127.0.0.1", open_port)
        try:
            async with srv_ok:
                from app.api.sessions import get_session_connect_status

                res_ok = await get_session_connect_status(sess_id)
        finally:
            srv_ok.close()
            await srv_ok.wait_closed()

        # Closed port
        res_closed = await get_session_connect_status(sess_id)

        # Immediate EOF port (SLIRP with closed guest daemon)
        eof_port = _find_free_port()
        session.ssh_port = eof_port
        session.status.ssh_port = eof_port
        srv_eof = await asyncio.start_server(handle_immediate_eof, "127.0.0.1", eof_port)
        try:
            async with srv_eof:
                res_eof = await get_session_connect_status(sess_id)
        finally:
            srv_eof.close()
            await srv_eof.wait_closed()

        return res_ok, res_closed, res_eof

    try:
        res_ok, res_closed, res_eof = asyncio.run(_run_with_banner_server())
        assert res_ok["protocol"] == "ssh"
        assert res_ok["user"] == "root"
        assert res_ok["password_hint"] == "malvim"
        assert res_ok["port"] == open_port
        assert res_ok["reachable"] is True

        assert res_closed["reachable"] is False
        assert res_eof["reachable"] is False
    finally:
        manager._sessions.pop(sess_id, None)


def test_connect_status_windows_rdp_profile(tmp_path: Path) -> None:
    """Verify Windows guests report RDP protocol, Administrator user, and live probe status."""
    manager = get_manager()
    sess_id = "sess_w30_probe_rdp"
    config = SessionConfig(
        session_id=sess_id,
        os_profile=OSProfile.WINDOWS_10,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=38,
        ws_port=6118,
        base_sessions_dir=tmp_path,
    )
    rdp_port = _find_free_port()
    session.rdp_port = rdp_port
    session.status.rdp_port = rdp_port
    manager._sessions[sess_id] = session

    async def _probe_rdp() -> dict:
        async def handle_rdp_idle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.sleep(0.6)
            finally:
                writer.close()

        srv = await asyncio.start_server(handle_rdp_idle, "127.0.0.1", rdp_port)
        try:
            async with srv:
                from app.api.sessions import get_session_connect_status

                return await get_session_connect_status(sess_id)
        finally:
            srv.close()
            await srv.wait_closed()

    try:
        res = asyncio.run(_probe_rdp())
        assert res["protocol"] == "rdp"
        assert res["user"] == "Administrator"
        assert res["password_hint"] == "malvim"
        assert res["port"] == rdp_port
        assert res["reachable"] is True
    finally:
        manager._sessions.pop(sess_id, None)


def test_guest_provisioning_configs_enable_ssh_and_rdp() -> None:
    """Verify Alpine, Ubuntu cloud-init, and Windows PowerShell scripts enable direct bridges."""
    repo_root = Path(__file__).resolve().parents[2]

    build_sh = (repo_root / "guest" / "build_image.sh").read_text(encoding="utf-8")
    assert "rm etc/runlevels/default/sshd" not in build_sh
    assert "PermitRootLogin yes" in build_sh
    assert "/usr/sbin/sshd" in build_sh

    launcher_sh = (repo_root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    assert "PermitRootLogin yes" in launcher_sh
    assert "/usr/sbin/sshd" in launcher_sh

    cidata_py = (repo_root / "guest" / "make_cidata_iso.py").read_text(encoding="utf-8")
    assert "ssh_pwauth: true" in cidata_py
    assert "PermitRootLogin yes" in cidata_py
    assert "root:malvim" in cidata_py

    win_ps1 = (repo_root / "guest" / "provision_windows" / "provision_neutralize.ps1").read_text(
        encoding="utf-8"
    )
    assert "fDenyTSConnections" in win_ps1
    assert "Remote Desktop" in win_ps1

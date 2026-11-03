"""Tests for Live Auxiliary File Injector and Automated Visual Keyframes."""

import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.reporter import generate_forensic_report
from app.api.sessions import get_manager
from app.hypervisor.models import OSProfile, SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.main import app


@pytest.fixture
def temp_agent_sock():
    with tempfile.TemporaryDirectory() as tmpdir:
        sock_path = Path(tmpdir) / "agent.sock"
        yield Path(tmpdir), sock_path


def test_guest_agent_inject_file_command(temp_agent_sock):
    """Verify in-guest agent receives drop_file command, writes file to disk, and emits event."""
    tmpdir, sock_path = temp_agent_sock

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    agent_script = Path(__file__).resolve().parent.parent.parent / "guest" / "agent.py"
    agent_proc = subprocess.Popen(
        [sys.executable, str(agent_script), "--socket", str(sock_path), "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    injected_dest = tmpdir / "aux_tool.sh"

    try:
        conn, _ = server_sock.accept()
        conn.settimeout(4.0)

        r_file = conn.makefile("r", encoding="utf-8")
        w_file = conn.makefile("w", encoding="utf-8")

        # Read handshake
        line = r_file.readline().strip()
        assert line
        handshake = json.loads(line)
        assert handshake["action"] == "ready"

        # Issue drop_file command
        payload_bytes = b"#!/bin/sh\necho 'auxiliary tool executed'\n"
        cmd = {
            "action": "drop_file",
            "path": str(injected_dest),
            "content_b64": base64.b64encode(payload_bytes).decode("ascii"),
            "chmod": "0755",
        }
        w_file.write(json.dumps(cmd) + "\n")
        w_file.flush()

        # Read until file:injected event is received
        inject_event = None
        for _ in range(30):
            l = r_file.readline().strip()
            if not l:
                continue
            try:
                ev = json.loads(l)
                if ev.get("action") == "injected" or ev.get("type") == "file:injected":
                    inject_event = ev
                    break
            except Exception:
                pass

        assert inject_event is not None
        assert inject_event["action"] == "injected"
        assert inject_event["target"]["path"] == str(injected_dest)
        assert "file:injected" in inject_event["tags"]

        # Verify file written to disk
        assert injected_dest.exists()
        assert injected_dest.read_bytes() == payload_bytes
        # Check executable permission
        assert os.access(injected_dest, os.X_OK)

        conn.close()
        agent_proc.terminate()
        agent_proc.wait(timeout=3.0)

    finally:
        server_sock.close()
        if agent_proc.poll() is None:
            agent_proc.kill()


@pytest.mark.asyncio
async def test_inject_file_api_endpoint():
    """Verify POST /api/v1/sessions/{id}/inject_file endpoint accepts multipart upload."""
    manager = get_manager()
    session_id = "sess_inject_test"

    mock_session = MagicMock(spec=HypervisorSession)
    mock_session.session_id = session_id
    mock_session.status = SessionStatus(
        session_id=session_id,
        state=SessionState.RUNNING,
    )
    mock_session.inject_file = AsyncMock(return_value=True)

    manager._sessions[session_id] = mock_session

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            files = {"file": ("test_tool.sh", b"#!/bin/sh\necho 'injected'\n", "text/x-shellscript")}
            data = {"dest_path": "/tmp/test_tool.sh"}

            resp = await ac.post(f"/api/v1/sessions/{session_id}/inject_file", files=files, data=data)
            assert resp.status_code == 200
            res = resp.json()
            assert res["status"] == "ok"
            assert res["session_id"] == session_id
            assert res["filename"] == "test_tool.sh"
            assert res["dest_path"] == "/tmp/test_tool.sh"
            assert res["delivered"] is True

            mock_session.inject_file.assert_awaited_once_with(
                filename="test_tool.sh",
                content=b"#!/bin/sh\necho 'injected'\n",
                dest_path="/tmp/test_tool.sh",
            )
    finally:
        manager._sessions.pop(session_id, None)


@pytest.mark.asyncio
async def test_keyframe_capture_and_endpoints(tmp_path):
    """Verify keyframe recording, screenshot API, and keyframes listing endpoint."""
    manager = get_manager()
    session_id = "sess_keyframe_test"

    config = SessionConfig(
        session_id=session_id,
        custom_sessions_dir=tmp_path / "sessions",
    )
    session = HypervisorSession(config=config, vnc_display=19, ws_port=6089)
    await session.initialize()
    manager._sessions[session_id] = session

    try:
        # 1. Capture keyframe (uses synthetic fallback canvas if QMP is not connected)
        kf = await session.capture_keyframe(label="Boot Test")
        assert kf is not None
        assert kf["label"] == "Boot Test"
        assert Path(kf["path"]).exists()
        assert kf["data_uri"] is not None
        assert kf["data_uri"].startswith("data:image/png;base64,")
        assert len(session.keyframes) == 1

        # 2. Test GET /screenshot endpoint
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            resp_screen = await ac.get(f"/api/v1/sessions/{session_id}/screenshot")
            assert resp_screen.status_code == 200
            assert resp_screen.headers["content-type"] == "image/png"
            assert len(resp_screen.content) > 100

            # 3. Test GET /keyframes endpoint
            resp_kf = await ac.get(f"/api/v1/sessions/{session_id}/keyframes")
            assert resp_kf.status_code == 200
            kf_data = resp_kf.json()
            assert kf_data["session_id"] == session_id
            assert kf_data["count"] == 1
            assert kf_data["keyframes"][0]["label"] == "Boot Test"

        # 4. Verify reporter embeds keyframe gallery in HTML
        report_data, html_content = generate_forensic_report(
            session_id=session_id,
            events=[],
            network_sinks=[],
            keyframes=session.keyframes,
        )
        assert len(report_data["keyframes"]) == 1
        assert "Visual Execution Gallery (Automated Keyframes)" in html_content
        assert "gallery-grid" in html_content
        assert kf["data_uri"] in html_content

    finally:
        manager._sessions.pop(session_id, None)


@pytest.mark.asyncio
async def test_cross_os_file_injection_default_paths(tmp_path):
    """Verify session.inject_file selects C:\\Users\\malvim\\AppData\\Local\\Temp for Windows and /tmp for Linux."""
    # 1. Linux session
    cfg_linux = SessionConfig(
        session_id="sess_inj_linux",
        custom_sessions_dir=tmp_path / "sessions_linux",
        os_profile=OSProfile.LINUX_UBUNTU,
    )
    sess_linux = HypervisorSession(config=cfg_linux, vnc_display=21, ws_port=6091)
    sess_linux._virtio_reader = MagicMock()
    sess_linux._virtio_reader.send_command = AsyncMock(return_value=True)

    await sess_linux.inject_file(filename="helper.sh", content=b"echo 1")
    sess_linux._virtio_reader.send_command.assert_awaited_once()
    cmd_linux = sess_linux._virtio_reader.send_command.call_args[0][0]
    assert cmd_linux["path"] == "/tmp/helper.sh"

    # 2. Windows session
    cfg_win = SessionConfig(
        session_id="sess_inj_win",
        custom_sessions_dir=tmp_path / "sessions_win",
        os_profile=OSProfile.WINDOWS_10,
    )
    sess_win = HypervisorSession(config=cfg_win, vnc_display=22, ws_port=6092)
    sess_win._virtio_reader = MagicMock()
    sess_win._virtio_reader.send_command = AsyncMock(return_value=True)

    await sess_win.inject_file(filename="tool.exe", content=b"MZ\x90")
    sess_win._virtio_reader.send_command.assert_awaited_once()
    cmd_win = sess_win._virtio_reader.send_command.call_args[0][0]
    assert cmd_win["path"] == "C:\\Users\\malvim\\AppData\\Local\\Temp\\tool.exe"

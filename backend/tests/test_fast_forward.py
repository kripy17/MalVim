"""Tests for In-Guest Fast-Forward / Skip Sleep Engine and API Endpoints."""

import asyncio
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

from app.api.sessions import get_manager
from app.hypervisor.models import SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.main import app


@pytest.fixture
def temp_agent_sock():
    with tempfile.TemporaryDirectory() as tmpdir:
        sock_path = Path(tmpdir) / "agent.sock"
        yield Path(tmpdir), sock_path


def test_guest_agent_fast_forward_command(temp_agent_sock):
    """Verify in-guest agent terminates active sleep processes and advances clock."""
    _, sock_path = temp_agent_sock

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    # Spawn a sleep process that should be terminated by fast-forward
    sleep_proc = subprocess.Popen(["sleep", "60"])

    agent_script = Path(__file__).resolve().parent.parent.parent / "guest" / "agent.py"
    agent_proc = subprocess.Popen(
        [sys.executable, str(agent_script), "--socket", str(sock_path), "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        conn, _ = server_sock.accept()
        conn.settimeout(4.0)

        r_file = conn.makefile("r", encoding="utf-8")
        w_file = conn.makefile("w", encoding="utf-8")

        # 1. Read handshake
        line = r_file.readline().strip()
        assert line
        handshake = json.loads(line)
        assert handshake["action"] == "ready"

        # 2. Issue fast_forward command
        cmd = {"action": "fast_forward", "seconds": 60}
        w_file.write(json.dumps(cmd) + "\n")
        w_file.flush()

        # 3. Read until system:fast_forward event is received
        ff_event = None
        for _ in range(30):
            l = r_file.readline().strip()
            if not l:
                continue
            try:
                ev = json.loads(l)
                if ev.get("action") == "fast_forward" or ev.get("type") == "system:fast_forward":
                    ff_event = ev
                    break
            except Exception:
                pass

        assert ff_event is not None
        assert ff_event["action"] == "fast_forward"
        assert "sandbox:fast_forward" in ff_event["tags"]
        assert ff_event["target"]["details"]["offset_seconds"] == 60

        # Verify child sleep process was terminated
        sleep_proc.wait(timeout=3.0)
        assert sleep_proc.poll() is not None

        conn.close()
        agent_proc.terminate()
        agent_proc.wait(timeout=3.0)

    finally:
        server_sock.close()
        if agent_proc.poll() is None:
            agent_proc.kill()
        if sleep_proc.poll() is None:
            sleep_proc.kill()


@pytest.mark.asyncio
async def test_fast_forward_api_endpoint():
    """Verify POST /api/v1/sessions/{id}/fast_forward routes to hypervisor session."""
    manager = get_manager()
    session_id = "sess_fastforward_test"

    mock_session = MagicMock(spec=HypervisorSession)
    mock_session.session_id = session_id
    mock_session.status = SessionStatus(
        session_id=session_id,
        state=SessionState.RUNNING,
    )
    mock_session.fast_forward = AsyncMock(return_value=True)

    manager._sessions[session_id] = mock_session

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            # 1. Successful fast forward
            resp = await ac.post(f"/api/v1/sessions/{session_id}/fast_forward?seconds=60")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ok"
            assert data["session_id"] == session_id
            assert data["seconds"] == 60
            assert data["delivered"] is True
            mock_session.fast_forward.assert_awaited_once_with(seconds=60)

            # 2. Inactive session returns 400
            mock_session.status.state = SessionState.COMPLETED
            resp_inactive = await ac.post(f"/api/v1/sessions/{session_id}/fast_forward")
            assert resp_inactive.status_code == 400
            assert "not active" in resp_inactive.json()["detail"]

            # 3. Non-existent session returns 404
            resp_404 = await ac.post("/api/v1/sessions/non_existent/fast_forward")
            assert resp_404.status_code == 404

    finally:
        manager._sessions.pop(session_id, None)

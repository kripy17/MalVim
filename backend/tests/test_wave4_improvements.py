"""Unit & Integration Tests for Wave 4 Improvements:
- In-flight Process Control RPC (/sessions/{id}/processes/{pid}/control)
- Freeze/Suspend (SIGSTOP / NtSuspendProcess)
- Resume (SIGCONT / NtResumeProcess)
- Kill Subtree (recursive child process termination)
- System-critical PID safety guard validation
"""

import tempfile
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.api.sessions import set_manager
from app.hypervisor.session_manager import HypervisorSession, SessionConfig, SessionManager
from app.hypervisor.models import SessionState, OSProfile


@pytest.fixture
def temp_wave4_env():
    """Setup isolated test environment for Wave 4 endpoints."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_wave4_"))
    sessions_dir = tmpdir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    manager = SessionManager(sessions_dir=sessions_dir)
    manager.check_host_resources = lambda *args, **kwargs: (True, {"has_enough_ram": True, "available_mb": 8192, "required_mb": 2048})
    set_manager(manager)

    yield tmpdir, sessions_dir, manager
    shutil.rmtree(tmpdir, ignore_errors=True)


def _create_mock_session(session_id: str, sessions_dir: Path, os_profile: OSProfile = OSProfile.LINUX_ALPINE):
    cfg = SessionConfig(session_id=session_id, custom_sessions_dir=sessions_dir, os_profile=os_profile)
    session = HypervisorSession(config=cfg, vnc_display=1, ws_port=6081, base_sessions_dir=sessions_dir)
    session.status.state = SessionState.RUNNING

    # Mock virtio reader
    mock_virtio = MagicMock()
    mock_virtio.send_command = AsyncMock(return_value=True)
    session._virtio_reader = mock_virtio
    return session


@pytest.mark.asyncio
async def test_process_control_suspend_success(temp_wave4_env):
    """Verify POST /api/v1/sessions/{id}/processes/{pid}/control with action=suspend freezes process."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_suspend"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/sessions/{session_id}/processes/1337/control?action=suspend")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["action"] == "suspend"
        assert data["pid"] == 1337
        assert data["session_id"] == session_id

        # VirtIO command verification
        session._virtio_reader.send_command.assert_called_with({"action": "suspend", "pid": 1337})


@pytest.mark.asyncio
async def test_process_control_resume_success(temp_wave4_env):
    """Verify POST /api/v1/sessions/{id}/processes/{pid}/control with action=resume resumes process."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_resume"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/sessions/{session_id}/processes/1337/control?action=resume")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["action"] == "resume"
        assert data["pid"] == 1337

        session._virtio_reader.send_command.assert_called_with({"action": "resume", "pid": 1337})


@pytest.mark.asyncio
async def test_process_control_kill_tree_success(temp_wave4_env):
    """Verify POST /api/v1/sessions/{id}/processes/{pid}/control with action=kill_tree terminates subtree."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_kill_tree"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/sessions/{session_id}/processes/2048/control?action=kill_tree")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["action"] == "kill_tree"
        assert data["pid"] == 2048

        session._virtio_reader.send_command.assert_called_with({"action": "kill_tree", "pid": 2048})


@pytest.mark.asyncio
async def test_process_control_via_json_body(temp_wave4_env):
    """Verify process control endpoint supports JSON body payload."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_body"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/sessions/{session_id}/processes/4096/control", json={"action": "kill"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["action"] == "kill"
        assert data["pid"] == 4096


@pytest.mark.asyncio
async def test_process_control_critical_pid_rejected(temp_wave4_env):
    """Verify PID <= 1 is rejected with HTTP 400 (system-critical guard)."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_crit_pid"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # PID 1 (init / systemd)
        resp1 = await client.post(f"/api/v1/sessions/{session_id}/processes/1/control?action=kill")
        assert resp1.status_code == 400
        assert "system-critical" in resp1.json()["detail"].lower()

        # PID 0 (kernel / swapper)
        resp0 = await client.post(f"/api/v1/sessions/{session_id}/processes/0/control?action=suspend")
        assert resp0.status_code == 400
        assert "system-critical" in resp0.json()["detail"].lower()


@pytest.mark.asyncio
async def test_process_control_windows_critical_pid_rejected(temp_wave4_env):
    """Verify PID <= 4 is rejected with HTTP 400 on Windows profiles (System / idle guard)."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_win_crit"
    session = _create_mock_session(session_id, sessions_dir, os_profile=OSProfile.WINDOWS_10)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Windows System process is PID 4
        resp4 = await client.post(f"/api/v1/sessions/{session_id}/processes/4/control?action=suspend")
        assert resp4.status_code == 400
        assert "system-critical" in resp4.json()["detail"].lower()


@pytest.mark.asyncio
async def test_process_control_session_not_found(temp_wave4_env):
    """Verify HTTP 404 is returned when session does not exist."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/sessions/non_existent_id/processes/100/control?action=suspend")
        assert resp.status_code == 404
        assert "not found" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_process_control_invalid_action(temp_wave4_env):
    """Verify invalid action returns HTTP 400 or 422."""
    tmpdir, sessions_dir, manager = temp_wave4_env
    session_id = "sess_wave4_invalid_action"
    session = _create_mock_session(session_id, sessions_dir)
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/sessions/{session_id}/processes/100/control?action=unsupported_action")
        assert resp.status_code in (400, 422)

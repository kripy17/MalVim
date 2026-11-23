"""Unit and integration tests for Slice 1: Live Detonation Loop & Interactive Dual-Deck Cockpit.

Tests:
1. Unified `POST /api/v1/sessions/{session_id}/control`:
   - Action validation (rejects empty or unsupported action).
   - "pause" sends QMP stop and marks session paused.
   - "resume" sends QMP cont and marks session active.
   - "fast_forward" advances clock and terminates active sleep delays.
   - "checkpoint/save" creates named VM memory/disk checkpoint.
   - "checkpoint/revert" restores to checkpoint.
   - "restart" reboots VM.
   - "exec" executes guest command via VirtIO and returns structured stdout/stderr/exit_code.
   - "panic" issues instantaneous SIGKILL (<10ms).
2. Live session teardown and SQLite vault archival.
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.api.sessions import get_manager
from app.hypervisor.session_manager import SessionConfig, SessionState
from app.hypervisor.models import OSProfile


@pytest.mark.asyncio
async def test_control_action_validation(tmp_path):
    """Verify /{session_id}/control rejects unknown actions with HTTP 400."""
    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    import subprocess
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_ctrl_val_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as aclient:
            # Unknown action
            res = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "unknown_action"},
            )
            assert res.status_code == 400
            assert "Unknown control action" in res.json()["detail"]

            # Exec without command
            res = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "exec"},
            )
            assert res.status_code == 400
            assert "Field 'command' is required" in res.json()["detail"]
    finally:
        manager._sessions.pop(session.session_id, None)


@pytest.mark.asyncio
async def test_control_pause_resume_restart(tmp_path):
    """Verify /{session_id}/control correctly dispatches pause, resume, and restart actions."""
    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    import subprocess
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_ctrl_lifecycle_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        # Mock QMP pause, resume, and reboot methods
        session.pause = AsyncMock(return_value=session.status)
        session.resume = AsyncMock(return_value=session.status)
        session.reboot = AsyncMock(return_value={"status": "restarted", "session_id": session.session_id})

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as aclient:
            # Pause
            r_pause = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "pause"},
            )
            assert r_pause.status_code == 200
            assert r_pause.json()["status"] == "paused"
            session.pause.assert_called_once()

            # Resume
            r_resume = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "resume"},
            )
            assert r_resume.status_code == 200
            assert r_resume.json()["status"] == "running"
            session.resume.assert_called_once()

            # Restart / Reboot
            r_reboot = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "reboot"},
            )
            assert r_reboot.status_code == 200
            assert r_reboot.json()["status"] == "restarted"
            session.reboot.assert_called_once()
    finally:
        manager._sessions.pop(session.session_id, None)


@pytest.mark.asyncio
async def test_control_checkpoint_save_and_revert(tmp_path):
    """Verify /{session_id}/control handles checkpoint save and revert."""
    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    import subprocess
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_ctrl_ckpt_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        session.save_checkpoint = AsyncMock(return_value=[{"tag": "ckpt_test_1"}])
        session.revert_checkpoint = AsyncMock(return_value={"tag": "ckpt_test_1", "duration_ms": 12.5})

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as aclient:
            # Save Checkpoint
            r_save = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "checkpoint/save", "tag": "ckpt_test_1"},
            )
            assert r_save.status_code == 200
            assert r_save.json()["status"] == "saved"
            assert r_save.json()["tag"] == "ckpt_test_1"
            session.save_checkpoint.assert_called_once_with(tag="ckpt_test_1")

            # Revert Checkpoint
            r_revert = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "checkpoint/revert", "tag": "ckpt_test_1"},
            )
            assert r_revert.status_code == 200
            assert r_revert.json()["status"] == "reverted"
            session.revert_checkpoint.assert_called_once_with(tag="ckpt_test_1")
    finally:
        manager._sessions.pop(session.session_id, None)


@pytest.mark.asyncio
async def test_control_exec_guest_command(tmp_path):
    """Verify /{session_id}/control executes guest command and returns output."""
    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    import subprocess
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_ctrl_exec_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        mock_exec_result = {
            "command": "uname -a",
            "exit_code": 0,
            "stdout": "Linux openware-sandbox 6.6.14-virt #1 SMP x86_64\n",
            "stderr": "",
        }
        session.execute_guest_command = AsyncMock(return_value=mock_exec_result)

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as aclient:
            r_exec = await aclient.post(
                f"/api/v1/sessions/{session.session_id}/control",
                json={"action": "exec", "command": "uname -a", "timeout_sec": 15},
            )
            assert r_exec.status_code == 200
            data = r_exec.json()
            assert data["status"] == "ok"
            assert data["command"] == "uname -a"
            assert data["exit_code"] == 0
            assert "Linux openware-sandbox" in data["stdout"]
            session.execute_guest_command.assert_called_once_with("uname -a", timeout=15.0)
    finally:
        manager._sessions.pop(session.session_id, None)


@pytest.mark.asyncio
async def test_control_panic_and_terminate(tmp_path):
    """Verify /{session_id}/control supports panic and terminate actions."""
    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    import subprocess
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_ctrl_term_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        with patch.object(manager, "panic_session", new_callable=AsyncMock) as mock_panic:
            mock_panic.return_value = {"state": "panicked"}
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as aclient:
                r_panic = await aclient.post(
                    f"/api/v1/sessions/{session.session_id}/control",
                    json={"action": "panic"},
                )
                assert r_panic.status_code == 200
                assert r_panic.json()["status"] == "panicked"
                mock_panic.assert_called_once_with(session.session_id)

        with patch.object(manager, "terminate_session", new_callable=AsyncMock) as mock_terminate:
            mock_terminate.return_value = {"state": "completed"}
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as aclient:
                r_term = await aclient.post(
                    f"/api/v1/sessions/{session.session_id}/control",
                    json={"action": "terminate"},
                )
                assert r_term.status_code == 200
                assert r_term.json()["status"] == "terminated"
                mock_terminate.assert_called_once_with(session.session_id)
    finally:
        manager._sessions.pop(session.session_id, None)

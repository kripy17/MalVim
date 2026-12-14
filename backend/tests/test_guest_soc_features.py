"""Unit and integration tests for OpenWare SOC analyst hypervisor features:
1. In-flight secondary payload dropper (API + VirtIO registration).
2. Anti-evasion automated human simulation (QMP input-send-event toggle + state).
3. Accurate OS profile discovery (host disk image detection).
4. Kernel cmdline interactive console ordering (console=ttyS0,115200 console=tty0).
"""

import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api.sessions import set_manager
from app.core.config import settings
from app.hypervisor.models import OSProfile, SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app


@pytest.fixture
def mock_session():
    cfg = SessionConfig(
        session_id="sess_soc_test123",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=120,
        enable_network=True,
        ram_mb=2048,
        smp_cores=2,
    )
    session = HypervisorSession(
        config=cfg,
        vnc_display=99,
        ws_port=6099,
    )
    session.status.state = SessionState.RUNNING
    return session


def test_kernel_console_ordering():
    """Verify kernel cmdline has console=ttyS0 first and console=tty0 last for interactive TTY."""
    cfg = SessionConfig(
        session_id="sess_console_test",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=120,
        enable_network=True,
    )
    session = HypervisorSession(
        config=cfg,
        vnc_display=98,
        ws_port=6098,
    )
    with patch.object(Path, "exists", return_value=True):
        args = session.build_qemu_args()
        assert "-append" in args
        append_idx = args.index("-append")
        cmdline = args[append_idx + 1]
        assert "console=ttyS0,115200 console=tty0" in cmdline


@pytest.mark.asyncio
async def test_drop_guest_payload(mock_session):
    """Verify drop_guest_payload stages secondary payload, hashes content, and emits VirtIO command."""
    mock_virtio = MagicMock()
    mock_virtio.send_command = AsyncMock(return_value=True)
    mock_session._virtio_reader = mock_virtio

    payload_data = b"echo 'injected dropper' > /tmp/out.txt\n"
    res = await mock_session.drop_guest_payload(
        filename="dropper.sh",
        content=payload_data,
        dest_path="/tmp/dropper.sh",
        auto_execute=True,
    )

    assert res["status"] == "ok"
    assert res["filename"] == "dropper.sh"
    assert res["dest_path"] == "/tmp/dropper.sh"
    assert res["auto_execute"] is True
    assert res["delivered"] is True
    assert "payload_id" in res

    # Verify registered in session secondary payloads
    payload_id = res["payload_id"]
    assert payload_id in mock_session.secondary_payloads
    art = mock_session.secondary_payloads[payload_id]
    assert art.name == "dropper.sh"
    assert art.path == "/tmp/dropper.sh"
    assert art.size_bytes == len(payload_data)
    assert "auto_executed" in art.tags

    # Verify VirtIO command was dispatched
    mock_virtio.send_command.assert_called_once()
    called_dict = mock_virtio.send_command.call_args[0][0]
    assert called_dict["action"] == "drop_file"
    assert called_dict["name"] == "dropper.sh"
    assert called_dict["execute"] is True


@pytest.mark.asyncio
async def test_human_simulation_lifecycle(mock_session):
    """Verify human simulation start, stop, and active status tracking."""
    mock_session._send_qmp = AsyncMock(return_value={"return": {}})
    with patch.object(Path, "exists", return_value=True):
        assert not mock_session.is_human_sim_active

        started = await mock_session.start_human_simulation()
        assert started is True
        assert mock_session.is_human_sim_active is True

        # Idempotent start
        assert await mock_session.start_human_simulation() is True

        stopped = await mock_session.stop_human_simulation()
        assert stopped is True
        assert mock_session.is_human_sim_active is False


def test_api_drop_and_simulation_endpoints(mock_session):
    """Verify FastAPI routes for /drop, /simulation/toggle, and /simulation/status."""
    mock_session._send_qmp = AsyncMock(return_value={"return": {}})
    manager = SessionManager()
    manager._sessions[mock_session.session_id] = mock_session
    set_manager(manager)

    client = TestClient(app)

    # 1. Test simulation status (initially inactive)
    res_status = client.get(f"/api/v1/sessions/{mock_session.session_id}/simulation/status")
    assert res_status.status_code == 200
    assert res_status.json()["human_simulation"] is False

    # 2. Test simulation toggle -> ON
    with patch.object(Path, "exists", return_value=True):
        res_toggle = client.post(f"/api/v1/sessions/{mock_session.session_id}/simulation/toggle")
        assert res_toggle.status_code == 200
        assert res_toggle.json()["human_simulation"] is True

        # 3. Test simulation toggle -> OFF
        res_toggle_off = client.post(f"/api/v1/sessions/{mock_session.session_id}/simulation/toggle")
        assert res_toggle_off.status_code == 200
        assert res_toggle_off.json()["human_simulation"] is False

    # 4. Test /drop payload upload
    files = {"file": ("secondary_dropper.sh", b"#!/bin/sh\necho test\n", "text/x-sh")}
    data = {"auto_execute": "true"}
    res_drop = client.post(f"/api/v1/sessions/{mock_session.session_id}/drop", files=files, data=data)
    assert res_drop.status_code == 200
    json_drop = res_drop.json()
    assert json_drop["filename"] == "secondary_dropper.sh"
    assert json_drop["auto_execute"] is True
    assert json_drop["status"] in ("ok", "staged")


def test_os_profiles_installed_discovery():
    """Verify /api/v1/system/profiles returns valid installed statuses."""
    client = TestClient(app)
    res = client.get("/api/v1/system/profiles")
    assert res.status_code == 200
    profiles = {p["id"]: p for p in res.json()}

    assert "linux_alpine" in profiles
    assert "linux_ubuntu" in profiles
    assert "windows_10" in profiles

    # Host has base_linux.qcow2, base_ubuntu.qcow2, base_win10.qcow2
    assert profiles["linux_alpine"]["installed"] is True
    assert profiles["linux_ubuntu"]["installed"] is True
    assert profiles["windows_10"]["installed"] is True
    assert profiles["windows_10"]["size_mb"] > (0.0 if os.environ.get("CI") else 1000.0)

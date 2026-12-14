"""Unit and Lifecycle Tests for Hypervisor Session Controller."""

import asyncio
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from app.core.config import settings
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import (
    HypervisorError,
    HypervisorSession,
    SessionManager,
)


@pytest.fixture
def temp_env():
    """Create a temporary environment directory with a mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_sessions_"))
    base_img = tmpdir / "base_linux.qcow2"

    import subprocess
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(base_img), "50M"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enforce_base_image_readonly(base_img)

    yield tmpdir, base_img
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_session_initialization(temp_env):
    """Verify session initializes directory, overlay, and state transitions."""
    tmpdir, base_img = temp_env
    config = SessionConfig(
        session_id="sess_init_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        timeout_sec=90,
    )

    session = HypervisorSession(config=config, vnc_display=12, ws_port=6082)
    assert session.status.state == SessionState.QUEUED

    await session.initialize()

    assert session.status.state == SessionState.INITIALIZING
    assert session.overlay_path.exists()
    assert session.status.overlay_creation_time_ms > 0
    assert session.status.overlay_creation_time_ms < 2000.0

    # Cleanup
    await session.terminate()
    assert not session.overlay_path.exists()
    assert session.status.state == SessionState.COMPLETED


def test_build_qemu_args_composition(temp_env, monkeypatch):
    """Verify QEMU command-line argument composition under KVM and TCG fallback."""
    tmpdir, base_img = temp_env
    config = SessionConfig(
        session_id="sess_args_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        ram_mb=4096,
        smp_cores=4,
        enable_kvm=True,
        enable_virtio=True,
    )

    monkeypatch.setattr(HypervisorSession, "is_kvm_available", property(lambda self: True))
    session = HypervisorSession(config=config, vnc_display=15, ws_port=6085)
    args = session.build_qemu_args()

    assert "-m" in args
    assert "4096" in args
    assert "-smp" in args
    assert "4" in args
    assert "-vnc" in args
    assert "127.0.0.1:15,websocket=6085" in args
    assert "virtio-serial-pci" in " ".join(args)
    assert "malvim.agent" in " ".join(args)
    assert "-serial" in args
    assert f"file:{session.serial_log_path.resolve()}" in args
    assert session.status.serial_log_path == session.serial_log_path
    assert str(session.overlay_path.resolve()) in " ".join(args)

    # Anti-sandbox cloaking verification (diversified OEM profiles)
    args_str = " ".join(args)
    assert "-smbios" in args
    assert any(p in args_str for p in ("OptiPlex 7090", "ThinkCentre M920q", "EliteDesk 800 G6"))
    assert any(v in args_str for v in ("American Megatrends Inc.", "LENOVO", "HP"))
    assert any(b in args_str for b in ("0XG59M", "313B", "870C"))
    assert "kvm=off" in args_str

    # Verify clean TCG fallback when /dev/kvm is absent (e.g., headless CI)
    monkeypatch.setattr(HypervisorSession, "is_kvm_available", property(lambda self: False))
    tcg_args = " ".join(session.build_qemu_args())
    assert "qemu64" in tcg_args


@pytest.mark.asyncio
async def test_extend_time(temp_env):
    """Verify +60s countdown extension updates time_remaining_sec and duration."""
    tmpdir, base_img = temp_env
    config = SessionConfig(
        session_id="sess_extend_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        timeout_sec=60,
    )

    session = HypervisorSession(config=config, vnc_display=10, ws_port=6080)
    session.status.state = SessionState.INTERACTING

    new_remaining = session.extend_time(60)
    assert new_remaining == 120
    assert session.status.time_remaining_sec == 120
    assert session.status.duration_sec == 120

    # Cannot extend beyond max cap (3600s)
    session.extend_time(5000)
    assert session.status.time_remaining_sec <= settings.MAX_SESSION_TIMEOUT_SEC


@pytest.mark.asyncio
async def test_session_manager_port_allocation(temp_env):
    """Verify manager allocates unique VNC displays and ports, releasing on termination."""
    tmpdir, base_img = temp_env
    manager = SessionManager(sessions_dir=tmpdir / "sessions")

    cfg1 = SessionConfig(
        session_id="sess_p1",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
    )
    cfg2 = SessionConfig(
        session_id="sess_p2",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
    )

    s1 = await manager.create_session(cfg1)
    s2 = await manager.create_session(cfg2)

    assert s1.vnc_display != s2.vnc_display
    assert s1.ws_port != s2.ws_port

    # Terminate s1 and release its display
    disp1 = s1.vnc_display
    await manager.terminate_session("sess_p1")
    assert disp1 not in manager._allocated_displays

    # Cleanup s2
    await manager.terminate_session("sess_p2")

@pytest.mark.asyncio
async def test_qemu_live_spawn_and_terminate(temp_env):
    """End-to-end test booting QEMU process, verifying socket & VNC, then terminating cleanly."""
    tmpdir, base_img = temp_env
    config = SessionConfig(
        session_id="sess_live_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        timeout_sec=30,
        enable_kvm=True,
        enable_virtio=True,
    )

    session = HypervisorSession(config=config, vnc_display=20, ws_port=6090)
    await session.initialize()
    assert session.overlay_path.exists()

    await session.spawn()
    assert session.status.qemu_pid is not None
    assert session.status.state == SessionState.INTERACTING

    # Poll up to 3.0s for QEMU to initialize chardev socket
    deadline = asyncio.get_running_loop().time() + 3.0
    while not session.agent_socket_path.exists() and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.05)

    # Check that VirtIO UNIX domain socket was created by QEMU
    assert session.agent_socket_path.exists()

    # Terminate session
    await session.terminate(reason="test_completion")

    assert session.status.state == SessionState.COMPLETED
    assert not session.overlay_path.exists()
    assert not session.agent_socket_path.exists()

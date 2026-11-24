"""Unit and integration tests for Live Detonation Terminal Output Streaming & Triage:
1. Linux in-guest agent terminal streaming (_stream_process_output, detonate_sample, execute_command).
2. Windows in-guest agent terminal telemetry (detonate banner, exec output).
3. Telemetry models JSON round-trip for terminal:output category and details preservation.
4. Hypervisor session control exec endpoint (/api/v1/sessions/{id}/control with action=exec).
"""

import asyncio
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

# Add guest directory to sys.path for direct imports
guest_dir = str(Path(__file__).resolve().parent.parent.parent / "guest")
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

import agent as guest_linux_mod
import win_agent as guest_win_mod

from app.api.sessions import set_manager
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app
from app.telemetry.models import GuestEvent


@pytest.fixture
def mock_session():
    cfg = SessionConfig(
        session_id="sess_term_test456",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=120,
        enable_network=True,
        ram_mb=2048,
        smp_cores=2,
    )
    session = HypervisorSession(
        config=cfg,
        vnc_display=95,
        ws_port=6095,
    )
    session.status.state = SessionState.RUNNING
    return session


def test_telemetry_model_terminal_roundtrip():
    """Verify GuestEvent correctly parses terminal:output JSON line and preserves details."""
    raw_json = json.dumps({
        "type": "terminal:output",
        "category": "terminal",
        "action": "output",
        "timestamp_ns": 1700000000000000000,
        "actor": {"pid": 2001, "exe": "/tmp/credential_stealer.sh"},
        "target": {"type": "stream", "path": "/tmp/credential_stealer.sh"},
        "details": {
            "stdout": "\033[1;32m[+] Exfiltration payload executed.\033[0m\n",
            "stderr": "",
            "exit_code": 0,
            "command": "credential_stealer.sh",
        },
        "severity": "info",
        "source": "in_guest_runtime",
    })

    event = GuestEvent.from_json_line(raw_json, session_id="test_sess_1")
    assert event.category == "terminal"
    assert event.action == "output"
    assert event.target is not None
    assert event.target.details["stdout"] == "\033[1;32m[+] Exfiltration payload executed.\033[0m\n"
    assert event.target.details["exit_code"] == 0

    # Test wire serialization
    event_dict = event.to_dict()
    assert event_dict["category"] == "terminal"
    assert "details" in event_dict
    assert event_dict["details"]["stdout"] == "\033[1;32m[+] Exfiltration payload executed.\033[0m\n"


def test_linux_agent_stream_process_output():
    """Verify in-guest agent _stream_process_output reads piped stdout and emits terminal events."""
    channel_mock = MagicMock()
    emitted_events = []
    channel_mock.emit = lambda ev: emitted_events.append(ev)

    agent = guest_linux_mod.InGuestAgent(channel=channel_mock, sample_path=Path("/tmp/test_sample.sh"))

    # Mock a subprocess with stdout
    mock_proc = MagicMock()
    mock_proc.pid = 9999
    mock_proc.stdout = io.BytesIO(b"[*] Step 1 starting...\n[+] Step 2 finished successfully!\n")
    mock_proc.returncode = 0
    mock_proc.poll = lambda: 0

    tty_mock = io.StringIO()
    agent._stream_process_output(mock_proc, Path("/tmp/test_sample.sh"), tty_mock, "test_sample.sh")

    assert len(emitted_events) >= 3  # 2 lines + 1 final completion event
    assert emitted_events[0]["category"] == "terminal"
    assert emitted_events[0]["action"] == "output"
    assert "[*] Step 1 starting..." in emitted_events[0]["details"]["stdout"]
    assert "[+] Step 2 finished" in emitted_events[1]["details"]["stdout"]
    assert emitted_events[-1]["details"]["exit_code"] == 0

    # Verify tty_mock received the text for VGA framebuffer
    tty_content = tty_mock.getvalue()
    assert "[*] Step 1 starting..." in tty_content
    assert "[+] Step 2 finished" in tty_content


def test_linux_agent_execute_command_emits_terminal():
    """Verify InGuestAgent.execute_command emits terminal:output alongside system:command_output."""
    channel_mock = MagicMock()
    emitted_events = []
    channel_mock.emit = lambda ev: emitted_events.append(ev)

    agent = guest_linux_mod.InGuestAgent(channel=channel_mock, sample_path=Path("/tmp/test_sample.sh"))

    with patch("subprocess.run") as mock_run:
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = "total 12\n-rwxr-xr-x 1 root root 1024 sample.sh\n"
        mock_res.stderr = ""
        mock_run.return_value = mock_res

        agent.execute_command(cmd_id="test_cmd_1", command="ls -la /tmp")

        assert len(emitted_events) == 2
        # system:command_output
        assert emitted_events[0]["category"] == "system"
        assert emitted_events[0]["action"] == "command_output"
        # terminal:output
        assert emitted_events[1]["category"] == "terminal"
        assert emitted_events[1]["action"] == "output"
        assert emitted_events[1]["details"]["command"] == "ls -la /tmp"
        assert "total 12" in emitted_events[1]["details"]["stdout"]


def test_windows_agent_detonate_and_exec_terminal_output():
    """Verify Windows win_agent emits terminal:output with banner on detonate and exec."""
    channel_mock = MagicMock()
    emitted_events = []
    channel_mock.emit = lambda ev: emitted_events.append(ev)

    agent = guest_win_mod.WindowsAgent(
        channel=channel_mock,
        tools_dir=Path("/tmp/malvim_win/tools"),
        dumps_dir=Path("/tmp/malvim_win/dumps"),
    )

    # Test detonate
    with patch("win_agent.dispatch_sample") as mock_dispatch:
        proc_mock = MagicMock()
        proc_mock.pid = 4321
        mock_dispatch.return_value = proc_mock

        agent.handle_command({"action": "detonate", "name": "payload.exe", "content_b64": ""})

        term_events = [ev for ev in emitted_events if ev.get("category") == "terminal"]
        assert len(term_events) >= 1
        assert "payload.exe" in term_events[0]["details"]["stdout"]
        assert "4321" in term_events[0]["details"]["stdout"]

    # Test exec
    emitted_events.clear()
    with patch("subprocess.run") as mock_run:
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = "Id ProcessName CPU\n-- ----------- ---\n100 mal.exe     1.2\n"
        mock_res.stderr = ""
        mock_run.return_value = mock_res

        agent.handle_command({
            "action": "exec",
            "command": "Get-Process",
            "cmd_id": "test_win_cmd",
        })

        term_events = [ev for ev in emitted_events if ev.get("category") == "terminal"]
        assert len(term_events) >= 1
        assert term_events[0]["details"]["command"] == "Get-Process"
        assert "mal.exe" in term_events[0]["details"]["stdout"]


def test_session_control_exec_api(mock_session):
    """Verify /api/v1/sessions/{id}/control handles action=exec and returns stdout/stderr."""
    manager = SessionManager()
    manager._sessions[mock_session.session_id] = mock_session
    set_manager(manager)

    # Mock virtio_reader execute_command
    mock_virtio = AsyncMock()
    mock_virtio.execute_command.return_value = {
        "cmd_id": "api_cmd_1",
        "command": "ls -la /tmp",
        "exit_code": 0,
        "stdout": "file1.txt\nfile2.txt\n",
        "stderr": "",
    }
    mock_session._virtio_reader = mock_virtio

    client = TestClient(app)
    resp = client.post(
        f"/api/v1/sessions/{mock_session.session_id}/control",
        json={"action": "exec", "command": "ls -la /tmp"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["exit_code"] == 0
    assert "file1.txt" in data["stdout"]
    mock_virtio.execute_command.assert_awaited_once()

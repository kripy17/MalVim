"""
Unit and integration tests for Windows VirtIO port binding, dual-mode transport,
PowerShell/Python Sysmon streaming agents, and anti-stall dialog neutralizers.
"""

import asyncio
import json
import socket
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Add guest dir to sys.path for win_agent imports
repo_root = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(repo_root / "guest"))

import win_agent
from app.telemetry.models import GuestEvent
from app.hypervisor.virtio_reader import VirtioReader


def test_virtio_candidate_ports_and_defaults():
    """Verify Windows VirtIO port resolution list and default port definitions."""
    assert win_agent.DEFAULT_COM_PORT == r"\\.\Global\malvim.agent"
    assert r"\\.\Global\malvim.agent" in win_agent.CANDIDATE_PORTS
    assert r"\\.\malvim.agent" in win_agent.CANDIDATE_PORTS
    assert r"\\.\Global\org.qemu.guest_agent.0" in win_agent.CANDIDATE_PORTS
    assert r"\\.\COM1" in win_agent.CANDIDATE_PORTS
    assert ("192.168.100.2", 8888) in win_agent.FALLBACK_TCP_TARGETS
    assert ("192.168.100.1", 8888) in win_agent.FALLBACK_TCP_TARGETS


def test_virtio_channel_windows_tcp_fallback():
    """Verify VirtIOChannelWindows falls back to TCP target if serial ports fail."""
    channel = win_agent.VirtIOChannelWindows(port=r"\\.\NonExistentDevice")

    # Mock candidate port opens to fail
    with patch("builtins.open", side_effect=OSError("Device not found")):
        # Mock socket to succeed on first TCP target
        with patch("socket.socket") as mock_sock_cls:
            mock_s = MagicMock()
            mock_sock_cls.return_value = mock_s
            mock_s.makefile.return_value = MagicMock()

            connected = channel.connect()
            assert connected is True
            assert channel.active_path == "tcp:192.168.100.2:8888"


def test_virtio_channel_windows_stdout_mode():
    """Verify VirtIOChannelWindows supports explicit stdout test mode."""
    channel = win_agent.VirtIOChannelWindows(use_stdout=True)
    assert channel.connect() is True
    assert channel.active_path == "stdout"


def test_sysmon_xml_parsing_events():
    """Verify parse_sysmon_xml correctly extracts IDs 1, 3, 11, 13."""
    # 1. Event ID 1 (Process Create)
    xml_id1 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>1</EventID>
        <TimeCreated SystemTime="2026-11-24T12:00:00Z" />
        <EventRecordID>5001</EventRecordID>
      </System>
      <EventData>
        <Data Name="UtcTime">2026-11-24 12:00:00.000</Data>
        <Data Name="ProcessGuid">{12345678-0000-0000-0000-000000000001}</Data>
        <Data Name="ProcessId">2468</Data>
        <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="CommandLine">cmd.exe /c test.bat</Data>
        <Data Name="ParentProcessId">1000</Data>
        <Data Name="ParentImage">C:\\MalVim\\win_agent.exe</Data>
        <Data Name="User">MALVIM\\malvim</Data>
        <Data Name="Hashes">SHA256=E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</Data>
      </EventData>
    </Event>"""
    ev1 = win_agent.parse_sysmon_xml(xml_id1)
    assert ev1 is not None
    assert ev1.category == "process"
    assert ev1.action == "execve"
    assert ev1.actor.pid == 2468
    assert ev1.actor.ppid == 1000
    assert ev1.actor.exe == "C:\\Windows\\System32\\cmd.exe"

    # 2. Event ID 3 (Network Connect)
    xml_id3 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>3</EventID>
        <TimeCreated SystemTime="2026-11-24T12:01:00Z" />
        <EventRecordID>5002</EventRecordID>
      </System>
      <EventData>
        <Data Name="ProcessId">2468</Data>
        <Data Name="Image">C:\\Windows\\System32\\curl.exe</Data>
        <Data Name="Protocol">tcp</Data>
        <Data Name="SourceIp">192.168.100.15</Data>
        <Data Name="SourcePort">49152</Data>
        <Data Name="DestinationIp">192.168.100.2</Data>
        <Data Name="DestinationPort">8080</Data>
      </EventData>
    </Event>"""
    ev3 = win_agent.parse_sysmon_xml(xml_id3)
    assert ev3 is not None
    assert ev3.category in ("net", "network")
    assert ev3.action == "connect"
    assert ev3.target is not None
    assert ev3.target.addr == "192.168.100.2"
    assert ev3.target.port == 8080

    # 3. Event ID 11 (File Create)
    xml_id11 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>11</EventID>
        <TimeCreated SystemTime="2026-11-24T12:02:00Z" />
        <EventRecordID>5003</EventRecordID>
      </System>
      <EventData>
        <Data Name="ProcessId">2468</Data>
        <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="TargetFilename">C:\\Users\\malvim\\AppData\\Local\\Temp\\dropped.exe</Data>
      </EventData>
    </Event>"""
    ev11 = win_agent.parse_sysmon_xml(xml_id11)
    assert ev11 is not None
    assert ev11.category == "file"
    assert ev11.action == "create"
    assert ev11.target is not None
    assert ev11.target.path == "C:\\Users\\malvim\\AppData\\Local\\Temp\\dropped.exe"

    # 4. Event ID 13 (Registry Value Set)
    xml_id13 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>13</EventID>
        <TimeCreated SystemTime="2026-11-24T12:03:00Z" />
        <EventRecordID>5004</EventRecordID>
      </System>
      <EventData>
        <Data Name="ProcessId">2468</Data>
        <Data Name="Image">C:\\Windows\\System32\\reg.exe</Data>
        <Data Name="TargetObject">HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor</Data>
        <Data Name="Details">C:\\Users\\malvim\\AppData\\Local\\Temp\\dropped.exe</Data>
      </EventData>
    </Event>"""
    ev13 = win_agent.parse_sysmon_xml(xml_id13)
    assert ev13 is not None
    assert ev13.category == "registry"
    assert ev13.action == "write"
    assert ev13.target is not None
    assert "Run\\Backdoor" in (ev13.target.path or "")


def test_dialog_closer_safe_execution():
    """Verify dismiss_blocking_dialogs runs without exception on any platform."""
    res = win_agent.dismiss_blocking_dialogs()
    assert isinstance(res, int)


@pytest.mark.asyncio
async def test_virtio_reader_tcp_server_dual_mode(tmp_path: Path):
    """Verify VirtioReader concurrently accepts guest TCP stream from guestfwd."""
    # Find a free local ephemeral port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        tcp_port = s.getsockname()[1]

    socket_path = tmp_path / "dummy_virtio.sock"
    reader = VirtioReader(
        session_id="test_win_dual_01",
        socket_path=socket_path,
        events_queue=asyncio.Queue(),
        events_history=[],
        tcp_port=tcp_port,
        retry_delay_sec=0.1,
        max_connect_attempts=1,
    )

    received_events = []
    reader.on_event = lambda ev: received_events.append(ev)

    reader_task = asyncio.create_task(reader.run())
    await asyncio.sleep(0.2)

    # Connect TCP client simulating in-guest win_agent
    tcp_reader, tcp_writer = await asyncio.open_connection("127.0.0.1", tcp_port)

    # 1. Send handshake
    handshake = {
        "action": "ready",
        "category": "system",
        "source": "sysmon",
        "actor": {"pid": 100, "exe": "win_agent.py"},
    }
    tcp_writer.write((json.dumps(handshake) + "\n").encode("utf-8"))
    await tcp_writer.drain()
    await asyncio.sleep(0.2)

    # 2. Send process creation event
    ev_line = {
        "action": "execve",
        "category": "process",
        "source": "sysmon",
        "actor": {"pid": 3000, "exe": "C:\\Windows\\System32\\cmd.exe"},
        "target": {"type": "file", "path": "C:\\test.bat"},
        "tags": ["sample_root", "sample:detonated"],
    }
    tcp_writer.write((json.dumps(ev_line) + "\n").encode("utf-8"))
    await tcp_writer.drain()
    await asyncio.sleep(0.3)

    assert reader.events_received >= 2
    assert any(e.action == "ready" for e in received_events)
    assert any(e.action == "execve" and e.actor.pid == 3000 for e in received_events)

    # 3. Test bidirectional command write to TCP writer
    sent = await reader.send_command({"action": "ping", "cmd_id": "test_cmd_1"})
    assert sent is True

    # Read back command on client
    client_received = await asyncio.wait_for(tcp_reader.readline(), timeout=2.0)
    cmd_data = json.loads(client_received.decode("utf-8").strip())
    assert cmd_data.get("action") == "ping"

    # Clean up
    tcp_writer.close()
    await tcp_writer.wait_closed()
    await reader.close()
    reader_task.cancel()
    try:
        await reader_task
    except (asyncio.CancelledError, Exception):
        pass


def test_win_agent_ps1_scripts_exist_and_conform():
    """Verify win_agent.ps1 scripts exist and include Sysmon subscriptions and dialog closers."""
    paths = [
        repo_root / "guest" / "win_agent.ps1",
        repo_root / "guest" / "provision_windows" / "win_agent.ps1",
    ]
    for p in paths:
        assert p.exists(), f"Missing {p}"
        content = p.read_text(encoding="utf-8")
        assert "Microsoft-Windows-Sysmon/Operational" in content
        assert "WinDialogCloser" in content
        assert "CloseKnownDialogs" in content
        assert "Convert-SysmonEvent" in content
        assert "Connect-Transport" in content
        assert "\\\\.\\Global\\malvim.agent" in content
        assert "192.168.100.2" in content
        assert "process:execve" in content
        assert "network:connect" in content
        assert "process:injection" in content
        assert "file:create" in content
        assert "registry:write" in content
        assert "dns:query" in content

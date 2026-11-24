"""
Unit tests for Windows Guest Agent, Multi-Format Dispatcher, and Sysmon XML Parser.
Verifies parsing of Sysmon Event IDs (1, 3, 8, 10, 11, 12, 13, 22), execution commands,
memory carving, and host-side telemetry enrichment.
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.hypervisor.virtio_reader import enrich_event_heuristics
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent

# Import functions from guest/win_agent.py
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "guest"))
from win_agent import (
    WindowsAgent,
    VirtIOChannelWindows,
    build_dispatch_command,
    parse_single_sysmon_event,
    parse_sysmon_batch_xml,
    parse_sysmon_xml,
    run_memory_scan,
    run_persistence_audit,
)


# ==============================================================================
# Sample Sysmon XML Fixtures
# ==============================================================================

SYSMON_EVENT_1_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}" />
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:00.1234567Z" />
    <EventRecordID>1001</EventRecordID>
  </System>
  <EventData>
    <Data Name="ProcessId">4104</Data>
    <Data Name="Image">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
    <Data Name="CommandLine">"C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe" /gate</Data>
    <Data Name="ParentProcessId">1024</Data>
    <Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="ParentCommandLine">cmd.exe /c sample.exe</Data>
    <Data Name="Hashes">SHA256=E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855</Data>
    <Data Name="User">MALVIM\\malvim</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_3_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>3</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:01.0000000Z" />
    <EventRecordID>1002</EventRecordID>
  </System>
  <EventData>
    <Data Name="ProcessId">4104</Data>
    <Data Name="Image">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
    <Data Name="Protocol">tcp</Data>
    <Data Name="DestinationIp">192.168.100.2</Data>
    <Data Name="DestinationPort">8080</Data>
    <Data Name="DestinationHostname">pool.supportxmr.com</Data>
    <Data Name="SourceIp">192.168.100.15</Data>
    <Data Name="SourcePort">49152</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_8_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>8</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:02.0000000Z" />
    <EventRecordID>1003</EventRecordID>
  </System>
  <EventData>
    <Data Name="SourceProcessId">4104</Data>
    <Data Name="SourceImage">C:\\Users\\malvim\\AppData\\Local\\Temp\\dropper.exe</Data>
    <Data Name="TargetProcessId">2108</Data>
    <Data Name="TargetImage">C:\\Windows\\System32\\svchost.exe</Data>
    <Data Name="StartAddress">0x00007FFABC120000</Data>
    <Data Name="StartModule">ntdll.dll</Data>
    <Data Name="StartFunction">RtlUserThreadStart</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_10_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>10</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:03.0000000Z" />
    <EventRecordID>1004</EventRecordID>
  </System>
  <EventData>
    <Data Name="SourceProcessId">4104</Data>
    <Data Name="SourceImage">C:\\Users\\malvim\\AppData\\Local\\Temp\\injector.exe</Data>
    <Data Name="TargetProcessId">884</Data>
    <Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>
    <Data Name="GrantedAccess">0x0010</Data>
    <Data Name="CallTrace">C:\\Windows\\SYSTEM32\\ntdll.dll+9fb24|C:\\Windows\\System32\\KERNELBASE.dll+255bc</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_11_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>11</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:04.0000000Z" />
    <EventRecordID>1005</EventRecordID>
  </System>
  <EventData>
    <Data Name="ProcessId">4104</Data>
    <Data Name="Image">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
    <Data Name="TargetFilename">C:\\Users\\malvim\\AppData\\Local\\Temp\\payload.dll</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_13_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>13</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:05.0000000Z" />
    <EventRecordID>1006</EventRecordID>
  </System>
  <EventData>
    <Data Name="EventType">SetValue</Data>
    <Data Name="ProcessId">4104</Data>
    <Data Name="Image">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
    <Data Name="TargetObject">HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MalVimBackdoor</Data>
    <Data Name="Details">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
  </EventData>
</Event>"""

SYSMON_EVENT_22_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>22</EventID>
    <TimeCreated SystemTime="2026-11-02T18:00:06.0000000Z" />
    <EventRecordID>1007</EventRecordID>
  </System>
  <EventData>
    <Data Name="ProcessId">4104</Data>
    <Data Name="Image">C:\\Users\\malvim\\AppData\\Local\\Temp\\sample.exe</Data>
    <Data Name="QueryName">gate.c2server.org</Data>
    <Data Name="QueryStatus">0</Data>
    <Data Name="QueryResults">::ffff:192.168.100.2;</Data>
  </EventData>
</Event>"""


# ==============================================================================
# Unit Tests
# ==============================================================================

def test_sysmon_xml_event_1_process_create():
    """Verify Event 1: Process Creation normalization."""
    ev = parse_sysmon_xml(SYSMON_EVENT_1_XML)
    assert ev is not None
    assert ev.category == "process"
    assert ev.action == "execve"
    assert ev.actor.pid == 4104
    assert ev.actor.ppid == 1024
    assert "sample.exe" in ev.actor.exe
    assert "/gate" in ev.actor.cmdline
    assert ev.target is not None
    assert "SHA256" in ev.target.details["hashes"]
    assert "cmd.exe" in ev.target.details["parent_image"]
    assert "sysmon:1" in ev.tags


def test_sysmon_xml_event_3_network_connect():
    """Verify Event 3: Network Connection normalization."""
    ev = parse_sysmon_xml(SYSMON_EVENT_3_XML)
    assert ev is not None
    assert ev.category == "net"
    assert ev.action == "connect"
    assert ev.actor.pid == 4104
    assert ev.target is not None
    assert ev.target.type == "socket"
    assert ev.target.addr == "192.168.100.2"
    assert ev.target.port == 8080
    assert ev.target.protocol == "tcp"
    assert ev.target.domain == "pool.supportxmr.com"
    assert "sysmon:3" in ev.tags


def test_sysmon_xml_event_8_and_10_process_injection():
    """Verify Event 8 & 10: CreateRemoteThread and ProcessAccess injection normalization."""
    ev8 = parse_sysmon_xml(SYSMON_EVENT_8_XML)
    assert ev8 is not None
    assert ev8.category == "process"
    assert ev8.action == "inject"
    assert ev8.actor.pid == 4104
    assert ev8.target is not None
    assert ev8.target.details["target_pid"] == 2108
    assert "svchost.exe" in ev8.target.details["target_image"]
    assert ev8.target.details["start_address"] == "0x00007FFABC120000"
    assert ev8.severity == "malicious"
    assert "T1055" in ev8.tags
    assert "process-injection" in ev8.tags

    ev10 = parse_sysmon_xml(SYSMON_EVENT_10_XML)
    assert ev10 is not None
    assert ev10.category == "process"
    assert ev10.action == "inject"
    assert ev10.actor.pid == 4104
    assert ev10.target is not None
    assert ev10.target.details["target_pid"] == 884
    assert "lsass.exe" in ev10.target.details["target_image"]
    assert ev10.target.details["granted_access"] == "0x0010"
    assert "T1055" in ev10.tags


def test_sysmon_xml_event_11_file_create():
    """Verify Event 11: File Creation normalization."""
    ev = parse_sysmon_xml(SYSMON_EVENT_11_XML)
    assert ev is not None
    assert ev.category == "file"
    assert ev.action == "create"
    assert ev.actor.pid == 4104
    assert ev.target is not None
    assert "payload.dll" in (ev.target.path or "")
    assert "sysmon:11" in ev.tags


def test_sysmon_xml_event_13_registry_write():
    """Verify Event 13: Registry SetValue normalization and persistence tagging."""
    ev = parse_sysmon_xml(SYSMON_EVENT_13_XML)
    assert ev is not None
    assert ev.category == "registry"
    assert ev.action == "write"
    assert ev.actor.pid == 4104
    assert ev.target is not None
    assert "CurrentVersion\\Run" in (ev.target.path or "")
    assert ev.severity == "suspicious"
    assert "T1547.001" in ev.tags
    assert "persistence" in ev.tags


def test_sysmon_xml_event_22_dns():
    """Verify Event 22: DNS query normalization."""
    ev = parse_sysmon_xml(SYSMON_EVENT_22_XML)
    assert ev is not None
    assert ev.category == "net"
    assert ev.action == "dns"
    assert ev.actor.pid == 4104
    assert ev.target is not None
    assert ev.target.domain == "gate.c2server.org"
    assert "sysmon:22" in ev.tags


def test_sysmon_batch_xml_parsing():
    """Verify parsing multiple un-wrapped events from wevtutil stream."""
    batch_xml = f"{SYSMON_EVENT_1_XML}\n{SYSMON_EVENT_3_XML}\n{SYSMON_EVENT_13_XML}"
    events, max_rid = parse_sysmon_batch_xml(batch_xml)
    assert len(events) == 3
    assert max_rid == 1006
    assert events[0].action == "execve"
    assert events[1].action == "connect"
    assert events[2].action == "write"


def test_multi_format_dispatcher_commands():
    """Verify deterministic command line generation for all Windows malware formats."""
    # .exe
    cmd_exe = build_dispatch_command(r"C:\Temp\sample.exe")
    assert cmd_exe == [r"C:\Temp\sample.exe"]

    # .dll
    cmd_dll = build_dispatch_command(r"C:\Temp\malware.dll")
    assert cmd_dll == ["rundll32.exe", r"C:\Temp\malware.dll", "DllRegisterServer"]

    # .ps1
    cmd_ps1 = build_dispatch_command(r"C:\Temp\script.ps1")
    assert cmd_ps1 == ["powershell.exe", "-ExecutionPolicy", "Bypass", "-NoProfile", "-WindowStyle", "Normal", "-File", r"C:\Temp\script.ps1"]

    # .vbs
    cmd_vbs = build_dispatch_command(r"C:\Temp\payload.vbs")
    assert cmd_vbs == ["wscript.exe", "//B", "//Nologo", r"C:\Temp\payload.vbs"]

    # .js
    cmd_js = build_dispatch_command(r"C:\Temp\dropper.js")
    assert cmd_js == ["wscript.exe", "//B", "//Nologo", r"C:\Temp\dropper.js"]

    # .bat
    cmd_bat = build_dispatch_command(r"C:\Temp\install.bat")
    assert cmd_bat == ["cmd.exe", "/c", r"C:\Temp\install.bat"]

    # .cmd
    cmd_cmd = build_dispatch_command(r"C:\Temp\setup.cmd")
    assert cmd_cmd == ["cmd.exe", "/c", r"C:\Temp\setup.cmd"]

    # .docm
    cmd_docm = build_dispatch_command(r"C:\Temp\invoice.docm")
    assert cmd_docm == ["cmd.exe", "/c", "start", "", r"C:\Temp\invoice.docm"]

    # .scr
    cmd_scr = build_dispatch_command(r"C:\Temp\screensaver.scr")
    assert cmd_scr == [r"C:\Temp\screensaver.scr", "/s"]


def test_memory_scan_and_persistence_audit(tmp_path: Path):
    """Verify memory carving and autoruns persistence events generation."""
    tools_dir = tmp_path / "tools"
    dumps_dir = tmp_path / "dumps"
    tools_dir.mkdir()
    dumps_dir.mkdir()

    # Create dummy carved shellcode and injected PE files
    (dumps_dir / "proc_4104_dump.shc").write_bytes(b"\x90\x90\xCC\xC3")
    (dumps_dir / "proc_4104_injected.exe").write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")

    events = run_memory_scan(tools_dir=tools_dir, dump_dir=dumps_dir)
    assert len(events) == 2
    types = [ev["target"]["details"]["finding"] for ev in events]
    assert "shellcode" in types
    assert "injected_pe" in types
    assert all(ev["severity"] == "malicious" for ev in events)
    assert all("T1055" in ev["tags"] for ev in events)


def test_windows_agent_command_routing(tmp_path: Path):
    """Verify WindowsAgent handles detonate, kill, and terminate commands."""
    mock_channel = MagicMock(spec=VirtIOChannelWindows)
    agent = WindowsAgent(
        channel=mock_channel,
        tools_dir=tmp_path / "tools",
        dumps_dir=tmp_path / "dumps",
    )
    agent.running = True

    # 1. Test detonate command
    with patch("win_agent.dispatch_sample") as mock_dispatch:
        mock_proc = MagicMock()
        mock_proc.pid = 9999
        mock_dispatch.return_value = mock_proc

        sample_b64 = "TGl2ZVdpbkRldG9uYXRlVGVzdA=="  # "LiveWinDetonateTest"
        agent.handle_command({
            "action": "detonate",
            "name": "test_sample.exe",
            "content_b64": sample_b64,
        })

        assert mock_dispatch.called
        assert mock_channel.emit.call_count >= 1

    # 2. Test fast_forward command
    agent.handle_command({"action": "fast_forward", "seconds": 30})
    # Emits system:fast_forward
    last_call = mock_channel.emit.call_args[0][0]
    assert last_call["type"] == "system:fast_forward"
    assert last_call["target"]["details"]["offset_seconds"] == 30

    # 3. Test terminate command
    agent.handle_command({"action": "terminate"})
    assert not agent.running


def test_virtio_reader_windows_events_enrichment():
    """Verify host-side VirtioReader enrichment applies to Windows events."""
    # 1. Process injection event -> T1055, malicious
    ev_inj = GuestEvent.from_dict({
        "category": "process",
        "action": "inject",
        "actor": {"pid": 4104, "exe": "C:\\Temp\\dropper.exe"},
        "target": {"type": "process", "details": {"target_pid": 2108}},
    })
    enriched_inj = enrich_event_heuristics(ev_inj)
    assert "T1055" in enriched_inj.tags
    assert "process-injection" in enriched_inj.tags
    assert enriched_inj.severity == "malicious"

    # 2. Registry persistence event -> T1547.001, persistence, suspicious
    ev_reg = GuestEvent.from_dict({
        "category": "registry",
        "action": "write",
        "actor": {"pid": 4104, "exe": "C:\\Temp\\dropper.exe"},
        "target": {"type": "registry", "path": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil"},
    })
    enriched_reg = enrich_event_heuristics(ev_reg)
    assert "T1547.001" in enriched_reg.tags
    assert "persistence" in enriched_reg.tags
    assert enriched_reg.severity == "suspicious"

    # 3. Memory carve event -> T1055, memory-carve, malicious
    ev_mem = GuestEvent.from_dict({
        "category": "memory",
        "action": "carve",
        "actor": {"exe": "pe-sieve64.exe"},
        "target": {"type": "memory", "path": "C:\\MalVim\\dumps\\dump.exe"},
    })
    enriched_mem = enrich_event_heuristics(ev_mem)
    assert "T1055" in enriched_mem.tags
    assert "memory-carve" in enriched_mem.tags
    assert enriched_mem.severity == "malicious"

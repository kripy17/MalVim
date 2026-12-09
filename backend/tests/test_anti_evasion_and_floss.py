"""Tests for Milestone v1.0 Phase 9: Anti-Evasion Hardening & Static OSINT Triager.

Verifies:
1. Randomized legitimate vendor MAC (Intel/Realtek/Broadcom), realistic disk serial, and SMBIOS chassis asset tag.
2. FLOSS-style stack string extraction (mov sequence & push sequence reassembly).
3. Tight-loop XOR encrypted string decoding with key recovery.
4. Precision sleep-bomb detection (>30s) and MITRE T1497.003 tagging.
5. Anti-Analysis and Evasion Resistance diagnostics scorecard computation.
"""

import asyncio
import os
import re
import struct
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from app.analysis.floss_engine import FlossStringExtractor
from app.analysis.triage import PreflightTriageEngine
from app.analysis.verdict import calculate_verdict
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession
from app.hypervisor.virtio_reader import enrich_event_heuristics
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


@pytest.fixture
def temp_session_dir():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        yield tmp_path


def test_hypervisor_hardware_masking_and_fingerprint_randomization(temp_session_dir):
    """Verify QEMU hardware fingerprint cloaking generates legitimate vendor MAC and disk serials."""
    config = SessionConfig(
        session_id="sess_evasion_masking",
        custom_sessions_dir=temp_session_dir,
        enable_network=True,
    )
    session = HypervisorSession(config=config, vnc_display=25, ws_port=6095)

    # 1. Vendor MAC Address
    mac = session.mac_address
    assert re.match(r"^(?:00:1B:21|00:E0:4C|00:10:18):[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$", mac)
    assert not mac.startswith("52:54:00")  # Defeats default QEMU OUI

    # 2. Drive Model & Serial
    assert session.drive_model in ("Samsung SSD 980 PRO 1TB", "WDC WD10EZEX-08WN4A0")
    assert session.drive_serial.startswith(("S5GXNF0T", "WD-WCC6Y"))

    # 3. SMBIOS & UUID Randomization
    uuid_obj = uuid.UUID(session.vm_uuid)
    assert uuid_obj.version == 4
    assert session.asset_tag.startswith("Asset-")

    # 4. Command Argument Assembly
    args = session.build_qemu_args()
    args_str = " ".join(args)

    assert f"mac={session.mac_address}" in args_str
    assert f"serial={session.drive_serial}" in args_str
    assert f"asset=\"{session.asset_tag}\"" in args_str
    assert f"-uuid {session.vm_uuid}" in args_str
    assert any(p in args_str for p in ("OptiPlex 7090", "ThinkCentre M920q", "EliteDesk 800 G6"))
    assert any(v in args_str for v in ("American Megatrends Inc.", "LENOVO", "HP"))


def test_floss_stack_strings_mov_sequence():
    """Verify FLOSS extraction reassembles contiguous mov byte/dword instructions into hidden stack strings."""
    # Construct synthetic x86/x64 mov instructions:
    # mov byte [rbp - 0x10], 'P' (0x50) -> \xc6\x45\xf0\x50
    # mov byte [rbp - 0x0f], 'A' (0x41) -> \xc6\x45\xf1\x41
    # mov byte [rbp - 0x0e], 'S' (0x53) -> \xc6\x45\xf2\x53
    # mov byte [rbp - 0x0d], 'S' (0x53) -> \xc6\x45\xf3\x53
    # mov byte [rbp - 0x0c], 'W' (0x57) -> \xc6\x45\xf4\x57
    # mov byte [rbp - 0x0b], 'O' (0x4f) -> \xc6\x45\xf5\x4f
    # mov byte [rbp - 0x0a], 'R' (0x52) -> \xc6\x45\xf6\x52
    # mov byte [rbp - 0x09], 'D' (0x44) -> \xc6\x45\xf7\x44
    synthetic_code = bytearray()
    synthetic_code.extend(b"\x90\x90")  # nop padding
    synthetic_code.extend(b"\xc6\x45\xf0\x50")
    synthetic_code.extend(b"\xc6\x45\xf1\x41")
    synthetic_code.extend(b"\xc6\x45\xf2\x53")
    synthetic_code.extend(b"\xc6\x45\xf3\x53")
    synthetic_code.extend(b"\xc6\x45\xf4\x57")
    synthetic_code.extend(b"\xc6\x45\xf5\x4f")
    synthetic_code.extend(b"\xc6\x45\xf6\x52")
    synthetic_code.extend(b"\xc6\x45\xf7\x44")
    synthetic_code.extend(b"\x90\x90")

    extracted = FlossStringExtractor.extract_stack_strings(bytes(synthetic_code))
    assert len(extracted) >= 1
    found = any(s["string"] == "PASSWORD" and s["type"] == "stack_string" for s in extracted)
    assert found, f"Expected 'PASSWORD' in extracted stack strings: {extracted}"


def test_floss_stack_strings_push_sequence():
    """Verify FLOSS extraction reassembles downward stack push sequences."""
    # Push sequence in reverse memory order:
    # push 0x00       -> \x6a\x00
    # push 0x6c6c642e ('.dll') -> \x68\x2e\x64\x6c\x6c
    # push 0x32337265 ('er32') -> \x68\x65\x72\x33\x32
    # push 0x73752f2f ('//us') -> \x68\x2f\x2f\x75\x73
    synthetic_code = bytearray()
    synthetic_code.extend(b"\x6a\x00")
    synthetic_code.extend(b"\x68\x2e\x64\x6c\x6c")
    synthetic_code.extend(b"\x68\x65\x72\x33\x32")
    synthetic_code.extend(b"\x68\x2f\x2f\x75\x73")

    extracted = FlossStringExtractor.extract_stack_strings(bytes(synthetic_code))
    assert len(extracted) >= 1
    found = any("//user32.dll" in s["string"] for s in extracted)
    assert found, f"Expected '//user32.dll' in push stack strings: {extracted}"


def test_floss_tight_loop_xor_string_decoding():
    """Verify FLOSS decodes single-byte XOR encoded strings with key identification."""
    plaintext = b"https://darknet-c2.onion/endpoint.bin"
    key = 0x5B
    ciphertext = bytes(b ^ key for b in plaintext)

    # Prepend explicit x86 XOR loop pattern: xor byte ptr [eax], 0x5b -> \x80\x30\x5b
    raw_payload = b"\x90\x90\x80\x30\x5b\x40\xe2\xfa" + ciphertext + b"\x90\x90"

    extracted = FlossStringExtractor.extract_xor_strings(raw_payload)
    assert len(extracted) >= 1
    target = next((s for s in extracted if "https://darknet-c2.onion" in s["string"]), None)
    assert target is not None
    assert target["key"] == "0x5B"
    assert target["type"] == "xor_string"


def test_triage_engine_surfaces_obfuscated_strings():
    """Verify preflight static triage engine attaches FLOSS obfuscated strings."""
    plaintext = b"http://malware-beacon.com/stage1.dll"
    key = 0x4A
    ciphertext = bytes(b ^ key for b in plaintext)
    sample_bytes = b"\x90\x80\x30\x4a\x40" + ciphertext + b"\x90"

    report = PreflightTriageEngine.triage_sample(sample_bytes, filename="dropper_obf.bin")
    assert report.obfuscated_strings
    assert "obfuscated-strings" in report.tags
    assert any("http://malware-beacon.com" in s["string"] for s in report.obfuscated_strings)


def test_sleep_bomb_detection_and_heuristics_enrichment():
    """Verify virtio reader intercepts sleep duration >30s and tags T1497.003."""
    # Test case 1: Linux sleep 300
    ev1 = GuestEvent(
        session_id="sess_sleep_test",
        category="process",
        action="execve",
        actor=ActorInfo(pid=5555, exe="/bin/sleep", cmdline="sleep 300"),
        severity="info",
    )
    enriched1 = enrich_event_heuristics(ev1)
    assert enriched1.action == "sleep_bomb_detected"
    assert enriched1.category == "alert"
    assert enriched1.severity == "suspicious"
    assert "T1497.003" in enriched1.tags
    assert "time-based-evasion" in enriched1.tags
    assert enriched1.target.details["duration_sec"] == 300

    # Test case 2: PowerShell Start-Sleep -Seconds 120
    ev2 = GuestEvent(
        session_id="sess_sleep_test",
        category="process",
        action="execve",
        actor=ActorInfo(pid=5556, exe="powershell.exe", cmdline="powershell.exe Start-Sleep -Seconds 120"),
        severity="info",
    )
    enriched2 = enrich_event_heuristics(ev2)
    assert enriched2.action == "sleep_bomb_detected"
    assert enriched2.target.details["duration_sec"] == 120

    # Test case 3: Sleep under 30s should NOT trigger alert
    ev3 = GuestEvent(
        session_id="sess_sleep_test",
        category="process",
        action="execve",
        actor=ActorInfo(pid=5557, exe="/bin/sleep", cmdline="sleep 5"),
        severity="info",
    )
    enriched3 = enrich_event_heuristics(ev3)
    assert enriched3.action == "execve"
    assert "T1497.003" not in enriched3.tags


@pytest.mark.asyncio
async def test_sleep_bomb_auto_fast_forward_invocation(temp_session_dir):
    """Verify SessionManager automatically triggers fast-forward upon receiving sleep_bomb_detected event."""
    config = SessionConfig(
        session_id="sess_auto_ff",
        custom_sessions_dir=temp_session_dir,
    )
    session = HypervisorSession(config=config, vnc_display=30, ws_port=6100)
    session.fast_forward = AsyncMock(return_value=True)

    bomb_event = GuestEvent(
        session_id="sess_auto_ff",
        category="alert",
        action="sleep_bomb_detected",
        actor=ActorInfo(pid=9999, exe="/bin/sleep", cmdline="sleep 180"),
        target=EventTarget(type="process", details={"duration_sec": 180}),
        tags=["T1497.003", "time-based-evasion"],
        severity="suspicious",
    )

    session._handle_guest_event(bomb_event)
    await asyncio.sleep(0.05)  # Allow spawned task to run

    session.fast_forward.assert_awaited_once_with(seconds=180)


def test_evasion_diagnostics_scorecard_calculation():
    """Verify verdict engine generates comprehensive Evasion Diagnostics Scorecard."""
    events = [
        GuestEvent(
            session_id="sess_evasion_test",
            category="alert",
            action="sleep_bomb_detected",
            actor=ActorInfo(pid=101, exe="sleep", cmdline="sleep 600"),
            target=EventTarget(type="process", details={"duration_sec": 600}),
            tags=["T1497.003", "time-based-evasion"],
            severity="suspicious",
        ),
        GuestEvent(
            session_id="sess_evasion_test",
            category="registry",
            action="query_key",
            actor=ActorInfo(pid=102, exe="malware.exe", cmdline="reg query HKLM\\HARDWARE\\Description\\System\\BIOS"),
            target=EventTarget(type="registry", path="HKLM\\HARDWARE\\Description\\System\\BIOS"),
            tags=["T1497.001", "anti-analysis"],
            severity="suspicious",
        ),
        GuestEvent(
            session_id="sess_evasion_test",
            category="process",
            action="api_call",
            actor=ActorInfo(pid=102, exe="malware.exe", cmdline="IsDebuggerPresent()"),
            tags=["T1622", "anti-analysis"],
            severity="suspicious",
        ),
    ]

    verdict_summary = calculate_verdict(events)
    scorecard = verdict_summary.evasionScorecard

    assert scorecard is not None
    assert scorecard["resistance_score"] == 100
    assert scorecard["resistance_status"] == "RESISTANT"
    assert scorecard["probes_detected_count"] >= 3
    assert scorecard["mitigations_active_count"] == 6

    # Verify detected probes list
    probe_types = [p["probe_type"] for p in scorecard["detected_probes"]]
    assert "sleep_bomb" in probe_types
    assert "registry_vm_keys" in probe_types
    assert "debugger_probes" in probe_types

    # Verify cloaking features list
    feature_names = [f["name"] for f in scorecard["cloaking_features"]]
    assert "Dell OptiPlex 7090 SMBIOS Spoofing" in feature_names
    assert "Intel/Realtek Randomized Vendor MAC" in feature_names
    assert "Samsung 980 PRO Disk Model & Serial" in feature_names

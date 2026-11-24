"""Unit and Integration Tests for Milestone v4.0 Phase H1:
1. Safe Synthetic Malware Armory Validation (5 Core Payloads).
2. Live Hypervisor Benchmark & Detection Fidelity Verification.
3. Zero False-Positive Baseline Assertions on Benign Utilities.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

# Ensure project root is available
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT))

from app.analysis.evasion_radar import EvasionRadar, inspect_event_for_evasion
from app.analysis.honey_vault import (
    HONEY_DECOYS,
    HoneyVaultManager,
    inspect_event_for_honey_vault,
    inspect_path_for_honey_vault,
)
from app.analysis.rat_config import RatConfigExtractor
from app.forensics.pe_unhollower import PEUnhollower, is_pe_buffer
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent

from samples.armory.sample_anti_analysis import run_all_evasions
from samples.armory.sample_infostealer import CANARY_TARGETS, emulate_stealer_collection
from samples.armory.sample_pe_hollowing import build_synthetic_memory_mapped_pe
from samples.armory.sample_rat_beacon import ASYNCRAT_CONFIG_BLOCK, parse_embedded_config
from scripts.run_live_benchmark import BenchmarkRunner


# ---------------------------------------------------------------------------
# 1. Armory File Structure & Execution Tests
# ---------------------------------------------------------------------------


def test_armory_files_exist_and_executable():
    """Verify all 5 synthetic armory payloads exist, are non-empty, and executable."""
    armory_dir = PROJECT_ROOT / "samples" / "armory"
    expected_files = [
        "sample_infostealer.py",
        "sample_anti_analysis.py",
        "sample_ghost_c2.py",
        "sample_pe_hollowing.py",
        "sample_rat_beacon.py",
    ]
    for filename in expected_files:
        filepath = armory_dir / filename
        assert filepath.exists(), f"Missing armory sample: {filename}"
        assert filepath.stat().st_size > 200, f"Armory sample {filename} is too small"
        assert os.access(filepath, os.X_OK), f"Armory sample {filename} must be executable"


def test_armory_samples_run_cleanly():
    """Verify that armory samples can execute in fast test mode without error."""
    # sample_infostealer
    probes = emulate_stealer_collection()
    assert len(probes) >= 5

    # sample_anti_analysis
    evasions = run_all_evasions(fast_mode=True)
    assert len(evasions) == 5

    # sample_pe_hollowing
    pe_bytes = build_synthetic_memory_mapped_pe()
    assert is_pe_buffer(pe_bytes)

    # sample_rat_beacon
    cfg = parse_embedded_config()
    assert cfg["family"] == "AsyncRAT"
    assert "198.51.100.45" in cfg["hosts"]


# ---------------------------------------------------------------------------
# 2. Flagship Detection Engines against Armory Payloads
# ---------------------------------------------------------------------------


def test_honey_vault_detects_armory_infostealer():
    """Verify Honey-Vault catches Canary targets from sample_infostealer.py."""
    hv = HoneyVaultManager(session_id="test_h1_hv")
    breaches_detected = 0

    for path_str in CANARY_TARGETS:
        ev = GuestEvent(
            session_id="test_h1_hv",
            action="read",
            category="file",
            actor=ActorInfo(pid=31337, exe="sample_infostealer.py", cmdline="python3 sample_infostealer.py"),
            target=EventTarget(type="file", path=path_str),
        )
        breach = hv.process_event(ev)
        if breach:
            breaches_detected += 1
            assert ev.severity == "malicious"
            assert "honey_vault:breached" in ev.tags

    # Should catch AWS, Chrome, KeePass, Bitcoin, SSH canary targets
    assert breaches_detected >= 5
    assert hv.is_breached is True
    summary = hv.get_summary()
    assert summary["breach_count"] >= 5


def test_evasion_radar_detects_armory_anti_analysis():
    """Verify Evasion Radar identifies and thwarts all 5 evasion checks from sample_anti_analysis.py."""
    radar = EvasionRadar(session_id="test_h1_er")

    radar.process_event(GuestEvent(
        session_id="test_h1_er",
        action="Sleep(120000)",
        category="api_call",
        actor=ActorInfo(pid=4001, exe="sample_anti_analysis.py"),
    ))
    radar.process_event(GuestEvent(
        session_id="test_h1_er",
        action="IsDebuggerPresent",
        category="api_call",
        actor=ActorInfo(pid=4001, exe="sample_anti_analysis.py"),
    ))
    radar.process_event(GuestEvent(
        session_id="test_h1_er",
        action="GetCursorPos",
        category="api_call",
        actor=ActorInfo(pid=4001, exe="sample_anti_analysis.py"),
    ))
    radar.process_event(GuestEvent(
        session_id="test_h1_er",
        action="sc query vioser",
        category="process",
        actor=ActorInfo(pid=4001, exe="sample_anti_analysis.py"),
        target=EventTarget(path="HARDWARE\\Description\\System\\QEMU"),
    ))
    radar.process_event(GuestEvent(
        session_id="test_h1_er",
        action="RDTSC timing delta",
        category="cpu",
        actor=ActorInfo(pid=4001, exe="sample_anti_analysis.py"),
    ))

    assert radar.thwarted_count == 5
    summary = radar.get_summary()
    assert summary["thwarted_count"] == 5

    # Check mitigations
    countermeasures = [t["countermeasure"] for t in summary["tricks"]]
    assert any("Hypervisor Time-Warp" in c for c in countermeasures)
    assert any("Zero Spoofed" in c for c in countermeasures)
    assert any("Mouse Jitter" in c for c in countermeasures)
    assert any("Sanitized ACPI" in c for c in countermeasures)
    assert any("Constant TSC" in c for c in countermeasures)


def test_pe_unhollower_reconstructs_armory_hollowed_pe():
    """Verify PEUnhollower reconstructs virtual-aligned memory PE into a disk-aligned runnable EXE."""
    unaligned_pe = build_synthetic_memory_mapped_pe()
    assert is_pe_buffer(unaligned_pe)

    reconstructed_exe, meta = PEUnhollower.reconstruct_pe(unaligned_pe)
    assert reconstructed_exe is not None
    assert len(reconstructed_exe) > 0
    assert reconstructed_exe[:2] == b"MZ"

    e_lfanew = int.from_bytes(reconstructed_exe[0x3C:0x40], "little")
    assert reconstructed_exe[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"

    assert meta["num_sections"] == 2
    assert meta["architecture"] == "x86_64"
    assert meta["file_alignment"] == 0x200

    sections = meta["sections"]
    assert len(sections) == 2
    assert sections[0]["name"] == ".text"
    assert int(sections[0]["raw_size"]) >= 0x800
    assert int(sections[0]["raw_pointer"], 16) >= 0x400

    # Ensure code stub bytes are correctly mapped
    raw_ptr_text = int(sections[0]["raw_pointer"], 16)
    assert reconstructed_exe[raw_ptr_text : raw_ptr_text + 5] == b"\x90\x48\x31\xc0\xc3"


def test_rat_config_extractor_decodes_armory_rat_beacon():
    """Verify RatConfigExtractor extracts complete config from sample_rat_beacon.py."""
    parsed = RatConfigExtractor.scan_data(ASYNCRAT_CONFIG_BLOCK)
    assert parsed is not None
    assert parsed.family == "AsyncRAT"
    assert "198.51.100.45" in parsed.c2_servers
    assert 6606 in parsed.ports
    assert parsed.mutex == "AsyncRAT_Mutex_ArmoryTest"
    assert parsed.encryption_key == "SuperSecretKey123"
    assert parsed.version == "0.5.7B"


# ---------------------------------------------------------------------------
# 3. Zero False-Positive Baseline Assertions
# ---------------------------------------------------------------------------


def test_zero_false_positives_on_benign_commands():
    """Ensure standard system and user commands never trigger canary breaches or evasion alerts."""
    hv = HoneyVaultManager(session_id="test_benign")
    radar = EvasionRadar(session_id="test_benign")

    benign_events = [
        GuestEvent(
            session_id="test_benign",
            action="exec",
            category="process",
            actor=ActorInfo(pid=1001, exe="/bin/ls", cmdline="ls -la /tmp"),
            target=EventTarget(type="file", path="/tmp"),
        ),
        GuestEvent(
            session_id="test_benign",
            action="exec",
            category="process",
            actor=ActorInfo(pid=1002, exe="/bin/cat", cmdline="cat /etc/hosts"),
            target=EventTarget(type="file", path="/etc/hosts"),
        ),
        GuestEvent(
            session_id="test_benign",
            action="exec",
            category="process",
            actor=ActorInfo(pid=1003, exe="explorer.exe", cmdline="explorer.exe"),
            target=EventTarget(type="file", path="C:\\Users\\analyst\\.aws\\credentials"),
        ),
        GuestEvent(
            session_id="test_benign",
            action="read",
            category="file",
            actor=ActorInfo(pid=1004, exe="svchost.exe", cmdline="svchost.exe -k netsvcs"),
            target=EventTarget(type="file", path="AppData/Local/Google/Chrome/User Data/Default/Login Data"),
        ),
    ]

    for ev in benign_events:
        breach = hv.process_event(ev)
        assert breach is None, f"Benign event falsely flagged as Honey-Vault breach: {ev}"
        trick = radar.process_event(ev)
        assert trick is None, f"Benign event falsely flagged as Evasion trick: {ev}"

    assert hv.is_breached is False
    assert radar.thwarted_count == 0


# ---------------------------------------------------------------------------
# 4. Benchmark Runner Execution Test
# ---------------------------------------------------------------------------


def test_benchmark_runner_dry_run_success():
    """Verify BenchmarkRunner executes all 5 modules and returns 100% PASSED verdict."""
    runner = BenchmarkRunner(guest="linux_alpine", dry_run=True)
    report = runner.run_benchmark()

    assert report["overall_status"] == "PASSED"
    assert report["tests"]["honey_vault"]["passed"] is True
    assert report["tests"]["evasion_radar"]["passed"] is True
    assert report["tests"]["ghost_c2"]["passed"] is True
    assert report["tests"]["pe_unhollowing"]["passed"] is True
    assert report["tests"]["rat_config"]["passed"] is True
    assert report["metrics"]["boot_latency_ms"] > 0
    assert report["metrics"]["event_delivery_latency_ms"] > 0
    assert report["metrics"]["carve_latency_ms"] > 0
    assert report["metrics"]["host_ram_delta_mb"] > 0

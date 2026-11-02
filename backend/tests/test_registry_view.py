"""
Unit tests for Windows Registry Modifications, Persistence, and In-Memory Carved Payloads.
Verifies telemetry extraction, persistence/tampering heuristic classification,
and forensic report generation (HTML & JSON).
"""

import json
from pathlib import Path

import pytest

from app.analysis.reporter import generate_forensic_report, generate_html_report
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


def test_report_registry_modifications_and_persistence(tmp_path: Path):
    """Verify that registry write events are extracted, classified as persistence or tampering, and rendered in reports."""
    events = [
        # Persistence: Run key
        GuestEvent(
            session_id="reg-test-01",
            seq=1,
            relative_sec=1.25,
            category="registry",
            action="write",
            actor=ActorInfo(pid=4104, exe=r"C:\Users\malvim\AppData\Local\Temp\dropper.exe"),
            target=EventTarget(
                type="registry",
                path=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\EvilBackdoor",
                details={
                    "event_type": "SetValue",
                    "value": r"C:\Users\malvim\AppData\Local\Temp\payload.exe",
                },
            ),
            tags=["sysmon:13", "T1547.001", "persistence"],
            severity="suspicious",
        ),
        # Tampering: Windows Defender policy
        GuestEvent(
            session_id="reg-test-01",
            seq=2,
            relative_sec=2.10,
            category="registry",
            action="write",
            actor=ActorInfo(pid=4104, exe=r"C:\Users\malvim\AppData\Local\Temp\dropper.exe"),
            target=EventTarget(
                type="registry",
                path=r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
                details={"event_type": "SetValue", "value": "1"},
            ),
            tags=["sysmon:13", "defense-evasion"],
            severity="suspicious",
        ),
        # Normal registry write: harmless info
        GuestEvent(
            session_id="reg-test-01",
            seq=3,
            relative_sec=2.50,
            category="registry",
            action="write",
            actor=ActorInfo(pid=4104, exe=r"C:\Users\malvim\AppData\Local\Temp\dropper.exe"),
            target=EventTarget(
                type="registry",
                path=r"HKCU\Software\MyApp\Settings\Theme",
                details={"event_type": "SetValue", "value": "dark"},
            ),
            tags=["sysmon:13"],
            severity="info",
        ),
    ]

    report_data, html_content = generate_forensic_report(
        session_id="reg-test-01",
        events=events,
        network_sinks=[],
        output_dir=tmp_path,
    )

    # 1. Verify JSON report data structure
    assert "registry_modifications" in report_data
    reg_mods = report_data["registry_modifications"]
    assert len(reg_mods) == 3

    # Run key persistence
    p_mod = next(r for r in reg_mods if "EvilBackdoor" in r["key"])
    assert p_mod["is_persistence"] is True
    assert p_mod["is_tampering"] is False
    assert "payload.exe" in p_mod["value"]

    # Defender tampering
    t_mod = next(r for r in reg_mods if "DisableAntiSpyware" in r["key"])
    assert t_mod["is_tampering"] is True
    assert t_mod["value"] == "1"

    # Info mod
    i_mod = next(r for r in reg_mods if "Theme" in r["key"])
    assert i_mod["is_persistence"] is False
    assert i_mod["is_tampering"] is False

    # 2. Verify HTML report rendering
    assert "Windows Registry Modifications &amp; Persistence (3)" in html_content
    assert "EvilBackdoor" in html_content
    assert "DisableAntiSpyware" in html_content
    assert "PERSISTENCE" in html_content
    assert "TAMPERING" in html_content

    # Verify saved report files
    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "report.html").exists()


def test_report_in_memory_carved_payloads(tmp_path: Path):
    """Verify in-memory carved artifacts (PE-sieve) are extracted and rendered in HTML & JSON."""
    events = [
        GuestEvent(
            session_id="mem-test-01",
            seq=1,
            relative_sec=5.40,
            category="memory",
            action="carve",
            actor=ActorInfo(pid=2108, exe=r"C:\Windows\System32\svchost.exe"),
            target=EventTarget(
                type="memory",
                path=r"C:\MalVim\dumps\proc_2108_shellcode.shc",
                details={
                    "scanner": "pe-sieve64",
                    "finding": "shellcode",
                    "size": 4096,
                    "sha256": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
                },
            ),
            tags=["T1055", "memory-carve", "pe-sieve"],
            severity="malicious",
        ),
        GuestEvent(
            session_id="mem-test-01",
            seq=2,
            relative_sec=6.10,
            category="memory",
            action="carve",
            actor=ActorInfo(pid=4104, exe=r"C:\Users\malvim\AppData\Local\Temp\dropper.exe"),
            target=EventTarget(
                type="memory",
                path=r"C:\MalVim\dumps\proc_4104_injected.dll",
                details={
                    "scanner": "pe-sieve64",
                    "finding": "injected_pe",
                    "size": 65536,
                    "sha256": "1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF",
                },
            ),
            tags=["T1055", "memory-carve"],
            severity="malicious",
        ),
    ]

    report_data, html_content = generate_forensic_report(
        session_id="mem-test-01",
        events=events,
        network_sinks=[],
        output_dir=tmp_path,
    )

    # 1. Verify JSON report data
    assert "carved_payloads" in report_data
    carved = report_data["carved_payloads"]
    assert len(carved) == 2
    assert carved[0]["finding"] == "shellcode"
    assert carved[0]["size"] == 4096
    assert carved[1]["finding"] == "injected_pe"
    assert carved[1]["size"] == 65536

    # 2. Verify HTML report rendering
    assert "In-Memory Carved Payloads &amp; Shellcode (2)" in html_content
    assert "SHELLCODE" in html_content
    assert "INJECTED PE" in html_content
    assert "proc_2108_shellcode.shc" in html_content
    assert "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855" in html_content


def test_empty_registry_and_carved_events():
    """Verify that clean reports with zero registry or carve events render without breaking."""
    events = [
        GuestEvent(
            session_id="clean-test-01",
            seq=1,
            relative_sec=0.1,
            category="system",
            action="ready",
        )
    ]
    report_data, html_content = generate_forensic_report(
        session_id="clean-test-01",
        events=events,
        network_sinks=[],
    )
    assert report_data["registry_modifications"] == []
    assert report_data["carved_payloads"] == []
    assert "<title>MalVim Forensic Report - clean-test-01</title>" in html_content
    # Sections shouldn't display empty cards if 0 entries
    assert "Windows Registry Modifications" not in html_content
    assert "In-Memory Carved Payloads" not in html_content

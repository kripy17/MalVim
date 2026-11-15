"""Phase 24 (Milestone v2.1) Volatility 3 Memory Forensics & Automated Rule Synthesis Tests.

Validates:
1. QMP and synthetic physical memory dump generation with DKOM unlinked processes and unbacked RWX regions.
2. Volatility 3 forensic introspection (pslist vs psscan, malfind, netscan sockets, SSDT hooks).
3. Temporal memory diffing (T1 <-> T2) with Shannon entropy surge detection (>1.5 delta) and unpacking verdict.
4. Automated rule synthesis (Sigma YAML v2, YARA, Suricata) with <2% false-positive benign corpus benchmarking.
5. Purple-team Atomic Red Team benchmark catalog and coverage calculation.
6. REST API endpoints for memory dump, scan, diff, synthesized rules, and purple team.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.analysis.memory_diff import MemorySegmentDiffReport, compare_memory_dumps
from app.analysis.purple_team import AtomicTestCase, PurpleTeamReport, PurpleTeamRunner
from app.analysis.rule_synthesizer import (
    BENIGN_CORPUS,
    RuleSynthesizer,
    RuleSynthesisReport,
    SynthesizedRule,
)
from app.analysis.volatility_engine import (
    HiddenProcessMatch,
    MalfindRegion,
    VolatilityEngine,
    VolatilityScanResult,
    calculate_entropy,
)
from app.core.config import settings
from app.db.vault import ThreatVault
from app.hypervisor.memory_dump import (
    capture_guest_memory_dump,
    generate_mock_memory_dump,
    list_memory_dumps,
)
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def temp_workspace() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="openware_p24_test_"))
    yield tmp
    ThreatVault.reset_instance()
    shutil.rmtree(tmp, ignore_errors=True)


def test_synthetic_memory_dump_generation(temp_workspace: Path):
    """Test generating structured physical RAM dump with ELF header and DKOM structures."""
    dump_path = temp_workspace / "guest_ram.raw"
    res = generate_mock_memory_dump(
        dump_path,
        inject_hidden_proc=True,
        inject_malfind=True,
        inject_sockets=True,
        inject_ssdt=True,
    )
    assert res.exists()
    assert res.stat().st_size == 256 * 1024

    content = res.read_bytes()
    assert content[:4] == b"\x7fELF"
    assert b"MALVIM_GUEST_RAM_V1" in content[:1024]

    ent = calculate_entropy(content)
    assert ent >= 0.0


def test_volatility_engine_hidden_process_detection(temp_workspace: Path):
    """Test unmasking DKOM unlinked processes (pslist vs psscan)."""
    dump_path = temp_workspace / "test_dkom.raw"
    generate_mock_memory_dump(dump_path, inject_hidden_proc=True)

    engine = VolatilityEngine()
    result = engine.analyze_dump(dump_path)

    assert isinstance(result, VolatilityScanResult)
    assert len(result.hidden_processes) >= 1

    hidden = result.hidden_processes[0]
    assert hidden.pid == 4812
    assert "unlinked_rat" in hidden.name
    assert hidden.detection_method == "DKOM_unlinked_active_links"
    assert "DKOM" in result.summary["threat_verdict"] or result.summary["threat_verdict"] == "MALICIOUS"


def test_volatility_engine_malfind_unbacked_code_carving(temp_workspace: Path):
    """Test malfind detection of unbacked executable (PAGE_EXECUTE_READWRITE) VADs and disassembly."""
    dump_path = temp_workspace / "test_malfind.raw"
    generate_mock_memory_dump(dump_path, inject_malfind=True)

    engine = VolatilityEngine()
    result = engine.analyze_dump(dump_path)

    assert len(result.malfind_regions) >= 1
    region = result.malfind_regions[0]
    assert region.protection == "PAGE_EXECUTE_READWRITE"
    assert region.tag == "VadS"
    assert len(region.disassembly) > 0
    # Check for disassembled instructions
    assert any("nop" in line or "xor rax, rax" in line for line in region.disassembly)
    assert len(region.hex_dump) > 0
    assert any("powershell" in s or "http" in s for s in region.suspicious_strings)


def test_volatility_engine_sockets_and_ssdt_hooks(temp_workspace: Path):
    """Test carved network sockets and hooked SSDT syscall descriptors."""
    dump_path = temp_workspace / "test_sockets_ssdt.raw"
    generate_mock_memory_dump(dump_path, inject_sockets=True, inject_ssdt=True)

    engine = VolatilityEngine()
    result = engine.analyze_dump(dump_path)

    assert len(result.network_sockets) >= 1
    sock = result.network_sockets[0]
    assert sock.foreign_addr == "198.51.100.23"
    assert sock.foreign_port == 4444
    assert sock.state == "ESTABLISHED"

    assert len(result.ssdt_hooks) >= 1
    hook = result.ssdt_hooks[0]
    assert hook.symbol == "NtCreateUserProcess"
    assert hook.is_hooked is True
    assert hook.module_owner == "unbacked_pool"


def test_temporal_memory_diffing_unpacking_detection(temp_workspace: Path):
    """Test comparing T1 and T2 memory dumps and detecting Shannon entropy surge (>1.5 delta)."""
    dump_t1 = temp_workspace / "dump_t1.raw"
    dump_t2 = temp_workspace / "dump_t2.raw"

    # T1: Baseline memory with standard code, no surge
    generate_mock_memory_dump(dump_t1, inject_malfind=False, entropy_surge=False)
    # T2: Detonated memory after runtime unpacking (high entropy surge > 1.5 delta + injected RWX)
    generate_mock_memory_dump(dump_t2, inject_malfind=True, entropy_surge=True)

    report = compare_memory_dumps(dump_t1, dump_t2, session_id="test_sess_diff")
    assert isinstance(report, MemorySegmentDiffReport)
    assert report.session_id == "test_sess_diff"
    assert report.verdict_impact == "UNPACKING_DETECTED"
    assert report.entropy_surges_count >= 1
    assert report.injected_rwx_count >= 1
    assert len(report.diff_items) >= 2


def test_rule_synthesizer_multi_format_and_benign_benchmark():
    """Test generating Sigma, YARA, and Suricata rules with <2% false positive rate verification."""
    synthesizer = RuleSynthesizer()

    # 1. Sigma YAML v2
    sigma_rule = synthesizer.synthesize_sigma(
        command_line="powershell.exe -ExecutionPolicy Bypass -NoProfile -enc aQBlAHgA",
        image_name="powershell.exe",
        mitre_technique="T1059.001",
    )
    assert isinstance(sigma_rule, SynthesizedRule)
    assert sigma_rule.rule_type == "sigma"
    assert "logsource:" in sigma_rule.content
    assert "process_creation" in sigma_rule.content
    assert sigma_rule.fp_rate < 0.02
    assert sigma_rule.is_validated is True

    # 2. YARA rule
    yara_rule = synthesizer.synthesize_yara(
        rule_name="carved_injected_shellcode",
        shellcode_hex="90 90 90 90 48 31 c0 48 89 c3 55",
        carved_strings=["powershell.exe -ExecutionPolicy Bypass", "http://198.51.100.23:4444/beacon"],
    )
    assert yara_rule.rule_type == "yara"
    assert "rule carved_injected_shellcode" in yara_rule.content
    assert "$hex_shellcode" in yara_rule.content
    assert yara_rule.fp_rate < 0.02
    assert yara_rule.is_validated is True

    # 3. Suricata IDS rule
    suricata_rule = synthesizer.synthesize_suricata(
        c2_ip="198.51.100.23",
        port=4444,
        protocol="tcp",
        payload_pattern="beacon",
    )
    assert suricata_rule.rule_type == "suricata"
    assert "alert tcp" in suricata_rule.content
    assert "198.51.100.23 4444" in suricata_rule.content
    assert suricata_rule.fp_rate < 0.02
    assert suricata_rule.is_validated is True

    # 4. Session synthesis report
    report = synthesizer.synthesize_from_session(
        session_id="test_sess_synth",
        events=[
            {"category": "process", "target": {"command_line": "vssadmin.exe delete shadows /all /quiet", "path": "vssadmin.exe"}}
        ],
    )
    assert isinstance(report, RuleSynthesisReport)
    assert len(report.rules) >= 3
    assert report.validation_summary["validation_pass_rate"] == 100.0


def test_purple_team_atomic_benchmark_coverage():
    """Test Atomic Red Team MITRE ATT&CK technique catalog and detection scoring."""
    runner = PurpleTeamRunner()
    catalog = runner.get_catalog()
    assert len(catalog) >= 11
    assert any(c.technique_id == "T1059.001" for c in catalog)
    assert any(c.technique_id == "T1490" for c in catalog)
    assert any(c.technique_id == "T1003.001" for c in catalog)

    # Simulate session event stream triggering PowerShell execution and Shadow deletion
    simulated_events = [
        {"category": "process", "target": {"command_line": "powershell.exe -enc aQBlAHgA -ExecutionPolicy Bypass"}},
        {"category": "process", "target": {"command_line": "vssadmin.exe delete shadows /all /quiet"}},
        {"category": "process", "target": {"command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 652"}},
    ]

    report = runner.run_benchmark(session_id="purple_test_sess", events=simulated_events)
    assert isinstance(report, PurpleTeamReport)
    assert report.detected_techniques >= 3
    assert report.coverage_percentage > 0.0
    assert any(r.technique_id == "T1059.001" and r.detected for r in report.results)
    assert any(r.technique_id == "T1490" and r.detected for r in report.results)
    assert any(r.technique_id == "T1003.001" and r.detected for r in report.results)


def test_rest_api_memory_and_rules(client: TestClient, temp_workspace: Path):
    """Test FastAPI REST endpoints for memory dump, scan, diff, synthesized rules, and purple team."""
    sess_id = f"p24_api_{int(time.time())}"

    # 1. POST /api/v1/purple_team/catalog
    r_cat = client.get("/api/v1/purple_team/catalog")
    assert r_cat.status_code == 200
    assert len(r_cat.json()) >= 11

    # 2. POST /api/v1/purple_team/benchmark
    r_bm = client.post("/api/v1/purple_team/benchmark", json={"session_id": sess_id})
    assert r_bm.status_code == 200
    assert "coverage_percentage" in r_bm.json()

    # 3. POST /api/v1/sessions/{session_id}/memory/dump (synthetic)
    r_dump1 = client.post(
        f"/api/v1/sessions/{sess_id}/memory/dump",
        json={"synthetic": True, "output_filename": "dump_t1.raw"},
    )
    assert r_dump1.status_code == 200
    data1 = r_dump1.json()
    assert data1["dump_filename"] == "dump_t1.raw"
    assert data1["size_bytes"] == 256 * 1024

    # Second dump for diffing
    r_dump2 = client.post(
        f"/api/v1/sessions/{sess_id}/memory/dump",
        json={"synthetic": True, "output_filename": "dump_t2.raw"},
    )
    assert r_dump2.status_code == 200

    # 4. GET /api/v1/sessions/{session_id}/memory/dumps
    r_dumps = client.get(f"/api/v1/sessions/{sess_id}/memory/dumps")
    assert r_dumps.status_code == 200
    assert len(r_dumps.json()) >= 2

    # 5. POST /api/v1/sessions/{session_id}/memory/scan
    r_scan = client.post(
        f"/api/v1/sessions/{sess_id}/memory/scan",
        json={"filename": "dump_t1.raw"},
    )
    assert r_scan.status_code == 200
    scan_json = r_scan.json()
    assert "hidden_processes" in scan_json
    assert "malfind_regions" in scan_json
    assert scan_json["summary"]["threat_verdict"] == "MALICIOUS"

    # 6. POST /api/v1/sessions/{session_id}/memory/diff
    r_diff = client.post(
        f"/api/v1/sessions/{sess_id}/memory/diff",
        json={"dump_t1": "dump_t1.raw", "dump_t2": "dump_t2.raw"},
    )
    assert r_diff.status_code == 200
    assert "verdict_impact" in r_diff.json()

    # 7. GET /api/v1/sessions/{session_id}/rules/synthesized
    r_rules = client.get(f"/api/v1/sessions/{sess_id}/rules/synthesized")
    assert r_rules.status_code == 200
    rules_json = r_rules.json()
    assert len(rules_json["rules"]) >= 3
    assert rules_json["validation_summary"]["validation_pass_rate"] == 100.0

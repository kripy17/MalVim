"""Tests for MalVim Mandiant capa Static Capability Engine & ATT&CK Mapping."""

import json
import time
from pathlib import Path

import pytest

from app.analysis.capa_engine import (
    CAPA_RULES,
    CapabilityMatch,
    CapaAnalysisResult,
    analyze_binary,
)
from app.analysis.reporter import generate_forensic_report, generate_html_report
from app.analysis.static_pipeline import StaticAnalysisResult, analyze_sample
from app.analysis.verdict import VerdictSummary, calculate_verdict


class TestCapaEngineRules:
    """Test individual capability rules and signature matchers."""

    def test_rule_anti_debug_windows(self):
        sample = b"MZ\x90\x00Some code IsDebuggerPresent and CheckRemoteDebuggerPresent in PE"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "check for debugger (Windows)" in cap_names
        assert "T1622" in res.attack_mapping
        match = next(c for c in res.capabilities if c.name == "check for debugger (Windows)")
        assert "isdebuggerpresent" in match.matched_features or "checkremotedebuggerpresent" in match.matched_features

    def test_rule_anti_debug_linux(self):
        sample = b"\x7fELF\x02\x01\x01\x00ptrace(PTRACE_TRACEME) anti debug"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "check for debugger (Linux ptrace)" in cap_names
        assert "T1622" in res.attack_mapping

    def test_rule_sandbox_hypervisor_detection(self):
        sample = b"Check VBoxService.exe or VMware tools or QEMU guest agent"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "check for hypervisor or sandbox indicators" in cap_names
        assert "T1497.001" in res.attack_mapping

    def test_rule_process_hollowing(self):
        sample = (
            b"PE header ... VirtualAllocEx ... WriteProcessMemory ... "
            b"SetThreadContext ... ResumeThread"
        )
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "inject code via process hollowing" in cap_names
        assert "T1055.012" in res.attack_mapping
        match = next(c for c in res.capabilities if c.name == "inject code via process hollowing")
        assert "virtualallocex" in match.matched_features
        assert "writeprocessmemory" in match.matched_features

    def test_rule_remote_thread_injection(self):
        sample = b"OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "inject code via remote thread" in cap_names
        assert "T1055.002" in res.attack_mapping

    def test_rule_reflective_dll_loading(self):
        sample = b"VirtualProtect GetProcAddress LoadLibraryA DllMain"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "execute shellcode or reflective dll" in cap_names
        assert "T1055.001" in res.attack_mapping

    def test_rule_persistence_registry_run(self):
        sample = b"RegSetValueExA Software\\Microsoft\\Windows\\CurrentVersion\\Run mal.exe"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "persist via Run registry keys" in cap_names
        assert "T1547.001" in res.attack_mapping

    def test_rule_credential_access_lsass(self):
        sample = b"MiniDumpWriteDump lsass.exe SeDebugPrivilege"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "access LSASS process memory" in cap_names
        assert "T1003.001" in res.attack_mapping

    def test_rule_credential_access_browsers(self):
        sample = b"SELECT username_value, password_value FROM logins in Login Data"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "steal web browser credentials" in cap_names
        assert "T1555.003" in res.attack_mapping

    def test_rule_defense_evasion_defender_tamper(self):
        sample = b"Set-MpPreference -DisableRealtimeMonitoring 1 -DisableIOAVProtection 1"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "tamper with Windows Defender or Antivirus" in cap_names
        assert "T1562.001" in res.attack_mapping

    def test_rule_shadow_copy_deletion(self):
        sample = b"cmd.exe /c vssadmin.exe delete shadows /all /quiet"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "inhibit system recovery via shadow copy deletion" in cap_names
        assert "T1490" in res.attack_mapping

    def test_rule_ransomware_encrypt(self):
        sample = b"CryptEncrypt CryptGenKey README_DECRYPT.txt YOUR FILES ARE ENCRYPTED"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "encrypt files for impact (Ransomware)" in cap_names
        assert "T1486" in res.attack_mapping

    def test_rule_crypto_miner(self):
        sample = b"stratum+tcp://pool.supportxmr.com:3333 miner hash"
        res = analyze_binary(sample)
        cap_names = [c.name for c in res.capabilities]
        assert "mine cryptocurrency (Stratum protocol)" in cap_names
        assert "T1496" in res.attack_mapping


class TestCapaEnginePerformance:
    """Benchmark capa engine throughput and latency."""

    def test_benchmark_under_50ms_on_large_binary(self):
        # Create a 1MB mock binary with repeated symbols and instructions
        chunk = b"\x90\x55\x89\xe5VirtualAllocEx\x00WriteProcessMemory\x00ResumeThread\x00" * 2000
        assert len(chunk) > 100_000

        t0 = time.perf_counter()
        res = analyze_binary(chunk)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        assert elapsed_ms < 50.0, f"Capa engine took {elapsed_ms:.2f}ms (expected < 50ms)"
        assert res.total_capabilities > 0
        assert "execution" in res.namespaces or any("injection" in c.namespace for c in res.capabilities)


class TestStaticPipelineCapaIntegration:
    """Test capa integration into pre-detonation static pipeline."""

    def test_static_pipeline_attaches_capa_results(self, tmp_path):
        sample_path = tmp_path / "ransomware.exe"
        sample_path.write_bytes(
            b"MZ\x90\x00"
            b"CryptEncrypt CryptGenKey README_DECRYPT.txt "
            b"vssadmin delete shadows /all /quiet "
            b"IsDebuggerPresent"
        )

        static_res = analyze_sample(sample_path)
        assert static_res.capa_results is not None
        assert static_res.capa_results.total_capabilities >= 2

        # Check to_dict serialization
        d = static_res.to_dict()
        assert "capa_results" in d
        assert len(d["capa_results"]["capabilities"]) >= 2
        assert "T1486" in d["capa_results"]["attack_mapping"]

        # Initial risk boosted
        assert static_res.initial_risk == "malicious"


class TestVerdictCapaIntegration:
    """Test capa technique merging and threat scoring in verdict calculation."""

    def test_verdict_merges_capa_attck_and_threat_boost(self):
        # Create static result with hollowing + C2 capability
        sample_bytes = (
            b"VirtualAllocEx WriteProcessMemory SetThreadContext ResumeThread "
            b"gate.php?cmd=upload HTTP/1.1 "
            b"IsDebuggerPresent"
        )
        capa_res = analyze_binary(sample_bytes)
        static_res = StaticAnalysisResult(
            name="dropper.exe",
            size_bytes=len(sample_bytes),
            hashes={"md5": "0" * 32, "sha1": "0" * 40, "sha256": "0" * 64},
            mime_type="application/vnd.microsoft.portable-executable",
            architecture="Windows PE x86_64",
            capa_results=capa_res,
        )

        verdict = calculate_verdict(events=[], network_sinks=[], static_result=static_res)

        # Verdict should be boosted by injection + C2 + anti-analysis
        assert verdict.verdict == "MALICIOUS"
        assert verdict.score >= 50
        assert verdict.capa is not None
        assert verdict.capa["total_capabilities"] >= 2

        # Check mitreTechniques has is_capa = True
        hollowing_tech = next((t for t in verdict.mitreTechniques if t["id"] == "T1055.012"), None)
        assert hollowing_tech is not None
        assert hollowing_tech["is_capa"] is True
        assert "capa" in hollowing_tech["sources"]

        # Check detectedSignatures has capa signatures
        assert any(sig.startswith("capa: ") for sig in verdict.detectedSignatures)


class TestReporterCapaIntegration:
    """Test standalone report serialization and HTML rendering of capa inventory."""

    def test_report_includes_capa_inventory_table(self, tmp_path):
        sample_bytes = b"VirtualAllocEx WriteProcessMemory SetThreadContext ResumeThread"
        capa_res = analyze_binary(sample_bytes)
        static_res = StaticAnalysisResult(
            name="hollow.bin",
            size_bytes=len(sample_bytes),
            hashes={"md5": "1" * 32, "sha1": "1" * 40, "sha256": "1" * 64},
            mime_type="application/octet-stream",
            architecture="Unknown",
            capa_results=capa_res,
        )

        report_data, html_content = generate_forensic_report(
            session_id="test-capa-session",
            events=[],
            network_sinks=[],
            static_result=static_res,
            output_dir=tmp_path,
        )

        # JSON data check
        assert "capa" in report_data
        assert report_data["capa"]["total_capabilities"] >= 1
        assert (tmp_path / "report.json").exists()

        # HTML report check
        assert (tmp_path / "report.html").exists()
        assert "Mandiant capa Static Capability Inventory" in html_content
        assert "inject code via process hollowing" in html_content
        assert "T1055.012" in html_content

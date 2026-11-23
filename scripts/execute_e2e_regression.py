#!/usr/bin/env python3
"""OpenWare Master End-to-End Automated Regression Test Suite.

Executes sequential verification of all core OpenWare forensic subsystems:
1. System & Doctor Diagnostics
2. Live Hypervisor Detonation & Telemetry Streaming
3. Threat Vault Persistence & Session Rehydration
4. Differential Detonation Matrix & Evasion Analysis
5. Multi-Standard Forensic Exports (PDF, HTML, STIX, PCAP, .openware)
6. Retroactive Rule Hunting (Sigma YAML & YARA)
7. Volatility 3 Memory Forensics & malfind Inspection
8. Scaled Cluster Multi-Lane Queue & VM Pools
9. Standalone Python Client SDK (openware_sdk)
10. Model Context Protocol (MCP) Server Tool Execution
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "backend"))

import httpx

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("openware.e2e")

BASE_URL = os.environ.get("OPENWARE_URL", "http://127.0.0.1:8000")


class E2ERegressionRunner:
    """Master test runner for OpenWare end-to-end regression."""

    def __init__(self, base_url: str = BASE_URL):
        self.base_url = base_url.rstrip("/")
        self.server_proc: subprocess.Popen | None = None
        self.session_id: str | None = None
        self.results: dict[str, bool] = {}

    def start_server_if_needed(self) -> None:
        """Check if server is running, or spawn standalone instance."""
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.get(f"{self.base_url}/health")
                if resp.status_code == 200:
                    logger.info("✓ Connected to active OpenWare instance at %s", self.base_url)
                    return
        except Exception:
            pass

        logger.info("No active server at %s. Spawning standalone backend gateway...", self.base_url)
        env = os.environ.copy()
        env["PYTHONPATH"] = f"{PROJECT_ROOT}:{PROJECT_ROOT}/backend:{env.get('PYTHONPATH', '')}"

        python_bin = sys.executable
        venv_py = PROJECT_ROOT / ".venv" / "bin" / "python"
        if venv_py.exists():
            python_bin = str(venv_py)

        self.server_proc = subprocess.Popen(
            [python_bin, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000"],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        for _ in range(40):
            time.sleep(0.5)
            try:
                with httpx.Client(timeout=2.0) as client:
                    resp = client.get(f"{self.base_url}/health")
                    if resp.status_code == 200:
                        logger.info("✓ Standalone OpenWare backend gateway is healthy on :8000")
                        return
            except Exception:
                continue

        raise RuntimeError("Failed to spawn or connect to OpenWare backend gateway on :8000")

    def stop_server_if_spawned(self) -> None:
        """Terminate backend server if launched by this script."""
        if self.server_proc and self.server_proc.poll() is None:
            logger.info("Stopping spawned backend gateway process (PID %d)...", self.server_proc.pid)
            self.server_proc.terminate()
            try:
                self.server_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.server_proc.kill()
                self.server_proc.wait(timeout=2.0)
            logger.info("✓ Gateway stopped cleanly.")

    def run_all(self) -> bool:
        """Execute all 10 regression stages sequentially."""
        logger.info("==================================================================")
        logger.info("       OPENWARE MASTER E2E REGRESSION HARNESS (v1.0.0)")
        logger.info("==================================================================")
        self.start_server_if_needed()

        stages = [
            ("Stage 1: System & Doctor Diagnostics", self.stage1_system_and_doctor),
            ("Stage 2: Live Detonation & Telemetry", self.stage2_live_detonation),
            ("Stage 3: Threat Vault & Session Rehydration", self.stage3_threat_vault),
            ("Stage 4: Differential Detonation Matrix", self.stage4_differential_matrix),
            ("Stage 5: Multi-Standard Forensic Exports", self.stage5_forensic_exports),
            ("Stage 6: Retroactive Rule Hunting", self.stage6_retro_hunt),
            ("Stage 7: Volatility 3 Memory Forensics", self.stage7_memory_forensics),
            ("Stage 8: Scaled Cluster Multi-Lane Queue", self.stage8_cluster_queue),
            ("Stage 9: Standalone Python SDK Integration", self.stage9_python_sdk),
            ("Stage 10: Model Context Protocol (MCP) Server", self.stage10_mcp_server),
        ]

        all_passed = True
        try:
            for name, method in stages:
                logger.info("\n>>> Running %s...", name)
                t0 = time.time()
                try:
                    passed = method()
                    dur = round((time.time() - t0) * 1000, 1)
                    if passed:
                        logger.info("✓ %s PASSED (%sms)", name, dur)
                        self.results[name] = True
                    else:
                        logger.error("✗ %s FAILED (%sms)", name, dur)
                        self.results[name] = False
                        all_passed = False
                except Exception as exc:
                    dur = round((time.time() - t0) * 1000, 1)
                    logger.exception("✗ %s EXCEPTION (%sms): %s", name, dur, exc)
                    self.results[name] = False
                    all_passed = False
        finally:
            self.stop_server_if_spawned()

        logger.info("\n==================================================================")
        logger.info("       E2E REGRESSION SUMMARY RESULTS")
        logger.info("==================================================================")
        for stage, status in self.results.items():
            mark = "✓ PASS" if status else "✗ FAIL"
            logger.info("  [%s] %s", mark, stage)

        logger.info("==================================================================")
        if all_passed:
            logger.info("🎉 ALL 10 E2E REGRESSION STAGES COMPLETED WITH 100%% SUCCESS!")
        else:
            logger.error("⚠️ SOME E2E REGRESSION STAGES FAILED. SEE LOGS ABOVE.")
        return all_passed

    # --------------------------------------------------------------------------
    # Stage 1: System & Doctor Diagnostics
    # --------------------------------------------------------------------------
    def stage1_system_and_doctor(self) -> bool:
        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            # Check /health
            h_resp = client.get("/health")
            if h_resp.status_code != 200 or h_resp.json().get("status") != "ok":
                logger.error("Health check failed: %s %s", h_resp.status_code, h_resp.text)
                return False

            # Check /api/v1/system/doctor
            d_resp = client.get("/api/v1/system/doctor")
            if d_resp.status_code != 200:
                logger.error("Doctor endpoint failed: %s %s", d_resp.status_code, d_resp.text)
                return False

            doc = d_resp.json()
            logger.info("  Doctor Status: %s (Total checks: %d)", doc.get("status"), len(doc.get("checks", [])))
            assert "checks" in doc
            return True

    # --------------------------------------------------------------------------
    # Stage 2: Live Detonation & Telemetry
    # --------------------------------------------------------------------------
    def stage2_live_detonation(self) -> bool:
        sample_path = PROJECT_ROOT / "samples" / "crypto_miner_sim.sh"
        if not sample_path.exists():
            # Fallback to creating a test script
            sample_content = b"#!/bin/sh\n# Simulation sample\necho 'Mining payload active'\n"
            sample_name = "test_miner.sh"
        else:
            sample_content = sample_path.read_bytes()
            sample_name = sample_path.name

        with httpx.Client(base_url=self.base_url, timeout=30.0) as client:
            files = {"file": (sample_name, sample_content, "application/octet-stream")}
            data = {
                "os_profile": "linux_alpine",
                "timeout_sec": "20",
                "enable_network": "true",
                "ram_mb": "2048",
                "smp_cores": "2",
            }
            resp = client.post("/api/v1/sessions/detonate", files=files, data=data)
            if resp.status_code != 201:
                logger.error("Detonation submission failed: %s %s", resp.status_code, resp.text)
                return False

            body = resp.json()
            self.session_id = body["session_id"]
            logger.info("  Detonation active: session_id=%s", self.session_id)

            # Wait briefly for execution and stream events
            time.sleep(2.0)
            events_resp = client.get(f"/api/v1/sessions/{self.session_id}/timeline")
            events_count = len(events_resp.json()) if events_resp.status_code == 200 else 0
            logger.info("  Events recorded: %d", events_count)

            # Check network sinks
            sinks_resp = client.get(f"/api/v1/sessions/{self.session_id}/network/sinks")
            sinks_count = len(sinks_resp.json()) if sinks_resp.status_code == 200 else 0
            logger.info("  Network sinks captured: %d", sinks_count)

            # Check verdict
            v_resp = client.get(f"/api/v1/sessions/{self.session_id}/verdict")
            if v_resp.status_code == 200:
                v_data = v_resp.json()
                score = v_data.get("score", 0)
                verdict = v_data.get("verdict", "")
                logger.info("  Live Verdict: %s (Score: %d)", verdict, score)
                # Ensure valid verdict calculation
                assert score >= 0

            # Terminate and archive
            t_resp = client.post(f"/api/v1/sessions/{self.session_id}/terminate")
            logger.info("  Session terminated: code=%s", t_resp.status_code)
            return True

    # --------------------------------------------------------------------------
    # Stage 3: Threat Vault & Session Rehydration
    # --------------------------------------------------------------------------
    def stage3_threat_vault(self) -> bool:
        if not self.session_id:
            logger.error("No active session_id from Stage 2")
            return False

        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            v_resp = client.get(f"/api/v1/vault/{self.session_id}")
            if v_resp.status_code != 200:
                # Vault archival might be slightly asynchronous, retry a few times
                for _ in range(5):
                    time.sleep(1.0)
                    v_resp = client.get(f"/api/v1/vault/{self.session_id}")
                    if v_resp.status_code == 200:
                        break

            if v_resp.status_code != 200:
                logger.error("Session %s not found in vault: %s", self.session_id, v_resp.text)
                return False

            vault_item = v_resp.json()
            logger.info("  Rehydrated session from vault: sample=%s, os=%s, score=%s",
                        vault_item.get("sample_name"), vault_item.get("os_profile"), vault_item.get("threat_score"))

            # Verify vault stats
            stats_resp = client.get("/api/v1/vault/stats")
            assert stats_resp.status_code == 200
            stats = stats_resp.json()
            logger.info("  Vault stats: total_sessions=%d, malicious=%d",
                        stats.get("total_sessions", 0), stats.get("malicious_sessions", 0))
            return True

    # --------------------------------------------------------------------------
    # Stage 4: Differential Detonation Matrix
    # --------------------------------------------------------------------------
    def stage4_differential_matrix(self) -> bool:
        if not self.session_id:
            return False

        with httpx.Client(base_url=self.base_url, timeout=15.0) as client:
            # Run differential comparison of session against itself or baseline
            req_body = {
                "session_a_id": self.session_id,
                "session_b_id": self.session_id,
            }
            diff_resp = client.post("/api/v1/analysis/differential", json=req_body)
            if diff_resp.status_code != 200:
                logger.error("Differential comparison failed: %s %s", diff_resp.status_code, diff_resp.text)
                return False

            diff_data = diff_resp.json()
            logger.info("  Differential comparison successful: process_diff=%d, network_diff=%d",
                        len(diff_data.get("process_diff", [])), len(diff_data.get("network_diff", [])))
            assert "process_diff" in diff_data
            return True

    # --------------------------------------------------------------------------
    # Stage 5: Multi-Standard Forensic Exports
    # --------------------------------------------------------------------------
    def stage5_forensic_exports(self) -> bool:
        if not self.session_id:
            return False

        with httpx.Client(base_url=self.base_url, timeout=15.0) as client:
            # 1. HTML Report
            html_resp = client.get(f"/api/v1/sessions/{self.session_id}/report.html")
            assert html_resp.status_code == 200
            assert "<!DOCTYPE html>" in html_resp.text or "<html>" in html_resp.text
            logger.info("  ✓ Standalone HTML Report verified (%d bytes)", len(html_resp.content))

            # 2. PDF Dossier
            pdf_resp = client.get(f"/api/v1/sessions/{self.session_id}/report.pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.content.startswith(b"%PDF")
            logger.info("  ✓ Executive PDF Dossier verified (%d bytes)", len(pdf_resp.content))

            # 3. STIX 2.1 JSON
            stix_resp = client.get(f"/api/v1/sessions/{self.session_id}/export/stix")
            assert stix_resp.status_code == 200
            stix_json = stix_resp.json()
            assert stix_json.get("type") == "bundle"
            logger.info("  ✓ STIX 2.1 Bundle verified (objects: %d)", len(stix_json.get("objects", [])))

            # 4. Raw PCAP
            pcap_resp = client.get(f"/api/v1/sessions/{self.session_id}/pcap")
            assert pcap_resp.status_code in (200, 404)  # 200 if PCAP captured, 404 if disabled
            logger.info("  ✓ Raw PCAP endpoint responsive (status: %d)", pcap_resp.status_code)

            # 5. Signed Case Bundle (.openware)
            bundle_resp = client.get(f"/api/v1/sessions/{self.session_id}/export/bundle")
            assert bundle_resp.status_code == 200
            assert len(bundle_resp.content) > 100
            logger.info("  ✓ Signed .openware Case Bundle verified (%d bytes)", len(bundle_resp.content))
            return True

    # --------------------------------------------------------------------------
    # Stage 6: Retroactive Rule Hunting
    # --------------------------------------------------------------------------
    def stage6_retro_hunt(self) -> bool:
        with httpx.Client(base_url=self.base_url, timeout=15.0) as client:
            # 1. Test Sigma Rule
            sigma_rule = """
title: Suspicious Process Staging in Tmp
status: test
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains:
            - 'sh'
            - 'miner'
            - 'python'
    condition: selection
"""
            sigma_resp = client.post("/api/v1/vault/retro_hunt", json={
                "rule_type": "sigma",
                "rule_content": sigma_rule,
                "max_sessions": 25,
            })
            if sigma_resp.status_code != 200:
                logger.error("Sigma retro-hunt failed: %s %s", sigma_resp.status_code, sigma_resp.text)
                return False

            s_res = sigma_resp.json()
            logger.info("  ✓ Sigma Hunt executed: total_scanned=%d, matched=%d",
                        s_res.get("total_scanned", 0), s_res.get("match_count", 0))

            # 2. Test YARA Rule
            yara_rule = """
rule TestMinerString {
    strings:
        $s1 = "echo" ascii wide nocase
        $s2 = "payload" ascii wide nocase
    condition:
        any of them
}
"""
            yara_resp = client.post("/api/v1/vault/retro_hunt", json={
                "rule_type": "yara",
                "rule_content": yara_rule,
                "max_sessions": 25,
            })
            if yara_resp.status_code != 200:
                logger.error("YARA retro-hunt failed: %s %s", yara_resp.status_code, yara_resp.text)
                return False

            y_res = yara_resp.json()
            logger.info("  ✓ YARA Hunt executed: total_scanned=%d, matched=%d",
                        y_res.get("total_scanned", 0), y_res.get("match_count", 0))
            return True

    # --------------------------------------------------------------------------
    # Stage 7: Volatility 3 Memory Forensics
    # --------------------------------------------------------------------------
    def stage7_memory_forensics(self) -> bool:
        if not self.session_id:
            return False

        with httpx.Client(base_url=self.base_url, timeout=20.0) as client:
            # 1. Generate memory dump
            dump_resp = client.post(f"/api/v1/sessions/{self.session_id}/memory/dump")
            assert dump_resp.status_code in (200, 201)
            dump_info = dump_resp.json()
            dump_filename = dump_info.get("filename", "")
            logger.info("  ✓ Physical RAM dump generated: %s (%s bytes)",
                        dump_filename, dump_info.get("size_bytes", 0))

            # 2. Scan memory dump
            scan_resp = client.post(f"/api/v1/sessions/{self.session_id}/memory/scan", json={
                "filename": dump_filename,
            })
            if scan_resp.status_code != 200:
                logger.error("Memory scan failed: %s %s", scan_resp.status_code, scan_resp.text)
                return False

            scan_data = scan_resp.json()
            logger.info("  ✓ Memory Scan complete: malfind_regions=%d, dkom_processes=%d, sockets=%d",
                        len(scan_data.get("malfind_regions", [])),
                        len(scan_data.get("dkom_hidden_processes", [])),
                        len(scan_data.get("network_sockets", [])))
            assert "malfind_regions" in scan_data
            return True

    # --------------------------------------------------------------------------
    # Stage 8: Scaled Cluster Multi-Lane Queue
    # --------------------------------------------------------------------------
    def stage8_cluster_queue(self) -> bool:
        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            # Submit task to high lane
            task_payload = {
                "sample_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "filename": "e2e_cluster_sample.elf",
                "os_profile": "linux_alpine",
                "priority": "high",
                "timeout_sec": 30,
            }
            resp = client.post("/api/v1/cluster/tasks", json=task_payload)
            if resp.status_code not in (200, 201):
                logger.error("Cluster task submission failed: %s %s", resp.status_code, resp.text)
                return False

            task_data = resp.json()
            task_id = task_data.get("task_id")
            logger.info("  ✓ Task enqueued into HIGH priority lane: %s", task_id)

            # Query cluster status
            status_resp = client.get("/api/v1/cluster/status")
            assert status_resp.status_code == 200
            st = status_resp.json()
            logger.info("  ✓ Cluster status verified: high_lane_depth=%d, normal_depth=%d, warm_vms=%d",
                        st.get("queue", {}).get("high_lane_depth", 0),
                        st.get("queue", {}).get("normal_lane_depth", 0),
                        st.get("vm_pool", {}).get("total_warm", 0))

            # Query tasks
            tasks_resp = client.get("/api/v1/cluster/tasks?limit=10")
            assert tasks_resp.status_code == 200
            assert any(t.get("task_id") == task_id for t in tasks_resp.json())
            return True

    # --------------------------------------------------------------------------
    # Stage 9: Standalone Python SDK Integration
    # --------------------------------------------------------------------------
    def stage9_python_sdk(self) -> bool:
        from openware_sdk.client import OpenWareClient

        client = OpenWareClient(base_url=self.base_url, timeout_sec=10.0)
        status = client.get_cluster_status()
        assert status is not None
        assert hasattr(status, "queue_depth") or "queue" in str(status)
        logger.info("  ✓ SDK get_cluster_status: %s", status)

        tasks = client.list_tasks(limit=5)
        logger.info("  ✓ SDK list_tasks: returned %d tasks", len(tasks))

        vault_results = client.search_vault(query="miner")
        logger.info("  ✓ SDK search_vault: returned %d results", len(vault_results))
        return True

    # --------------------------------------------------------------------------
    # Stage 10: Model Context Protocol (MCP) Server
    # --------------------------------------------------------------------------
    def stage10_mcp_server(self) -> bool:
        from backend.app.mcp.server import create_mcp_server, server
        srv = server or create_mcp_server()

        async def run_mcp():
            tools = await srv.list_tools()
            tool_names = [t.name for t in tools]
            logger.info("  ✓ MCP registered tools: %s", tool_names)
            assert "openware_get_cluster_status" in tool_names

            # Call openware_get_cluster_status
            res = await srv.call_tool("openware_get_cluster_status", {})
            assert res is not None
            text = res.content[0].text if hasattr(res, "content") and res.content else str(res)
            logger.info("  ✓ MCP tool call openware_get_cluster_status succeeded: %s...", text[:80].replace('\n', ' '))
            return True

        return asyncio.run(run_mcp())


def main():
    parser = argparse.ArgumentParser(description="OpenWare Master E2E Automated Regression Harness")
    parser.add_argument("--url", default=BASE_URL, help=f"Backend base URL (default: {BASE_URL})")
    args = parser.parse_args()

    runner = E2ERegressionRunner(base_url=args.url)
    success = runner.run_all()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()

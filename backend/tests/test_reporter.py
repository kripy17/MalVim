"""Unit Tests for MalVim Forensic Report Generator."""

import json
import tempfile
from pathlib import Path

import pytest
from app.analysis.reporter import generate_forensic_report, generate_html_report
from app.analysis.static_pipeline import StaticAnalysisResult
from app.telemetry.models import ActorInfo, GuestEvent, NetworkSinkEntry


def test_generate_json_and_html_reports():
    """Verify JSON and standalone HTML reports are correctly structured and persisted."""
    events = [
        GuestEvent(
            session_id="sess_rep_test",
            relative_sec=1.2,
            category="process",
            action="execve",
            actor=ActorInfo(pid=100, exe="/tmp/miner", cmdline="./miner --pool evil.org"),
            severity="malicious",
            tags=["T1059.004"],
        )
    ]
    sinks = [
        NetworkSinkEntry(
            id="sink_1",
            timestamp="2026-11-02T12:00:00Z",
            relative_sec=1.5,
            type="dns",
            request="A evil.org",
            response="192.168.100.2",
            pid=100,
            bytes=48,
            status="sinked",
        )
    ]
    static_res = StaticAnalysisResult(
        name="miner",
        size_bytes=4096,
        hashes={"md5": "111", "sha1": "222", "sha256": "333"},
        mime_type="application/x-executable",
        architecture="ELF 64-bit",
        initial_risk="suspicious",
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        out_dir = Path(tmpdir)
        report_data, html_content = generate_forensic_report(
            session_id="sess_rep_test",
            events=events,
            network_sinks=sinks,
            static_result=static_res,
            duration_sec=90,
            output_dir=out_dir,
        )

        # 1. Verify JSON report data structure
        assert report_data["session_id"] == "sess_rep_test"
        assert report_data["duration_sec"] == 90
        assert "verdict" in report_data
        assert len(report_data["process_tree"]) == 1
        assert len(report_data["network_sinks"]) == 1
        assert report_data["sample"]["hashes"]["sha256"] == "333"

        # Verify files on disk
        json_file = out_dir / "report.json"
        html_file = out_dir / "report.html"
        assert json_file.exists()
        assert html_file.exists()

        # Check JSON file content parses
        parsed_json = json.loads(json_file.read_text(encoding="utf-8"))
        assert parsed_json["session_id"] == "sess_rep_test"

        # 2. Verify HTML report contents
        assert "<!DOCTYPE html>" in html_content
        assert "MalVim Analysis Report" in html_content
        assert "sess_rep_test" in html_content
        assert "Target Sample Metadata" in html_content
        assert "MITRE ATT&CK Matrix Findings" in html_content
        assert "Process Causality Tree (DAG)" in html_content
        assert "Network Interceptions & Sinks" in html_content
        assert "evil.org" in html_content
        assert "var(--bg-primary)" in html_content  # Verifies zero-CDN dark tokens

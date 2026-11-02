"""Unit Tests for MalVim Headless CLI Detonator."""

import argparse
import asyncio
import io
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from app.cli import build_parser, cmd_info, run_detonate
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry


def test_cli_parser_detonate_flags():
    """Verify CLI parser handles detonate options and default values."""
    parser = build_parser()
    args = parser.parse_args([
        "detonate",
        "/tmp/test_sample.sh",
        "--os", "linux_alpine",
        "--timeout", "45",
        "--report", "/tmp/report.html",
        "--pcap", "/tmp/traffic.pcap",
        "--stix", "/tmp/iocs.json",
        "--json", "/tmp/report.json",
        "--no-network",
    ])

    assert args.command == "detonate"
    assert args.target == "/tmp/test_sample.sh"
    assert args.os == "linux_alpine"
    assert args.timeout == 45
    assert args.report == "/tmp/report.html"
    assert args.pcap == "/tmp/traffic.pcap"
    assert args.stix == "/tmp/iocs.json"
    assert args.json == "/tmp/report.json"
    assert args.no_network is True


def test_cli_parser_info_flags():
    """Verify CLI parser handles info command."""
    parser = build_parser()
    args = parser.parse_args(["info", "http://evil-phish.xyz/login"])
    assert args.command == "info"
    assert args.target == "http://evil-phish.xyz/login"


def test_cli_info_file_execution(capsys):
    """Verify cmd_info executes static analysis and prints clean formatted metadata."""
    with tempfile.NamedTemporaryFile("w+", suffix=".sh") as tmp:
        tmp.write("#!/bin/sh\necho test\n")
        tmp.flush()

        parser = build_parser()
        args = parser.parse_args(["info", tmp.name])
        code = cmd_info(args)
        assert code == 0

        captured = capsys.readouterr()
        assert "STATIC ANALYSIS FINDINGS" in captured.out
        assert "SHA-256" in captured.out


def test_cli_info_url_execution(capsys):
    """Verify cmd_info executes phishing heuristics on target URL."""
    parser = build_parser()
    args = parser.parse_args(["info", "http://suspicious-login.portal/auth"])
    code = cmd_info(args)
    assert code == 0

    captured = capsys.readouterr()
    assert "Analyzing target URL" in captured.out
    assert "HTTP" in captured.out


@pytest.mark.asyncio
async def test_cli_detonate_headless_mock_lifecycle():
    """Verify run_detonate executes headless session, streams events, and writes artifacts."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        sample_file = tmp_path / "test_malware.sh"
        sample_file.write_text("#!/bin/sh\ncurl http://evil-c2.net/gate.php\n", encoding="utf-8")

        base_img = tmp_path / "base_linux.qcow2"
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", str(base_img), "10M"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        report_out = tmp_path / "out_report.html"
        pcap_out = tmp_path / "out_traffic.pcap"
        stix_out = tmp_path / "out_stix.json"
        json_out = tmp_path / "out_report.json"

        parser = build_parser()
        args = parser.parse_args([
            "detonate",
            str(sample_file),
            "--os", "linux_alpine",
            "--timeout", "2",
            "--report", str(report_out),
            "--pcap", str(pcap_out),
            "--stix", str(stix_out),
            "--json", str(json_out),
            "--sessions-dir", str(tmp_path / "sessions"),
        ])

        # Mock spawn to push an event and mark session interacting
        async def mock_spawn(self_session):
            self_session.status.state = SessionState.INTERACTING
            pcap_file = self_session.pcap_path
            pcap_file.parent.mkdir(parents=True, exist_ok=True)
            pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00")

            # Push a guest event
            ev = GuestEvent(
                session_id=self_session.session_id,
                timestamp_ns=1,
                relative_sec=0.5,
                category="process",
                action="execve",
                actor=ActorInfo(pid=100, exe="/bin/sh", cmdline="/bin/sh test_malware.sh"),
                target=EventTarget(type="process", path="/bin/sh"),
            )
            self_session.events_queue.put_nowait(ev)

            # Record a network sink with IDS alert
            sink = NetworkSinkEntry(
                id="sink_cli_1",
                timestamp="12:00:00",
                relative_sec=1.0,
                type="http",
                request="POST /gate.php HTTP/1.1",
                response="HTTP/1.1 200 OK",
                status="sinked",
            )
            self_session.record_network_sink(sink)

        with (
            patch.dict("app.hypervisor.session_manager.OS_BASE_IMAGES", {OSProfile.LINUX_ALPINE: base_img}),
            patch.object(HypervisorSession, "spawn", side_effect=mock_spawn, autospec=True),
        ):
            code = await run_detonate(args)

            # Assert exit code 1 because /gate.php triggers malicious IDS alert
            assert code == 1

            # Assert all output artifacts exist
            assert report_out.exists()
            assert "MalVim Analysis Report" in report_out.read_text(encoding="utf-8")

            assert pcap_out.exists()
            assert pcap_out.stat().st_size >= 24

            assert stix_out.exists()
            stix_data = json.loads(stix_out.read_text(encoding="utf-8"))
            assert stix_data.get("type") == "bundle"

            assert json_out.exists()
            json_data = json.loads(json_out.read_text(encoding="utf-8"))
            assert json_data.get("verdict", {}).get("verdict") in ("MALICIOUS", "SUSPICIOUS")

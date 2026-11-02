"""Unit Tests for MalVim Reports, Verdict, and Process Tree Endpoints."""

import asyncio
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.hypervisor.models import SessionConfig
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from app.telemetry.models import ActorInfo, GuestEvent, NetworkSinkEntry
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def temp_reports_env():
    """Create temporary environment with dummy base image and session manager."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_reports_"))
    base_img = tmpdir / "base_linux.qcow2"

    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(base_img), "50M"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enforce_base_image_readonly(base_img)

    manager = SessionManager(sessions_dir=tmpdir / "sessions")
    set_manager(manager)

    yield tmpdir, base_img, manager
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_session_verdict_and_process_tree_endpoints(temp_reports_env):
    """Verify GET /verdict, /process-tree, /report, and /report.html endpoints."""
    tmpdir, base_img, manager = temp_reports_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        session_id = "sess_api_reports_test"
        cfg = SessionConfig(
            session_id=session_id,
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            enable_network=True,
        )
        session = await manager.create_session(cfg)
        await session.initialize()

        # Seed telemetry events into session
        ev1 = GuestEvent(
            session_id=session_id,
            relative_sec=0.8,
            category="process",
            action="execve",
            actor=ActorInfo(pid=100, exe="/bin/sh", cmdline="/bin/sh -c payload"),
            severity="info",
        )
        ev2 = GuestEvent(
            session_id=session_id,
            relative_sec=1.5,
            category="process",
            action="fork",
            actor=ActorInfo(pid=200, ppid=100, exe="/tmp/payload"),
            tags=["T1059.004"],
            severity="suspicious",
        )
        session.events_history.extend([ev1, ev2])

        sink = NetworkSinkEntry(
            id="sink_test",
            timestamp="2026-11-02T12:00:00Z",
            relative_sec=2.0,
            type="dns",
            request="A c2.domain.org",
            response="192.168.100.2",
            pid=200,
            bytes=60,
            status="sinked",
        )
        session.network_sinks.append(sink)

        # 1. GET /verdict
        resp_v = await client.get(f"/api/v1/sessions/{session_id}/verdict")
        assert resp_v.status_code == 200
        verdict_data = resp_v.json()
        assert "verdict" in verdict_data
        assert "score" in verdict_data
        assert "mitreTechniques" in verdict_data

        # 2. GET /process-tree
        resp_pt = await client.get(f"/api/v1/sessions/{session_id}/process-tree")
        assert resp_pt.status_code == 200
        pt_data = resp_pt.json()
        assert len(pt_data) == 1
        assert pt_data[0]["pid"] == 100
        assert len(pt_data[0]["children"]) == 1
        assert pt_data[0]["children"][0]["pid"] == 200

        # 3. GET /report (JSON)
        resp_rep = await client.get(f"/api/v1/sessions/{session_id}/report")
        assert resp_rep.status_code == 200
        rep_data = resp_rep.json()
        assert rep_data["session_id"] == session_id
        assert len(rep_data["process_tree"]) == 1
        assert len(rep_data["network_sinks"]) == 1

        # 4. GET /report.html
        resp_html = await client.get(f"/api/v1/sessions/{session_id}/report.html")
        assert resp_html.status_code == 200
        assert "text/html" in resp_html.headers.get("content-type", "")
        assert "<!DOCTYPE html>" in resp_html.text
        assert session_id in resp_html.text
        assert "MalVim Analysis Report" in resp_html.text

        # 5. GET /report.html?download=true
        resp_html_dl = await client.get(f"/api/v1/sessions/{session_id}/report.html?download=true")
        assert resp_html_dl.status_code == 200
        assert "attachment" in resp_html_dl.headers.get("content-disposition", "")
        assert f"malvim_report_{session_id}.html" in resp_html_dl.headers.get("content-disposition", "")

        # 6. GET /report.json attachment endpoint
        resp_rep_json = await client.get(f"/api/v1/sessions/{session_id}/report.json")
        assert resp_rep_json.status_code == 200
        assert "application/json" in resp_rep_json.headers.get("content-type", "")
        assert f"malvim_report_{session_id}.json" in resp_rep_json.headers.get("content-disposition", "")

        # 7. GET /capture.pcap alias endpoint
        from app.network.pcap_parser import create_synthetic_pcap_bytes
        session.pcap_path.write_bytes(create_synthetic_pcap_bytes([]))
        resp_pcap = await client.get(f"/api/v1/sessions/{session_id}/capture.pcap")
        assert resp_pcap.status_code == 200
        assert "application/vnd.tcpdump.pcap" in resp_pcap.headers.get("content-type", "")

        # 8. DELETE /api/v1/sessions/{session_id} termination alias
        resp_del = await client.delete(f"/api/v1/sessions/{session_id}")
        assert resp_del.status_code == 200
        del_data = resp_del.json()
        assert del_data["status"] == "terminated"

        # Cleanup
        await session.terminate()

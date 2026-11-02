"""End-to-End Integration Test for MalVim Complete Analysis Workbench Pipeline."""

import asyncio
import io
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.hypervisor.models import SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry
from httpx import ASGITransport, AsyncClient

SAMPLE_CODE = b"#!/bin/bash\n# MalVim Test Dropper\nchmod +x /tmp/payload\n./tmp/payload\n"


@pytest.fixture
def temp_e2e_env():
    """Create isolated test environment with temporary directory and mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_e2e_"))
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
async def test_full_analysis_workbench_pipeline_e2e(temp_e2e_env):
    """Verify entire workflow from sample upload to live DAG, network interception, and report."""
    tmpdir, base_img, manager = temp_e2e_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Step 1: Detonate sample via API
        files = {
            "file": ("dropper.sh", io.BytesIO(SAMPLE_CODE), "text/x-shellscript")
        }
        data = {"timeout_sec": "90", "enable_network": "true"}

        resp_det = await client.post("/api/v1/sessions/detonate", files=files, data=data)
        assert resp_det.status_code == 201
        det_data = resp_det.json()
        session_id = det_data["session_id"]
        assert det_data["sample_metadata"]["name"] == "dropper.sh"

        session = manager.get_session(session_id)
        assert session is not None

        # Step 2: Inject runtime telemetry events into session
        ev_parent = GuestEvent(
            session_id=session_id,
            relative_sec=1.0,
            category="process",
            action="execve",
            actor=ActorInfo(pid=501, ppid=1, exe="/bin/bash", cmdline="/bin/bash dropper.sh"),
            tags=["T1059.004"],
            severity="info",
        )
        ev_child = GuestEvent(
            session_id=session_id,
            relative_sec=2.2,
            category="process",
            action="fork",
            actor=ActorInfo(pid=502, ppid=501, exe="/tmp/payload", cmdline="./payload --c2 evil.io"),
            tags=["T1059", "defense-evasion"],
            severity="suspicious",
        )
        ev_file = GuestEvent(
            session_id=session_id,
            relative_sec=2.5,
            category="file",
            action="chmod",
            actor=ActorInfo(pid=501, exe="/bin/chmod"),
            tags=["T1222.002"],
            severity="suspicious",
        )
        session.events_history.extend([ev_parent, ev_child, ev_file])

        # Step 3: Inject network sink entry
        sink = NetworkSinkEntry(
            id="sink_e2e_1",
            timestamp="2026-11-02T12:00:00Z",
            relative_sec=3.0,
            type="dns",
            request="A evil.io",
            response="192.168.100.2",
            pid=502,
            bytes=54,
            status="sinked",
        )
        session.network_sinks.append(sink)

        # Step 4: Verify Process Tree API
        resp_tree = await client.get(f"/api/v1/sessions/{session_id}/process-tree")
        assert resp_tree.status_code == 200
        tree = resp_tree.json()
        assert len(tree) == 1
        assert tree[0]["pid"] == 501
        assert len(tree[0]["children"]) == 1
        assert tree[0]["children"][0]["pid"] == 502

        # Step 5: Verify Verdict API
        resp_verd = await client.get(f"/api/v1/sessions/{session_id}/verdict")
        assert resp_verd.status_code == 200
        verd_data = resp_verd.json()
        assert verd_data["verdict"] in ("SUSPICIOUS", "MALICIOUS")
        assert verd_data["score"] >= 21
        assert len(verd_data["mitreTechniques"]) >= 1

        # Step 6: Verify Network Sinks API
        resp_net = await client.get(f"/api/v1/sessions/{session_id}/network")
        assert resp_net.status_code == 200
        net_data = resp_net.json()
        assert len(net_data) == 1
        assert net_data[0]["request"] == "A evil.io"

        # Step 7: Terminate session
        resp_term = await client.post(f"/api/v1/sessions/{session_id}/terminate")
        assert resp_term.status_code == 200

        # Step 8: Verify Final Report JSON and HTML endpoints
        resp_rep_json = await client.get(f"/api/v1/sessions/{session_id}/report")
        assert resp_rep_json.status_code == 200
        rep_json = resp_rep_json.json()
        assert rep_json["session_id"] == session_id
        assert len(rep_json["process_tree"]) == 1
        assert len(rep_json["network_sinks"]) == 1

        resp_rep_html = await client.get(f"/api/v1/sessions/{session_id}/report.html")
        assert resp_rep_html.status_code == 200
        assert "text/html" in resp_rep_html.headers.get("content-type", "")
        assert "MalVim Analysis Report" in resp_rep_html.text
        assert "dropper.sh" in resp_rep_html.text

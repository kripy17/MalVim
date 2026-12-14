"""Tests for Session Isolated Network Configuration and PCAP Endpoints."""

import asyncio
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app
from app.network.pcap_parser import (
    build_synthetic_ipv4_tcp_packet,
    create_synthetic_pcap_bytes,
)
from app.telemetry.models import NetworkSinkEntry
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def temp_network_env():
    """Create isolated test environment with temporary directory and mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_net_"))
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


def test_qemu_network_args_isolated_vs_none(temp_network_env):
    """Verify QEMU command construction with isolated network vs net none."""
    tmpdir, base_img, _ = temp_network_env

    # 1. Network enabled (default)
    config_net = SessionConfig(
        session_id="test_net_enabled",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        enable_network=True,
    )
    session_net = HypervisorSession(config=config_net, vnc_display=20, ws_port=6090)
    args_net = session_net.build_qemu_args()
    args_str = " ".join(args_net)

    assert "-netdev" in args_net
    assert "restrict=on" in args_str
    assert "net=192.168.100.0/24" in args_str
    assert "dns=192.168.100.3" in args_str
    assert "192.168.100.2:" in args_str
    assert "virtio-net-pci" in args_str
    assert "filter-dump" in args_str
    assert str(session_net.pcap_path.resolve()) in args_str
    assert "-net none" not in args_str

    # 2. Network disabled
    config_no_net = SessionConfig(
        session_id="test_net_disabled",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        enable_network=False,
    )
    session_no_net = HypervisorSession(config=config_no_net, vnc_display=21, ws_port=6091)
    args_no_net = session_no_net.build_qemu_args()

    assert "-net" in args_no_net
    assert "none" in args_no_net
    assert "restrict=on" not in " ".join(args_no_net)


@pytest.mark.asyncio
async def test_session_pcap_download_and_network_endpoints(temp_network_env):
    """Verify GET /api/v1/sessions/{id}/pcap and /network endpoints."""
    tmpdir, base_img, manager = temp_network_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Pre-create session
        session_id = "sess_pcap_test"
        cfg = SessionConfig(
            session_id=session_id,
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            enable_network=True,
        )
        session = await manager.create_session(cfg)
        await session.initialize()

        # 1. PCAP should not exist yet -> 404
        resp = await client.get(f"/api/v1/sessions/{session_id}/pcap")
        assert resp.status_code == 404

        # 2. Add an in-memory network sink entry
        sink_entry = NetworkSinkEntry(
            id="sink_1",
            timestamp="2026-11-02T12:00:00Z",
            relative_sec=1.2,
            type="http",
            request="GET /test",
            response="200 OK",
            bytes=128,
            status="intercepted",
        )
        session.network_sinks.append(sink_entry)

        resp = await client.get(f"/api/v1/sessions/{session_id}/network")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 1
        assert data[0]["request"] == "GET /test"

        # 3. Create a valid synthetic PCAP file at session.pcap_path
        pkt = build_synthetic_ipv4_tcp_packet(
            src_ip="192.168.100.15",
            dst_ip="192.168.100.2",
            src_port=50000,
            dst_port=80,
            tcp_payload=b"GET /sample.bin HTTP/1.1\r\n\r\n",
        )
        pcap_bytes = create_synthetic_pcap_bytes([pkt])
        session.pcap_path.write_bytes(pcap_bytes)

        # 4. Download PCAP
        resp_pcap = await client.get(f"/api/v1/sessions/{session_id}/pcap")
        assert resp_pcap.status_code == 200
        assert resp_pcap.headers["content-type"] == "application/vnd.tcpdump.pcap"
        assert f"session_{session_id}.pcap" in resp_pcap.headers.get("content-disposition", "")
        assert resp_pcap.content == pcap_bytes

        # Cleanup
        await session.terminate()

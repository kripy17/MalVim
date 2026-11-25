"""Unit & Integration Tests for Wave 3 Improvements:
- PCAP streaming (/sessions/{id}/pcap)
- SSL Keylog export (/sessions/{id}/sslkeylog)
- In-flight memory carve (/sessions/{id}/processes/{pid}/carve_pe)
"""

import io
import os
import shutil
import tempfile
from pathlib import Path
import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.api.sessions import set_manager
from app.hypervisor.session_manager import HypervisorSession, SessionConfig, SessionManager
from app.hypervisor.models import SessionState, OSProfile


@pytest.fixture
def temp_wave3_env():
    """Setup isolated test environment for Wave 3 endpoints."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_wave3_"))
    sessions_dir = tmpdir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    manager = SessionManager(sessions_dir=sessions_dir)
    manager.check_host_resources = lambda *args, **kwargs: (True, {"has_enough_ram": True, "available_mb": 8192, "required_mb": 2048})
    set_manager(manager)

    yield tmpdir, sessions_dir, manager
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_download_session_pcap_success(temp_wave3_env):
    """Verify GET /api/v1/sessions/{session_id}/pcap streams capture.pcap file."""
    tmpdir, sessions_dir, manager = temp_wave3_env
    session_id = "sess_wave3_pcap_test"
    sess_dir = sessions_dir / session_id
    sess_dir.mkdir(parents=True, exist_ok=True)

    pcap_path = sess_dir / "capture.pcap"
    # Standard PCAP global header magic bytes (0xa1b2c3d4)
    dummy_pcap = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00"
    pcap_path.write_bytes(dummy_pcap)

    cfg = SessionConfig(session_id=session_id, custom_sessions_dir=sessions_dir)
    session = HypervisorSession(config=cfg, vnc_display=1, ws_port=6081, base_sessions_dir=sessions_dir)
    session.status.state = SessionState.RUNNING
    session.pcap_path = pcap_path
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(f"/api/v1/sessions/{session_id}/pcap")
        assert resp.status_code == 200
        assert resp.content == dummy_pcap
        assert "attachment" in resp.headers.get("content-disposition", "")
        assert f"{session_id}.pcap" in resp.headers.get("content-disposition", "")


@pytest.mark.asyncio
async def test_download_session_pcap_not_found(temp_wave3_env):
    """Verify GET /api/v1/sessions/{session_id}/pcap returns 404 when pcap does not exist."""
    tmpdir, sessions_dir, manager = temp_wave3_env
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/sessions/non_existent_session_id/pcap")
        assert resp.status_code == 404
        assert "not found" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_download_session_sslkeylog_success(temp_wave3_env):
    """Verify GET /api/v1/sessions/{session_id}/sslkeylog exports NSS keylog format."""
    tmpdir, sessions_dir, manager = temp_wave3_env
    session_id = "sess_wave3_sslkeylog_test"
    sess_dir = sessions_dir / session_id
    sess_dir.mkdir(parents=True, exist_ok=True)

    sslkeylog_path = sess_dir / "sslkeylog.txt"
    dummy_keylog = "CLIENT_RANDOM 11223344556677889900aabbccddeeff 00112233445566778899aabbccddeeff\n"
    sslkeylog_path.write_text(dummy_keylog)

    cfg = SessionConfig(session_id=session_id, custom_sessions_dir=sessions_dir)
    session = HypervisorSession(config=cfg, vnc_display=2, ws_port=6082, base_sessions_dir=sessions_dir)
    session.status.state = SessionState.RUNNING
    session.sslkeylog_path = sslkeylog_path
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(f"/api/v1/sessions/{session_id}/sslkeylog")
        assert resp.status_code == 200
        assert "CLIENT_RANDOM" in resp.text
        assert "attachment" in resp.headers.get("content-disposition", "")
        assert f"{session_id}_sslkeylog.txt" in resp.headers.get("content-disposition", "")


@pytest.mark.asyncio
async def test_download_session_sslkeylog_not_found(temp_wave3_env):
    """Verify GET /api/v1/sessions/{session_id}/sslkeylog returns 404 when not available."""
    tmpdir, sessions_dir, manager = temp_wave3_env
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/sessions/non_existent_sess/sslkeylog")
        assert resp.status_code == 404


@pytest.mark.asyncio
async def test_carve_in_flight_memory_pe_endpoint(temp_wave3_env):
    """Verify GET /api/v1/sessions/{session_id}/processes/{pid}/carve_pe returns reconstructed PE."""
    tmpdir, sessions_dir, manager = temp_wave3_env
    session_id = "sess_wave3_carve_test"
    sess_dir = sessions_dir / session_id
    sess_dir.mkdir(parents=True, exist_ok=True)

    # Minimal valid 32-bit PE header payload
    import pefile
    # Build minimal dummy PE bytes or use sample_bytes
    pe_bytes = (
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
        b"\xb8\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x00\x00\x00"
        b"\x0e\x1f\xba\x0e\x00\xb4\t\xcd!\xb8\x01L\xcd!This program cannot be run in DOS mode.\r\r\n$\x00\x00\x00\x00\x00\x00\x00"
        b"PE\x00\x00L\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\xe0\x00\x02\x01\x0b\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00"
        b"\x00\x10\x00\x00\x00\x10\x00\x00\x00\x00@\x00\x00\x10\x00\x00"
        b"\x00\x02\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00"
        b"\x00\x00\x00\x00\x00 \x00\x00\x00\x04\x00\x00\x00\x00\x00\x00"
        b"\x02\x00\x00\x00\x00\x00\x10\x00\x00\x10\x00\x00\x00\x00\x10\x00"
        b"\x00\x10\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" * 16
        + b".text\x00\x00\x00\x00\x10\x00\x00\x00\x10\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00 \x00\x00`"
        + b"\x90" * 1024
    )

    cfg = SessionConfig(session_id=session_id, custom_sessions_dir=sessions_dir)
    session = HypervisorSession(config=cfg, vnc_display=3, ws_port=6083, base_sessions_dir=sessions_dir)
    session.status.state = SessionState.RUNNING
    session.sample_bytes = pe_bytes
    manager._sessions[session_id] = session

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(f"/api/v1/sessions/{session_id}/processes/1337/carve_pe?address=0x00400000")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/vnd.microsoft.portable-executable"
        assert "unpacked_hollowed_1337_00400000.exe" in resp.headers.get("content-disposition", "")
        assert resp.content.startswith(b"MZ")

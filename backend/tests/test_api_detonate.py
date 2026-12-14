"""Unit Tests for POST /api/v1/sessions/detonate Sample Upload API."""

import asyncio
import io
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import OS_BASE_IMAGES, set_manager
from app.hypervisor.models import OSProfile, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from httpx import ASGITransport, AsyncClient

EICAR_PAYLOAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


import pytest_asyncio

@pytest_asyncio.fixture
async def temp_detonate_env():
    """Create isolated test environment with temporary directory and mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_detonate_"))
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
    await manager.shutdown_all()
    await asyncio.sleep(0.05)
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_detonate_sample_upload_lifecycle(temp_detonate_env):
    """Verify POST /detonate accepts multipart file, runs static analysis, and prepares session."""
    tmpdir, base_img, manager = temp_detonate_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {
            "file": ("test_malware.elf", io.BytesIO(EICAR_PAYLOAD), "application/octet-stream")
        }
        data = {
            "timeout_sec": "60",
            "enable_network": "true",
            "ram_mb": "1024",
            "smp_cores": "1",
        }

        resp = await client.post("/api/v1/sessions/detonate", files=files, data=data)
        assert resp.status_code == 201
        res_json = resp.json()

        assert res_json["status"] in ("detonating", "queued")
        session_id = res_json["session_id"]
        assert session_id.startswith("sess_det_")

        # Verify sample metadata extraction
        sample_meta = res_json["sample_metadata"]
        assert sample_meta["name"] == "test_malware.elf"
        assert sample_meta["size_bytes"] == len(EICAR_PAYLOAD)
        assert "sha256" in sample_meta["hashes"]

        # Verify static findings (EICAR detected)
        static_findings = res_json["static_findings"]
        assert static_findings["initial_risk"] == "malicious"
        assert len(static_findings["matched_rules"]) >= 1

        # Check session exists in manager
        session = manager.get_session(session_id)
        assert session is not None
        assert session.config.sample_path is not None
        assert session.config.sample_path.exists()
        assert session.config.sample_path.read_bytes() == EICAR_PAYLOAD

        # Cleanup session
        await session.terminate()


@pytest.mark.asyncio
async def test_detonate_multi_os_selection(temp_detonate_env, monkeypatch):
    """Verify os_profile validation and missing OS image error handling."""
    tmpdir, base_img, manager = temp_detonate_env
    monkeypatch.setitem(OS_BASE_IMAGES, OSProfile.WINDOWS_10, tmpdir / "missing_win10.qcow2")
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Invalid OS profile -> 400
        files = {"file": ("malware.bin", io.BytesIO(b"dummy payload"), "application/octet-stream")}
        data_invalid = {"os_profile": "macos_ventura"}
        resp_invalid = await client.post("/api/v1/sessions/detonate", files=files, data=data_invalid)
        assert resp_invalid.status_code == 400
        assert "Invalid os_profile" in resp_invalid.json()["detail"]

        # 2. Windows 10 requested without base_win10.qcow2 provisioned -> 400 with friendly message
        files2 = {"file": ("malware.exe", io.BytesIO(b"dummy payload"), "application/octet-stream")}
        data_win = {"os_profile": "windows_10"}
        resp_win = await client.post("/api/v1/sessions/detonate", files=files2, data=data_win)
        assert resp_win.status_code == 400
        assert "OS image 'windows_10' not found" in resp_win.json()["detail"]
        assert "Please provision image in guest/images/" in resp_win.json()["detail"]

        # 3. Default linux_alpine succeeds
        files3 = {"file": ("sample.sh", io.BytesIO(b"#!/bin/sh\necho hi"), "application/octet-stream")}
        data_alpine = {"os_profile": "linux_alpine"}
        resp_alp = await client.post("/api/v1/sessions/detonate", files=files3, data=data_alpine)
        assert resp_alp.status_code == 201
        alp_json = resp_alp.json()
        assert alp_json["os_profile"] == "linux_alpine"
        alp_sess = manager.get_session(alp_json["session_id"])
        assert alp_sess is not None
        await alp_sess.terminate()


def test_windows_qemu_args_composition(temp_detonate_env, monkeypatch):
    """Verify Windows 10 QEMU arguments use q35 and Hyper-V enlightenments without direct kernel boot."""
    from app.hypervisor.models import OSProfile, SessionConfig
    from app.hypervisor.session_manager import HypervisorSession

    monkeypatch.setattr(HypervisorSession, "is_kvm_available", property(lambda self: True))
    tmpdir, base_img, _ = temp_detonate_env
    win_config = SessionConfig(
        session_id="win10_test_args",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        os_profile=OSProfile.WINDOWS_10,
        enable_kvm=True,
    )
    session = HypervisorSession(config=win_config, vnc_display=22, ws_port=6092)
    args = session.build_qemu_args()
    args_str = " ".join(args)

    assert "-machine" in args
    assert "q35" in args
    assert "hv_relaxed" in args_str
    assert "hv_spinlocks=0x1fff" in args_str
    assert "hv_vapic" in args_str
    assert "hv_time" in args_str
    assert "hv_vendor_id=null" in args_str
    assert "kvm=off" in args_str
    assert "-smbios" in args
    assert any(p in args_str for p in ("OptiPlex 7090", "ThinkCentre M920q", "EliteDesk 800 G6"))
    assert "-kernel" not in args
    assert "-initrd" not in args
    assert "virtio-9p-pci" not in args_str


@pytest.mark.asyncio
async def test_process_kill_and_strings_endpoints(temp_detonate_env):
    """Verify in-flight process kill and memory string extraction endpoints."""
    tmpdir, base_img, manager = temp_detonate_env
    manager.check_host_resources = lambda *a, **kw: (True, {"available_mb": 4096.0, "required_mb": 512.0})
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. 404 for non-existent session
        res_404 = await client.post("/api/v1/sessions/sess_missing/processes/1234/kill")
        assert res_404.status_code == 404

        res_str_404 = await client.get("/api/v1/sessions/sess_missing/processes/1234/strings")
        assert res_str_404.status_code == 404

        # 2. Launch valid session
        files = {"file": ("malware.sh", io.BytesIO(b"#!/bin/sh\nsleep 60"), "application/octet-stream")}
        resp = await client.post("/api/v1/sessions/detonate", files=files, data={"os_profile": "linux_alpine"})
        assert resp.status_code == 201
        sess_id = resp.json()["session_id"]
        session = manager.get_session(sess_id)
        assert session is not None

        # Pre-seed some extracted strings in the session
        session.process_strings[1984] = ["http://malicious-c2.net/gate", "nc -e /bin/sh", "/tmp/.secret_key"]

        # 3. GET /sessions/{id}/processes/{pid}/strings
        res_strings = await client.get(f"/api/v1/sessions/{sess_id}/processes/1984/strings")
        assert res_strings.status_code == 200
        str_data = res_strings.json()
        assert str_data["pid"] == 1984
        assert str_data["count"] == 3
        assert "http://malicious-c2.net/gate" in str_data["strings"]

        # 4. POST /sessions/{id}/processes/{pid}/kill
        # In test environment, virtio_reader isn't connected to a real VM, so delivered is False
        res_kill = await client.post(f"/api/v1/sessions/{sess_id}/processes/1984/kill")
        assert res_kill.status_code == 200
        kill_data = res_kill.json()
        assert kill_data["pid"] == 1984
        assert kill_data["action"] == "killed"

        # 5. Terminate and verify inactive session handling
        await session.terminate()
        res_kill_inactive = await client.post(f"/api/v1/sessions/{sess_id}/processes/1984/kill")
        assert res_kill_inactive.status_code == 400
        assert "is not active" in res_kill_inactive.json()["detail"]

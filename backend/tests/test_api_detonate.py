"""Unit Tests for POST /api/v1/sessions/detonate Sample Upload API."""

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
from httpx import ASGITransport, AsyncClient

EICAR_PAYLOAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def temp_detonate_env():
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

        assert res_json["status"] == "detonating"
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

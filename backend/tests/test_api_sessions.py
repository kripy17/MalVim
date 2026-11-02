"""FastAPI Sessions API Endpoint Tests."""

import asyncio
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def temp_api_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_api_"))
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
async def test_session_api_crud_lifecycle(temp_api_env):
    tmpdir, base_img, manager = temp_api_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health check
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

        # 2. Pre-create a session via manager with custom base image
        cfg = SessionConfig(
            session_id="sess_api_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=120,
        )
        session = await manager.create_session(cfg)
        session.status.state = SessionState.INTERACTING

        # 3. List sessions
        list_resp = await client.get("/api/v1/sessions")
        assert list_resp.status_code == 200
        assert len(list_resp.json()) >= 1

        # 4. Get session status
        get_resp = await client.get(f"/api/v1/sessions/{session.session_id}")
        assert get_resp.status_code == 200
        data = get_resp.json()
        assert data["session"]["session_id"] == "sess_api_1"
        assert "vnc_url" in data

        # 5. Extend session
        ext_resp = await client.post(f"/api/v1/sessions/{session.session_id}/extend?seconds=60")
        assert ext_resp.status_code == 200
        assert ext_resp.json()["time_remaining_sec"] == 180

        # 6. Events history
        hist_resp = await client.get(f"/api/v1/sessions/{session.session_id}/events/history")
        assert hist_resp.status_code == 200
        assert isinstance(hist_resp.json(), list)

        # 7. Terminate session
        term_resp = await client.post(f"/api/v1/sessions/{session.session_id}/terminate")
        assert term_resp.status_code == 200
        assert term_resp.json()["status"] == "terminated"

        # 8. Query nonexistent session returns 404
        bad_resp = await client.get("/api/v1/sessions/ghost_session")
        assert bad_resp.status_code == 404

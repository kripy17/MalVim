"""Integration Tests for Page 3 Sandbox Cockpit Hardening and Checkpoint Sync."""

import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from app.api.sessions import set_manager
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def temp_cockpit_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_cockpit_"))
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
async def test_cockpit_checkpoints_get_live_and_empty(temp_cockpit_env):
    """Verify GET /api/v1/sessions/{session_id}/checkpoints returns empty list for active session with 0 snapshots."""
    tmpdir, base_img, manager = temp_cockpit_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SessionConfig(
            session_id="sess_cockpit_live_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=120,
        )
        session = await manager.create_session(cfg)
        session.status.state = SessionState.INTERACTING

        resp = await client.get("/api/v1/sessions/sess_cockpit_live_1/checkpoints")
        assert resp.status_code == 200
        data = resp.json()
        assert data["session_id"] == "sess_cockpit_live_1"
        assert data["checkpoints"] == []
        assert data["count"] == 0


@pytest.mark.asyncio
async def test_cockpit_checkpoints_get_populated_and_completed(temp_cockpit_env):
    """Verify GET /api/v1/sessions/{session_id}/checkpoints returns populated list even if session is completed."""
    tmpdir, base_img, manager = temp_cockpit_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SessionConfig(
            session_id="sess_cockpit_live_2",
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=120,
        )
        session = await manager.create_session(cfg)
        session.checkpoints = [
            {"id": "snap_1", "tag": "snap_1", "created_at": 1700000010.0, "description": "Pre-detonation baseline"},
            {"id": "snap_2", "tag": "snap_2", "created_at": 1700000050.0, "description": "Post-injection state"},
        ]
        session.status.state = SessionState.COMPLETED

        # Even when COMPLETED, checkpoints should be safely returned (no 409)
        resp = await client.get("/api/v1/sessions/sess_cockpit_live_2/checkpoints")
        assert resp.status_code == 200
        data = resp.json()
        assert data["session_id"] == "sess_cockpit_live_2"
        assert len(data["checkpoints"]) == 2
        assert data["count"] == 2
        assert data["checkpoints"][0]["tag"] == "snap_1"
        assert data["checkpoints"][1]["tag"] == "snap_2"


@pytest.mark.asyncio
async def test_cockpit_checkpoints_vault_historical_fallback():
    """Verify GET /api/v1/sessions/{session_id}/checkpoints falls back to vault if session not in active manager."""
    vault = ThreatVault.get_instance()
    entry = VaultEntry(
        session_id="sess_cockpit_vault_hist",
        created_at=1700000000.0,
        created_at_iso="2026-11-25T12:00:00Z",
        sample_name="trojan_vault_hist.bin",
        sample_sha256="abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd",
        sample_md5="1234567890abcdef1234567890abcdef",
        sample_size=1024,
        os_profile="Windows 10 Pro 64-bit",
        verdict_score=88,
        verdict_severity="SUSPICIOUS",
        verdict_confidence=0.9,
        full_bundle={
            "checkpoints": [
                {"id": "snap_vault_1", "tag": "snap_vault_1", "created_at": 1700000005.0}
            ]
        },
    )
    vault.archive_entry(entry)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/sessions/sess_cockpit_vault_hist/checkpoints")
        assert resp.status_code == 200
        data = resp.json()
        assert data["session_id"] == "sess_cockpit_vault_hist"
        assert len(data["checkpoints"]) == 1
        assert data["count"] == 1
        assert data["checkpoints"][0]["tag"] == "snap_vault_1"


@pytest.mark.asyncio
async def test_cockpit_checkpoint_save_and_revert_contract(temp_cockpit_env):
    """Verify POST /api/v1/sessions/{session_id}/checkpoint and revert contract."""
    tmpdir, base_img, manager = temp_cockpit_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SessionConfig(
            session_id="sess_cockpit_live_snap",
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=120,
        )
        session = await manager.create_session(cfg)
        session.status.state = SessionState.INTERACTING
        # Mock save_checkpoint and revert_checkpoint methods on the session
        session.save_checkpoint = AsyncMock(return_value=[
            {"id": "snap_test_1", "tag": "snap_test_1", "created_at": 1700000020.0}
        ])
        session.checkpoints = [
            {"id": "snap_test_1", "tag": "snap_test_1", "created_at": 1700000020.0}
        ]
        session.revert_checkpoint = AsyncMock(return_value={
            "tag": "snap_test_1",
            "restored_at": 1700000030.0,
        })

        # Save checkpoint
        save_resp = await client.post("/api/v1/sessions/sess_cockpit_live_snap/checkpoint", json={"tag": "snap_test_1"})
        assert save_resp.status_code == 200
        save_data = save_resp.json()
        assert save_data["status"] == "created"
        assert save_data["tag"] == "snap_test_1"

        # Revert checkpoint
        revert_resp = await client.post("/api/v1/sessions/sess_cockpit_live_snap/revert", json={"tag": "snap_test_1"})
        assert revert_resp.status_code == 200
        revert_data = revert_resp.json()
        assert revert_data["status"] == "reverted"
        assert revert_data["tag"] == "snap_test_1"

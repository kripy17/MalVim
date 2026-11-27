"""Integration Tests for Page 4 Executive Forensic Report, Notes CRUD, and Export Endpoints."""

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def temp_report_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_report_"))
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
async def test_report_notes_crud_lifecycle(temp_report_env):
    """Verify full CRUD lifecycle on /api/v1/sessions/{id}/notes."""
    tmpdir, base_img, manager = temp_report_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        cfg = SessionConfig(
            session_id="sess_report_crud_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=120,
        )
        session = await manager.create_session(cfg)
        session.status.state = SessionState.INTERACTING

        # 1. GET initial empty notes
        get_resp = await client.get("/api/v1/sessions/sess_report_crud_1/notes")
        assert get_resp.status_code == 200
        get_data = get_resp.json()
        assert get_data["session_id"] == "sess_report_crud_1"
        assert get_data["notes"] == []
        assert get_data["count"] == 0

        # 2. POST create a new note
        create_payload = {
            "title": "Reverse Shell C2 Beacon Observed",
            "content": "Observed base64 encoded payload communicating with remote endpoint.",
            "author": "SecOps Analyst Lead",
            "severity": "CRITICAL",
            "tags": ["c2", "powershell", "reverse-shell"],
            "timestamp_anchor": "T+14.2s",
        }
        post_resp = await client.post("/api/v1/sessions/sess_report_crud_1/notes", json=create_payload)
        assert post_resp.status_code == 200
        post_data = post_resp.json()
        assert post_data["status"] == "created"
        created_note = post_data["note"]
        note_id = created_note["id"]
        assert created_note["title"] == "Reverse Shell C2 Beacon Observed"
        assert created_note["severity"] == "CRITICAL"
        assert created_note["tags"] == ["c2", "powershell", "reverse-shell"]

        # 3. GET verify created note is returned
        get_resp2 = await client.get("/api/v1/sessions/sess_report_crud_1/notes")
        assert get_resp2.status_code == 200
        assert get_resp2.json()["count"] == 1
        assert get_resp2.json()["notes"][0]["id"] == note_id

        # 4. PUT update the note
        update_payload = {
            "title": "Reverse Shell C2 Beacon Observed [CONFIRMED]",
            "severity": "high",
        }
        put_resp = await client.put(f"/api/v1/sessions/sess_report_crud_1/notes/{note_id}", json=update_payload)
        assert put_resp.status_code == 200
        put_data = put_resp.json()
        assert put_data["status"] == "updated"
        assert put_data["note"]["title"] == "Reverse Shell C2 Beacon Observed [CONFIRMED]"

        # 5. DELETE the note
        del_resp = await client.delete(f"/api/v1/sessions/sess_report_crud_1/notes/{note_id}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "deleted"

        # 6. Verify empty again
        get_resp3 = await client.get("/api/v1/sessions/sess_report_crud_1/notes")
        assert get_resp3.status_code == 200
        assert get_resp3.json()["count"] == 0


@pytest.mark.asyncio
async def test_report_historical_vault_fallback():
    """Verify GET /api/v1/sessions/{id}/report.json falls back to Threat Vault if session not in active manager."""
    vault = ThreatVault.get_instance()
    entry = VaultEntry(
        session_id="sess_report_vault_hist",
        created_at=1700000000.0,
        created_at_iso="2026-11-25T12:00:00Z",
        sample_name="trojan_report_hist.exe",
        sample_sha256="1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        sample_md5="abcdef1234567890abcdef1234567890",
        sample_size=4096,
        os_profile="Windows 10 Pro 64-bit",
        verdict_score=90,
        verdict_severity="MALICIOUS",
        verdict_confidence=0.95,
        full_bundle={
            "session_id": "sess_report_vault_hist",
            "sample_name": "trojan_report_hist.exe",
            "sample_sha256": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "verdict": {"verdict": "MALICIOUS", "score": 90},
            "events": [],
            "network_sinks": [],
        },
    )
    vault.archive_entry(entry)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Check vault endpoint
        vault_resp = await client.get("/api/v1/vault/sess_report_vault_hist")
        assert vault_resp.status_code == 200
        assert vault_resp.json()["sample_name"] == "trojan_report_hist.exe"

        # Check sessions report fallback
        rep_resp = await client.get("/api/v1/sessions/sess_report_vault_hist/report.json")
        assert rep_resp.status_code == 200
        data = rep_resp.json()
        assert data["session_id"] == "sess_report_vault_hist"


@pytest.mark.asyncio
async def test_report_export_endpoints_contract():
    """Verify export endpoints /export/stix, /export/ocsf, and /export/ecs contract."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # STIX 2.1 Export
        stix_resp = await client.get("/api/v1/sessions/sess_report_vault_hist/export/stix")
        assert stix_resp.status_code == 200
        assert "application/json" in stix_resp.headers["content-type"]
        stix_data = stix_resp.json()
        assert stix_data.get("type") == "bundle"
        assert "objects" in stix_data

        # OCSF Export
        ocsf_resp = await client.get("/api/v1/sessions/sess_report_vault_hist/export/ocsf")
        assert ocsf_resp.status_code == 200
        assert "application/json" in ocsf_resp.headers["content-type"]

        # ECS Export
        ecs_resp = await client.get("/api/v1/sessions/sess_report_vault_hist/export/ecs")
        assert ecs_resp.status_code == 200
        assert "application/json" in ecs_resp.headers["content-type"]


@pytest.mark.asyncio
async def test_report_unknown_session_404():
    """Verify unknown session ID returns 404 cleanly."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/sessions/sess_completely_nonexistent_xyz/report.json")
        assert resp.status_code == 404

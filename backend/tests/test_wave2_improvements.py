"""Unit tests for Phase: Improvement Wave 2.

Validates:
1. Sample retrieval API (GET /api/v1/vault/{session_id}/sample)
2. Vault batch deletion (POST /api/v1/vault/batch_delete)
3. Vault batch export (POST /api/v1/vault/batch_export)
4. Fast beacon-friendly termination (POST /api/v1/sessions/{session_id}/terminate)
"""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from app.api.sessions import set_manager
from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.session_manager import SessionManager
from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


@pytest.fixture
def isolated_vault(tmp_path: Path):
    """Provide clean isolated ThreatVault and sessions directory."""
    db_file = tmp_path / "test_vault.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    ThreatVault.reset_instance()
    vault = ThreatVault.get_instance(db_path=db_file)

    orig_sessions_dir = settings.SESSIONS_DIR
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    manager = SessionManager(sessions_dir=sessions_dir)
    set_manager(manager)

    yield vault, sessions_dir, manager

    object.__setattr__(settings, "SESSIONS_DIR", orig_sessions_dir)
    ThreatVault.reset_instance()


def test_get_vault_sample_success(isolated_vault):
    """Verify GET /api/v1/vault/{session_id}/sample retrieves original payload from disk."""
    vault, sessions_dir, _ = isolated_vault
    sid = "sess_wave2_sample_01"

    # Seed vault entry
    entry = VaultEntry(
        session_id=sid,
        created_at=time.time(),
        created_at_iso="2026-11-25T00:00:00Z",
        sample_name="trojan_dropper.exe",
        sample_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        sample_size=100,
        os_profile="windows_10",
        verdict_score=85,
        verdict_severity="MALICIOUS",
    )
    vault.archive_entry(entry)

    # Place sample on disk in session directory
    s_dir = sessions_dir / sid
    s_dir.mkdir(parents=True, exist_ok=True)
    sample_path = s_dir / "trojan_dropper.exe"
    raw_bytes = b"MZ\x90\x00SAMPLE_IMPLANT_TEST_BYTES"
    sample_path.write_bytes(raw_bytes)

    resp = client.get(f"/api/v1/vault/{sid}/sample")
    assert resp.status_code == 200
    assert resp.content == raw_bytes
    assert 'attachment; filename="trojan_dropper.exe"' in resp.headers.get("content-disposition", "")


def test_get_vault_sample_not_found(isolated_vault):
    """Verify GET /api/v1/vault/{session_id}/sample returns 404 when sample is missing."""
    resp = client.get("/api/v1/vault/non_existent_session/sample")
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()


def test_batch_delete_vault_sessions(isolated_vault):
    """Verify POST /api/v1/vault/batch_delete removes records from SQLite and unlinks session folders."""
    vault, sessions_dir, _ = isolated_vault
    sid1 = "sess_batch_del_1"
    sid2 = "sess_batch_del_2"

    for sid in (sid1, sid2):
        vault.archive_entry(
            VaultEntry(
                session_id=sid,
                created_at=time.time(),
                created_at_iso="2026-11-25T00:00:00Z",
                sample_name=f"{sid}.exe",
                sample_sha256=f"hash_{sid}",
                sample_size=50,
                os_profile="linux_alpine",
                verdict_score=10,
                verdict_severity="CLEAN",
            )
        )
        s_dir = sessions_dir / sid
        s_dir.mkdir(parents=True, exist_ok=True)
        (s_dir / "sample.exe").write_bytes(b"dummy")

    assert vault.get_entry(sid1) is not None
    assert (sessions_dir / sid1).exists()

    resp = client.post("/api/v1/vault/batch_delete", json={"session_ids": [sid1, sid2]})
    assert resp.status_code == 200
    res = resp.json()
    assert res["status"] == "completed"
    assert res["deleted_count"] == 2
    assert sid1 in res["deleted_sessions"]
    assert sid2 in res["deleted_sessions"]

    assert vault.get_entry(sid1) is None
    assert vault.get_entry(sid2) is None
    assert not (sessions_dir / sid1).exists()
    assert not (sessions_dir / sid2).exists()


def test_batch_export_vault_sessions(isolated_vault):
    """Verify POST /api/v1/vault/batch_export bundles multiple session cases into a single ZIP archive."""
    vault, sessions_dir, _ = isolated_vault
    sid1 = "sess_export_1"
    sid2 = "sess_export_2"

    for sid in (sid1, sid2):
        vault.archive_entry(
            VaultEntry(
                session_id=sid,
                created_at=time.time(),
                created_at_iso="2026-11-25T00:00:00Z",
                sample_name=f"{sid}.bin",
                sample_sha256=f"sha_{sid}",
                sample_size=64,
                os_profile="linux_alpine",
                verdict_score=90,
                verdict_severity="MALICIOUS",
                full_bundle={"session_id": sid, "report": {"summary": "test"}},
            )
        )
        s_dir = sessions_dir / sid
        s_dir.mkdir(parents=True, exist_ok=True)
        (s_dir / "report.json").write_text('{"verdict": "malicious"}')

    resp = client.post("/api/v1/vault/batch_export", json={"session_ids": [sid1, sid2]})
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/zip"
    assert "attachment; filename=" in resp.headers["content-disposition"]

    # Verify zip content
    with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
        namelist = zf.namelist()
        assert "batch_manifest.json" in namelist
        assert any(sid1 in name for name in namelist)
        assert any(sid2 in name for name in namelist)


@pytest.mark.asyncio
async def test_beacon_terminate_handler(isolated_vault):
    """Verify POST /api/v1/sessions/{session_id}/terminate accepts text/plain and empty beacon payloads."""
    _, sessions_dir, manager = isolated_vault

    sid = "sess_beacon_test"
    cfg = SessionConfig(session_id=sid, custom_sessions_dir=sessions_dir)
    session = await manager.create_session(cfg)
    session.status.state = SessionState.RUNNING

    # 1. Test terminate with text/plain beacon body
    resp = client.post(
        f"/api/v1/sessions/{sid}/terminate",
        content=b"",
        headers={"Content-Type": "text/plain"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "terminated"

    # 2. Test terminate on non-existent session returns 404
    resp_missing = client.post(
        "/api/v1/sessions/non_existent_session_id/terminate",
        content=b"",
        headers={"Content-Type": "text/plain"},
    )
    assert resp_missing.status_code == 404

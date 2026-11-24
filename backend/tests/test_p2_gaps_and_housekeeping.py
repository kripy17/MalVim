"""Tests for Phase P2: Storage Housekeeping, Vault Retention, and Host-to-Guest File Injection."""

import pytest
import io
import time
from pathlib import Path
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import OSProfile, SessionConfig, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.api.sessions import get_manager


def test_system_storage_stats():
    """Verify GET /api/v1/system/storage_stats returns all byte usage metrics and free disk space."""
    client = TestClient(app)
    resp = client.get("/api/v1/system/storage_stats")
    assert resp.status_code == 200
    data = resp.json()

    assert "vault_db_bytes" in data
    assert "keyframes_bytes" in data
    assert "pcaps_bytes" in data
    assert "orphaned_overlays_bytes" in data
    assert "total_disk_free_bytes" in data

    assert isinstance(data["vault_db_bytes"], int)
    assert isinstance(data["keyframes_bytes"], int)
    assert isinstance(data["pcaps_bytes"], int)
    assert isinstance(data["orphaned_overlays_bytes"], int)
    assert data["total_disk_free_bytes"] > 0


def test_system_clean_storage():
    """Verify POST /api/v1/system/clean_storage unlinks orphaned overlays and socket files."""
    settings.SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    orphan_dir = settings.SESSIONS_DIR / "sess_orphan_test_123"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    overlay = orphan_dir / "overlay.qcow2"
    overlay.write_bytes(b"X" * 2048)
    sock = orphan_dir / "dead_qmp.sock"
    sock.write_bytes(b"")

    try:
        client = TestClient(app)
        resp = client.post("/api/v1/system/clean_storage")
        assert resp.status_code == 200
        data = resp.json()

        assert data["success"] is True
        assert data["freed_bytes"] >= 2048
        assert data["files_removed"] >= 1
        assert not overlay.exists()
    finally:
        import shutil
        if orphan_dir.exists():
            shutil.rmtree(orphan_dir, ignore_errors=True)


def test_vault_clear_endpoint():
    """Verify DELETE /api/v1/vault/clear removes sessions from Threat Vault database."""
    vault = ThreatVault.get_instance()
    sid = "sess_vault_clear_test"
    entry = VaultEntry(
        session_id=sid,
        created_at=time.time() - 100000,
        created_at_iso="2026-11-20T10:00:00Z",
        sample_name="test_clean.exe",
        sample_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        sample_md5="d41d8cd98f00b204e9800998ecf8427e",
        sample_size=0,
        os_profile="windows_10",
        verdict_score=10,
        verdict_severity="CLEAN",
        verdict_confidence=90,
    )
    vault.archive_entry(entry)
    assert vault.get_entry(sid) is not None

    client = TestClient(app)

    # Clear with retention filter
    resp = client.delete("/api/v1/vault/clear?older_than_days=1")
    assert resp.status_code == 200
    data = resp.json()
    assert data["success"] is True
    assert sid in data["cleared_session_ids"]
    assert vault.get_entry(sid) is None


def test_session_inject_file(tmp_path):
    """Verify POST /api/v1/sessions/{id}/inject_file delivers file to desktop target."""
    client = TestClient(app)
    sess_id = "sess_inject_test_99"

    manager = get_manager()
    config = SessionConfig(
        session_id=sess_id,
        os_profile=OSProfile.WINDOWS_10,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(
        config=config,
        vnc_display=8,
        ws_port=6088,
        base_sessions_dir=tmp_path,
    )
    manager._sessions[sess_id] = session

    try:
        file_payload = b"echo 'Injected analyst payload'"
        files = {
            "file": ("payload.bat", io.BytesIO(file_payload), "text/plain"),
        }
        resp = client.post(
            f"/api/v1/sessions/{sess_id}/inject_file",
            files=files,
            data={"dest_path": ""},
        )
        assert resp.status_code == 200
        data = resp.json()

        assert data["success"] is True
        assert "Desktop" in data["path"]
        assert "payload.bat" in data["path"]
        assert data["bytes_written"] == len(file_payload)
    finally:
        manager._sessions.pop(sess_id, None)

"""Unit and integration tests for Slice 2: Cold Replay, Threat Vault & Case Portability."""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.main import app
from app.reporting.case_bundle import (
    build_case_bundle,
    import_case_bundle,
    verify_bundle_roundtrip,
    verify_case_bundle,
)


@pytest.fixture
def temp_vault_db(tmp_path: Path, monkeypatch):
    """Provides an isolated SQLite vault.db for testing."""
    db_file = tmp_path / "test_vault.db"
    vault = ThreatVault.get_instance(db_path=db_file)
    monkeypatch.setattr(ThreatVault, "get_instance", classmethod(lambda cls, *args, **kwargs: vault))
    original_db_path = settings.VAULT_DB_PATH
    object.__setattr__(settings, "VAULT_DB_PATH", db_file)
    yield vault, db_file
    object.__setattr__(settings, "VAULT_DB_PATH", original_db_path)


@pytest.fixture
def sample_session_dir(tmp_path: Path):
    """Creates a mock session directory with valid forensic artifacts."""
    sess_id = f"sess_slice2_{int(time.time())}"
    s_dir = tmp_path / "sessions" / sess_id
    s_dir.mkdir(parents=True, exist_ok=True)

    report_payload = {
        "session_id": sess_id,
        "sample": {
            "name": "malicious_stealer.sh",
            "hashes": {
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
            },
            "size_bytes": 1024,
            "architecture": "linux_alpine",
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 95,
            "confidence": 0.98,
            "detectedSignatures": ["CryptoMiner.XMRig", "CredentialAccess.Shadow"],
            "mitreTechniques": [{"id": "T1003.008", "name": "/etc/passwd Stealer"}],
        },
        "timeline": [
            {
                "seq": 1,
                "relative_sec": 0.5,
                "category": "process",
                "action": "execve",
                "actor": {"pid": 100, "exe": "/bin/sh"},
                "severity": "info",
            },
            {
                "seq": 2,
                "relative_sec": 1.2,
                "category": "network",
                "action": "connect_dns",
                "actor": {"pid": 100, "exe": "/bin/sh"},
                "target": {"dns": "c2.evil.com"},
                "severity": "malicious",
            },
        ],
        "network_sinks": [
            {
                "type": "dns",
                "request": "c2.evil.com",
                "status": "intercepted",
            }
        ],
    }

    (s_dir / "report.json").write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
    (s_dir / "report.html").write_text("<html><body>OpenWare Forensic Dossier</body></html>", encoding="utf-8")
    (s_dir / "malicious_stealer.sh").write_bytes(b"#!/bin/sh\necho 'stealing credentials...'\n")

    kf_dir = s_dir / "keyframes"
    kf_dir.mkdir(exist_ok=True)
    (kf_dir / "keyframe_001.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRmock_png_data")

    return sess_id, s_dir, report_payload


@pytest.mark.asyncio
async def test_vault_session_deletion(temp_vault_db, sample_session_dir):
    """Test deleting an archived session removes SQLite row and on-disk files."""
    vault, _ = temp_vault_db
    sess_id, s_dir, report_data = sample_session_dir

    # Archive session into vault
    vault.archive_report_data(report_data, json_path=str(s_dir / "report.json"))
    assert vault.get_entry(sess_id) is not None
    assert s_dir.exists()

    # Configure settings.SESSIONS_DIR to point to sample parent
    original_sess_dir = settings.SESSIONS_DIR
    object.__setattr__(settings, "SESSIONS_DIR", s_dir.parent)

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.delete(f"/api/v1/vault/{sess_id}")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "deleted"
            assert data["session_id"] == sess_id

            # Verify deleted from DB
            assert vault.get_entry(sess_id) is None
            # Verify deleted from disk
            assert not s_dir.exists()

            # Second delete should return 404
            resp_404 = await client.delete(f"/api/v1/vault/{sess_id}")
            assert resp_404.status_code == 404
    finally:
        object.__setattr__(settings, "SESSIONS_DIR", original_sess_dir)


@pytest.mark.asyncio
async def test_vault_batch_delete_and_prune(temp_vault_db, tmp_path: Path):
    """Test batch deletion and maintenance prune endpoints."""
    vault, _ = temp_vault_db
    original_sess_dir = settings.SESSIONS_DIR
    sessions_root = tmp_path / "sessions_batch"
    sessions_root.mkdir()
    object.__setattr__(settings, "SESSIONS_DIR", sessions_root)

    try:
        # Create 3 sessions: 2 malicious, 1 clean
        sids = []
        for i, (name, severity, score) in enumerate([
            ("mal1.sh", "MALICIOUS", 90),
            ("mal2.sh", "MALICIOUS", 85),
            ("clean.sh", "CLEAN", 0),
        ]):
            sid = f"sess_batch_{i}_{int(time.time())}"
            sids.append(sid)
            s_dir = sessions_root / sid
            s_dir.mkdir()
            (s_dir / "report.json").write_text(json.dumps({"session_id": sid}))
            rep = {
                "session_id": sid,
                "sample": {"name": name, "hashes": {"sha256": f"hash_{i}"}},
                "verdict": {"verdict": severity, "score": score},
            }
            vault.archive_report_data(rep, json_path=str(s_dir / "report.json"))

        # Create 1 orphaned directory not in vault.db
        orphan_dir = sessions_root / "sess_orphan_999"
        orphan_dir.mkdir()
        (orphan_dir / "residue.txt").write_text("orphaned data")

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Test batch delete for mal1 and mal2
            batch_resp = await client.post(
                "/api/v1/vault/batch/delete",
                json={"session_ids": [sids[0], sids[1]]},
            )
            assert batch_resp.status_code == 200
            batch_data = batch_resp.json()
            assert batch_data["deleted_count"] == 2
            assert not (sessions_root / sids[0]).exists()
            assert not (sessions_root / sids[1]).exists()

            # 2. Test prune endpoint: prune clean sessions + orphans
            prune_resp = await client.post(
                "/api/v1/vault/prune",
                json={"clean_only": True, "orphans_only": True},
            )
            assert prune_resp.status_code == 200
            prune_data = prune_resp.json()
            assert prune_data["pruned_sessions_count"] == 1
            assert prune_data["pruned_orphans_count"] == 1
            assert not orphan_dir.exists()
            assert not (sessions_root / sids[2]).exists()
    finally:
        object.__setattr__(settings, "SESSIONS_DIR", original_sess_dir)


def test_openware_bundle_build_and_verify_roundtrip(sample_session_dir, tmp_path: Path):
    """Test building a signed .openware case bundle and verifying SHA-256 and HMAC integrity."""
    sess_id, s_dir, _ = sample_session_dir
    bundle_out = tmp_path / f"{sess_id}.openware"

    # Build bundle
    bundle_path = build_case_bundle(s_dir, sess_id, output_path=bundle_out)
    assert bundle_path.exists()
    assert bundle_path.stat().st_size > 0

    # Verify bundle cryptographically
    is_valid, manifest, errors = verify_case_bundle(bundle_path)
    assert is_valid is True
    assert len(errors) == 0
    assert manifest["session_id"] == sess_id
    assert "report.json" in manifest["files"]
    assert "keyframes/keyframe_001.png" in manifest["files"]
    assert len(manifest["signature"]) == 64  # HMAC-SHA256 hex string

    # Verify complete roundtrip
    assert verify_bundle_roundtrip(s_dir, sess_id) is True


def test_case_bundle_tamper_detection(sample_session_dir, tmp_path: Path):
    """Test that modifying any file or manifest inside .openware is immediately detected."""
    sess_id, s_dir, _ = sample_session_dir
    valid_bundle = tmp_path / f"{sess_id}.openware"
    build_case_bundle(s_dir, sess_id, output_path=valid_bundle)

    # Create tampered bundle by extracting, altering report.json, and re-packing
    tamper_dir = tmp_path / "tamper_staging"
    tamper_dir.mkdir()
    with tarfile.open(valid_bundle, "r:gz") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(tamper_dir, filter="data")
        else:
            tar.extractall(tamper_dir)

    # Tamper with report.json without updating signature
    tampered_report = tamper_dir / "report.json"
    tampered_report.write_text('{"tampered": true, "verdict": "CLEAN"}', encoding="utf-8")

    tampered_bundle = tmp_path / "tampered.openware"
    with tarfile.open(tampered_bundle, "w:gz") as tar:
        for f in tamper_dir.rglob("*"):
            if f.is_file():
                tar.add(f, arcname=str(f.relative_to(tamper_dir)))

    is_valid, _, errors = verify_case_bundle(tampered_bundle)
    assert is_valid is False
    assert any("SHA-256 digest mismatch" in err or "HMAC" in err for err in errors)


@pytest.mark.asyncio
async def test_case_bundle_import_api(temp_vault_db, sample_session_dir, tmp_path: Path):
    """Test importing a valid .openware bundle via REST API re-indexes into Threat Vault."""
    vault, _ = temp_vault_db
    sess_id, s_dir, _ = sample_session_dir
    bundle_path = tmp_path / f"{sess_id}.openware"
    build_case_bundle(s_dir, sess_id, output_path=bundle_path)

    # Stage import sessions directory
    import_sessions = tmp_path / "imported_sessions"
    original_sess_dir = settings.SESSIONS_DIR
    object.__setattr__(settings, "SESSIONS_DIR", import_sessions)

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            bundle_bytes = bundle_path.read_bytes()
            resp = await client.post(
                "/api/v1/vault/import/bundle",
                files={"file": (f"{sess_id}.openware", io.BytesIO(bundle_bytes), "application/gzip")},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["success"] is True
            assert data["session_id"] == sess_id
            assert data["vault_indexed"] is True

            # Verify indexed in vault
            entry = vault.get_entry(sess_id)
            assert entry is not None
            assert entry.sample_name == "malicious_stealer.sh"

            # Test importing a tampered file returns 400 Bad Request
            bad_bytes = b"not_a_valid_gzip_bundle"
            bad_resp = await client.post(
                "/api/v1/vault/import/bundle",
                files={"file": ("corrupt.openware", io.BytesIO(bad_bytes), "application/gzip")},
            )
            assert bad_resp.status_code in (400, 500)
    finally:
        object.__setattr__(settings, "SESSIONS_DIR", original_sess_dir)


@pytest.mark.asyncio
async def test_defanged_sample_carving_endpoint(sample_session_dir):
    """Test downloading the original sample defanged with 0644 permissions and .malware extension."""
    from app.api.sessions import get_manager
    sess_id, s_dir, _ = sample_session_dir
    original_sess_dir = settings.SESSIONS_DIR
    object.__setattr__(settings, "SESSIONS_DIR", s_dir.parent)
    manager = get_manager()
    orig_mgr_dir = manager._sessions_dir
    manager._sessions_dir = s_dir.parent

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.get(f"/api/v1/sessions/{sess_id}/sample")
            assert resp.status_code == 200
            assert resp.headers["content-type"] == "application/octet-stream"
            assert resp.headers["content-disposition"].endswith('.malware"')
            assert b"stealing credentials" in resp.content

            # Test 404 for non-existent session
            resp_404 = await client.get("/api/v1/sessions/non_existent_session_id_999/sample")
            assert resp_404.status_code == 404
    finally:
        manager._sessions_dir = orig_mgr_dir
        object.__setattr__(settings, "SESSIONS_DIR", original_sess_dir)

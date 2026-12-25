"""Wave 54 tests: Case bundle tar/path/size hardening, full-fidelity notes roundtrip, and vault containment."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.db.audit import AuditLogger
from app.db.vault import ThreatVault
from app.main import app
from app.reporting import case_bundle
from app.reporting.case_bundle import (
    _compute_manifest_signature,
    build_case_bundle,
    import_case_bundle,
    verify_case_bundle,
)


def _create_signed_custom_tar(
    out_path: Path,
    session_id: str,
    files: dict[str, bytes],
    *,
    extra_members: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
    secret_key: str | None = None,
) -> Path:
    """Helper to craft a custom signed .openware gzip archive for security edge-case tests."""
    sk = secret_key or settings.BUNDLE_SIGNING_KEY
    files_map = {
        name: {
            "sha256": hashlib.sha256(content).hexdigest(),
            "size_bytes": len(content),
        }
        for name, content in files.items()
    }
    manifest = {
        "openware_version": "1.0",
        "bundle_id": f"bundle_{session_id}",
        "session_id": session_id,
        "files": files_map,
        "signature": _compute_manifest_signature(files_map, sk),
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")

    with tarfile.open(out_path, "w:gz") as tar:
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(manifest_bytes)
        tar.addfile(m_info, io.BytesIO(manifest_bytes))

        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))

        for extra_info, extra_data in extra_members or []:
            if extra_data is not None:
                tar.addfile(extra_info, io.BytesIO(extra_data))
            else:
                tar.addfile(extra_info)

    return out_path


@pytest.fixture
def isolated_storage(tmp_path: Path):
    """Isolate ThreatVault, AuditLogger, and SESSIONS_DIR cleanly per test."""
    db_path = tmp_path / "wave54_vault.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    orig_vault = settings.VAULT_DB_PATH
    orig_sessions = settings.SESSIONS_DIR
    orig_env_db = os.environ.get("MALVIM_VAULT_DB_PATH")

    os.environ["MALVIM_VAULT_DB_PATH"] = str(db_path)
    object.__setattr__(settings, "VAULT_DB_PATH", db_path)
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)
    ThreatVault.reset_instance()
    AuditLogger.reset_instance()

    from app.api.sessions import get_manager
    mgr = get_manager()
    orig_mgr_dir = mgr._sessions_dir
    mgr._sessions_dir = sessions_dir

    vault = ThreatVault.get_instance(db_path=db_path)
    audit = AuditLogger.get_instance(db_path=db_path)

    yield tmp_path, sessions_dir, db_path, vault, audit

    mgr._sessions_dir = orig_mgr_dir
    ThreatVault.reset_instance()
    AuditLogger.reset_instance()
    object.__setattr__(settings, "VAULT_DB_PATH", orig_vault)
    object.__setattr__(settings, "SESSIONS_DIR", orig_sessions)
    if orig_env_db is None:
        os.environ.pop("MALVIM_VAULT_DB_PATH", None)
    else:
        os.environ["MALVIM_VAULT_DB_PATH"] = orig_env_db


def test_case_bundle_rejects_traversal_symlinks_undeclared_and_tarbomb(
    isolated_storage, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path, sessions_dir, db_path, _, _ = isolated_storage
    outside_sentinel = tmp_path / "escape_dir"
    outside_sentinel.mkdir()

    # 1. Malicious session_id escape attempt
    bad_sid_bundle = _create_signed_custom_tar(
        tmp_path / "bad_sid.openware",
        session_id="../escape_dir",
        files={"report.json": b'{"session_id":"../escape_dir"}'},
    )
    ok, _, errs = verify_case_bundle(bad_sid_bundle)
    assert ok is False
    assert any("session_id" in e for e in errs)
    with pytest.raises(ValueError):
        import_case_bundle(bad_sid_bundle, sessions_dir, vault_db_path=db_path)
    assert not (outside_sentinel / "report.json").exists()

    # 2. Traversal filename in tar member
    bad_member_bundle = _create_signed_custom_tar(
        tmp_path / "bad_member.openware",
        session_id="sess_w54_trav",
        files={"../../escape_dir/pwn.txt": b"pwn"},
    )
    ok2, _, errs2 = verify_case_bundle(bad_member_bundle)
    assert ok2 is False
    assert any("traversal" in e.lower() for e in errs2)
    with pytest.raises(ValueError):
        import_case_bundle(bad_member_bundle, sessions_dir, vault_db_path=db_path)

    # 3. Symlink member rejected
    sym_info = tarfile.TarInfo("artifacts/evil_link")
    sym_info.type = tarfile.SYMTYPE
    sym_info.linkname = "/etc/passwd"
    sym_bundle = _create_signed_custom_tar(
        tmp_path / "sym.openware",
        session_id="sess_w54_sym",
        files={"report.json": b'{"session_id":"sess_w54_sym"}'},
        extra_members=[(sym_info, None)],
    )
    ok3, _, errs3 = verify_case_bundle(sym_bundle)
    assert ok3 is False
    assert any("symlink" in e.lower() for e in errs3)
    with pytest.raises(ValueError):
        import_case_bundle(sym_bundle, sessions_dir, vault_db_path=db_path)

    # 4. Hardlink member rejected
    lnk_info = tarfile.TarInfo("artifacts/evil_hardlink")
    lnk_info.type = tarfile.LNKTYPE
    lnk_info.linkname = "report.json"
    lnk_bundle = _create_signed_custom_tar(
        tmp_path / "lnk.openware",
        session_id="sess_w54_lnk",
        files={"report.json": b'{"session_id":"sess_w54_lnk"}'},
        extra_members=[(lnk_info, None)],
    )
    ok4, _, errs4 = verify_case_bundle(lnk_bundle)
    assert ok4 is False
    assert any("symlink or hardlink" in e.lower() for e in errs4)
    with pytest.raises(ValueError):
        import_case_bundle(lnk_bundle, sessions_dir, vault_db_path=db_path)

    # 5. Undeclared regular file rejected even alongside valid manifest
    undecl_info = tarfile.TarInfo("artifacts/extra_unlisted.txt")
    undecl_bytes = b"sneaky"
    undecl_info.size = len(undecl_bytes)
    undecl_bundle = _create_signed_custom_tar(
        tmp_path / "undeclared.openware",
        session_id="sess_w54_undecl",
        files={"report.json": b'{"session_id":"sess_w54_undecl"}'},
        extra_members=[(undecl_info, undecl_bytes)],
    )
    ok5, _, errs5 = verify_case_bundle(undecl_bundle)
    assert ok5 is False
    assert any("Undeclared" in e for e in errs5)

    # 6. Decompression / uncompressed limit overflow (tar bomb protection)
    bomb_bundle = _create_signed_custom_tar(
        tmp_path / "bomb.openware",
        session_id="sess_w54_bomb",
        files={"report.json": b"A" * 4096},
    )
    monkeypatch.setattr(case_bundle, "MAX_BUNDLE_UNCOMPRESSED_BYTES", 1024)
    monkeypatch.setattr(case_bundle, "MAX_BUNDLE_MEMBER_BYTES", 1024)
    ok6, _, errs6 = verify_case_bundle(bomb_bundle)
    assert ok6 is False
    assert any("size limit" in e.lower() for e in errs6)
    with pytest.raises(ValueError):
        import_case_bundle(bomb_bundle, sessions_dir, vault_db_path=db_path)


@pytest.mark.asyncio
async def test_vault_containment_and_upload_bounds(
    isolated_storage, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.api.vault as vault_api

    tmp_path, sessions_dir, _, vault, _ = isolated_storage
    outside_dir = tmp_path / "outside_victim"
    outside_dir.mkdir()
    (outside_dir / "keep.txt").write_text("do-not-delete", encoding="utf-8")

    # Insert decoy DB row with unsafe ID to verify delete/batch_delete never touches filesystem outside SESSIONS_DIR
    with vault._connect() as conn:
        conn.execute(
            "INSERT INTO sessions (session_id, created_at, created_at_iso, sample_name, sample_sha256, os_profile, verdict_score, verdict_severity) "
            "VALUES (?, 1.0, '2026-01-01T00:00:00Z', 's.sh', 'abc', 'linux_alpine', 10, 'CLEAN')",
            ("../outside_victim",),
        )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Invalid single delete returns 400
        del_bad = await client.delete("/api/v1/vault/bad$session_id")
        assert del_bad.status_code == 400

        # Batch delete rejects traversal session_id cleanly & preserves outside_victim
        batch_resp = await client.post(
            "/api/v1/vault/batch/delete",
            json={"session_ids": ["../outside_victim"]},
        )
        assert batch_resp.status_code == 200
        assert "../outside_victim" in batch_resp.json()["failed_sessions"]
        assert (outside_dir / "keep.txt").exists()

        # Upload oversize returns 413
        monkeypatch.setattr(vault_api, "MAX_BUNDLE_UPLOAD_BYTES", 256)
        big_resp = await client.post(
            "/api/v1/vault/import/bundle",
            files={"file": ("oversize.openware", io.BytesIO(b"X" * 512), "application/gzip")},
        )
        assert big_resp.status_code == 413

    # RBAC check when AUTH_ENABLED=true and bypass=0
    orig_auth_enabled = settings.AUTH_ENABLED
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")
    object.__setattr__(settings, "AUTH_ENABLED", True)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            unauth_resp = await client.post(
                "/api/v1/vault/import/bundle",
                files={"file": ("unauth.openware", io.BytesIO(b"123"), "application/gzip")},
            )
            assert unauth_resp.status_code == 401
    finally:
        object.__setattr__(settings, "AUTH_ENABLED", orig_auth_enabled)


@pytest.mark.asyncio
async def test_notes_and_events_full_roundtrip_export_import_and_pdf(
    isolated_storage, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path, sessions_dir, db_path, vault, audit = isolated_storage
    sid = "sess_w54_roundtrip_01"
    s_dir = sessions_dir / sid
    s_dir.mkdir(parents=True)

    # Seed report.json with events/timeline, honey_vault, and Archive into ThreatVault WITH an analyst note,
    # keeping notes.json ABSENT from s_dir initially to verify export materializes notes from Vault!
    sample_sha = hashlib.sha256(b"w54 payload bytes").hexdigest()
    note_payload = {
        "id": "note_w54_01",
        "session_id": sid,
        "created_at": "2026-12-25T05:00:00+00:00",
        "author": "wave54_analyst",
        "title": "Wave 54 Portable Case Note",
        "content": "Confirmed Honey-Vault access and HTTP C2 beacon before bundle export.",
        "tags": ["wave54", "c2"],
        "severity": "high",
        "timestamp_anchor": "T+11.2s",
    }
    report_data = {
        "session_id": sid,
        "generated_at": "2026-12-25T05:00:00Z",
        "os_profile": "linux_alpine",
        "sample": {
            "name": "w54_sample.sh",
            "hashes": {"sha256": sample_sha, "md5": "00112233445566778899aabbccddeeff"},
            "size_bytes": 17,
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 95,
            "confidence": 0.94,
            "extractedConfigs": None,
            "detectedSignatures": ["Honey-Vault AWS Breach"],
            "mitreTechniques": [{"id": "T1552.001", "name": "Credentials In Files", "tactic": "Credential Access", "count": 1}],
        },
        "timeline": [
            {
                "event_id": "ev_1",
                "session_id": sid,
                "timestamp": 1700000000.0,
                "source": "strace",
                "category": "file",
                "action": "openat",
                "severity": "high",
                "actor": {"pid": 101, "exe": "/bin/cat", "cmdline": "cat /root/.aws/credentials"},
                "target": {"path": "/root/.aws/credentials"},
                "tags": ["mitre:T1552.001"],
                "details": {},
            }
        ],
        "network_sinks": [
            {
                "protocol": "http",
                "request": "GET http://198.51.100.77/gate.php HTTP/1.1",
                "status": "sinked",
                "headers": {"host": "198.51.100.77"},
                "process_name": "curl",
            }
        ],
        "iocs": {"ips": ["198.51.100.77"], "domains": [], "urls": ["http://198.51.100.77/gate.php"]},
        "honey_vault": {
            "breached": True,
            "total_breaches": 1,
            "breaches": [
                {
                    "decoy_name": "Decoy AWS Production Keys",
                    "target": "/root/.aws/credentials",
                    "pid": 101,
                    "process": "cat",
                    "mitre": "T1552.001",
                }
            ],
        },
        "notes": [note_payload],
    }
    (s_dir / "report.json").write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    vault.archive_report_data(report_data, json_path=str(s_dir / "report.json"))
    assert not (s_dir / "notes.json").exists()

    orig_auth_enabled = settings.AUTH_ENABLED
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")
    object.__setattr__(settings, "AUTH_ENABLED", True)

    transport = ASGITransport(app=app)
    headers = {"X-API-Key": settings.ANALYST_API_KEY}

    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Export .openware bundle via API (should materialize notes.json from Vault)
            export_resp = await client.get(f"/api/v1/sessions/{sid}/export/bundle", headers=headers)
            assert export_resp.status_code == 200
            bundle_bytes = export_resp.content

            bundle_tmp = tmp_path / f"{sid}_downloaded.openware"
            bundle_tmp.write_bytes(bundle_bytes)
            with tarfile.open(bundle_tmp, "r:gz") as tf:
                names = [m.name for m in tf.getmembers()]
                assert "notes.json" in names

            # 2. Wipe both session_dir and Vault row
            del_resp = await client.delete(f"/api/v1/vault/{sid}", headers=headers)
            assert del_resp.status_code == 200
            assert vault.get_entry(sid) is None
            assert not s_dir.exists()

            # 3. Re-import exported .openware via POST /api/v1/vault/import/bundle
            imp_resp = await client.post(
                "/api/v1/vault/import/bundle",
                headers=headers,
                files={"file": (f"{sid}.openware", io.BytesIO(bundle_bytes), "application/gzip")},
            )
            assert imp_resp.status_code == 200
            imp_data = imp_resp.json()
            assert imp_data["success"] is True
            assert imp_data["vault_indexed"] is True
            assert "notes.json" in imp_data["files_extracted"]

            # Verify AuditLogger recorded attribution
            audit_rows = audit.get_recent(limit=20)
            assert any(
                row["action"] == "import_case_bundle" and row["user_id"] == "analyst_api_user"
                for row in audit_rows
            )

            # Verify ThreatVault full_bundle preserves both events & notes
            reindexed = vault.get_entry(sid, include_bundle=True)
            assert reindexed is not None
            assert len(reindexed.full_bundle.get("events", [])) == 1
            assert len(reindexed.full_bundle.get("notes", [])) == 1
            assert reindexed.full_bundle["notes"][0]["title"] == "Wave 54 Portable Case Note"

            # 4. Delete session_dir AGAIN so only SQLite ThreatVault remains!
            shutil.rmtree(s_dir)
            assert not s_dir.exists()

            notes_resp = await client.get(f"/api/v1/sessions/{sid}/notes", headers=headers)
            assert notes_resp.status_code == 200
            notes_list = notes_resp.json()["notes"]
            assert len(notes_list) == 1
            assert notes_list[0]["title"] == "Wave 54 Portable Case Note"
            assert notes_list[0]["author"] == "wave54_analyst"

            pdf_resp = await client.get(f"/api/v1/sessions/{sid}/report.pdf", headers=headers)
            assert pdf_resp.status_code == 200
            assert pdf_resp.content.startswith(b"%PDF-")

            if shutil.which("pdftotext"):
                pdf_text = subprocess.run(
                    ["pdftotext", "-", "-"],
                    input=pdf_resp.content,
                    capture_output=True,
                    check=True,
                ).stdout.decode("utf-8")
                assert "Wave 54 Portable Case Note" in pdf_text
                assert "wave54_analyst" in pdf_text
    finally:
        object.__setattr__(settings, "AUTH_ENABLED", orig_auth_enabled)

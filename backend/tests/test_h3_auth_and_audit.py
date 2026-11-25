"""Unit and Integration Tests for Phase H3: SOC Analyst Authentication, RBAC, and Immutable Audit Log.

Validates:
1. API Key & JWT Bearer Token dual-mode authentication.
2. RBAC role enforcement (Analyst vs Administrator privileges).
3. Protection of destructive endpoints (/vault/clear, /clean_storage, /reap_zombies).
4. Append-only SQLite audit log with cryptographic HMAC-SHA256 signature verification.
5. Detection of tampered audit log records.
6. End-to-end multipart detonation integration guard ensuring 201 Created.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.sessions import OS_BASE_IMAGES, set_manager
from app.core.auth import User, create_access_token, decode_access_token
from app.core.config import settings
from app.db.audit import AuditLogger, compute_audit_hmac
from app.db.vault import ThreatVault
from app.hypervisor.models import OSProfile
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app

EICAR_PAYLOAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def temp_h3_env():
    """Create an isolated test environment with temporary directory and mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_h3_"))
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

    # Patch base image for linux_alpine
    with patch.dict(OS_BASE_IMAGES, {OSProfile.LINUX_ALPINE: base_img}):
        yield tmpdir, base_img, manager

    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_detonate_sample_endpoint_e2e(temp_h3_env):
    """End-to-End integration test executing POST /sessions/detonate via AsyncClient."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {
            "file": ("test_payload.elf", io.BytesIO(EICAR_PAYLOAD), "application/octet-stream")
        }
        data = {
            "timeout_sec": "120",
            "os_profile": "linux_alpine",
            "ram_mb": "512",
        }

        resp = await client.post(
            "/api/v1/sessions/detonate",
            files=files,
            data=data,
            headers={"X-API-Key": settings.ANALYST_API_KEY},
        )
        assert resp.status_code == 201, f"Expected 201 Created, got {resp.status_code}: {resp.text}"
        res_json = resp.json()

        assert res_json["status"] in ("detonating", "queued")
        assert "session_id" in res_json
        assert res_json["session_id"].startswith("sess_det_")
        assert "sample_metadata" in res_json
        assert res_json["sample_metadata"]["name"] == "test_payload.elf"
        assert "vnc_url" in res_json


@pytest.mark.asyncio
async def test_auth_api_key_and_jwt_roles():
    """Verify dual-mode authentication: API Key and JWT token role mapping."""
    # 1. JWT creation and verification
    analyst_token = create_access_token(user_id="analyst_jane", role="analyst")
    admin_token = create_access_token(user_id="admin_john", role="admin")

    decoded_analyst = decode_access_token(analyst_token)
    assert decoded_analyst["sub"] == "analyst_jane"
    assert decoded_analyst["role"] == "analyst"

    decoded_admin = decode_access_token(admin_token)
    assert decoded_admin["sub"] == "admin_john"
    assert decoded_admin["role"] == "admin"

    # 2. Test Token Exchange Endpoint
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Invalid key -> 401
        res_invalid = await client.post(
            "/api/v1/system/token",
            json={"api_key": "wrong-secret-key"},
        )
        assert res_invalid.status_code == 401

        # Valid analyst key -> returns analyst bearer token
        res_analyst = await client.post(
            "/api/v1/system/token",
            json={"api_key": settings.ANALYST_API_KEY, "user_id": "soc_analyst_1"},
        )
        assert res_analyst.status_code == 200
        analyst_data = res_analyst.json()
        assert analyst_data["role"] == "analyst"
        assert "access_token" in analyst_data

        # Valid admin key -> returns admin bearer token
        res_admin = await client.post(
            "/api/v1/system/token",
            json={"api_key": settings.ADMIN_API_KEY, "user_id": "soc_lead_admin"},
        )
        assert res_admin.status_code == 200
        admin_data = res_admin.json()
        assert admin_data["role"] == "admin"
        assert "access_token" in admin_data


@pytest.mark.asyncio
async def test_auth_admin_required_endpoints():
    """Verify destructive endpoints reject unauthenticated or analyst keys and require admin."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Disable test bypass to test unauthenticated rejection
        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"

            # 1. No credentials -> 401 Unauthorized
            res_no_auth = await client.delete("/api/v1/vault/clear")
            assert res_no_auth.status_code == 401, f"Expected 401, got {res_no_auth.status_code}"

            res_storage_no_auth = await client.post("/api/v1/system/clean_storage")
            assert res_storage_no_auth.status_code == 401

            # 2. Analyst API Key -> 403 Forbidden
            analyst_headers = {"X-API-Key": settings.ANALYST_API_KEY}
            res_analyst = await client.delete("/api/v1/vault/clear", headers=analyst_headers)
            assert res_analyst.status_code == 403, f"Expected 403, got {res_analyst.status_code}"
            assert "Administrator privileges required" in res_analyst.json().get("detail", "")

            res_storage_analyst = await client.post("/api/v1/system/clean_storage", headers=analyst_headers)
            assert res_storage_analyst.status_code == 403

            res_reap_analyst = await client.post("/api/v1/system/reap_zombies", headers=analyst_headers)
            assert res_reap_analyst.status_code == 403

            # 3. Analyst Bearer JWT -> 403 Forbidden
            analyst_jwt = create_access_token(user_id="test_analyst", role="analyst")
            jwt_analyst_headers = {"Authorization": f"Bearer {analyst_jwt}"}
            res_jwt_analyst = await client.delete("/api/v1/vault/clear", headers=jwt_analyst_headers)
            assert res_jwt_analyst.status_code == 403

            # 4. Admin API Key -> 200 OK
            admin_headers = {"X-API-Key": settings.ADMIN_API_KEY}
            res_admin_clear = await client.delete("/api/v1/vault/clear", headers=admin_headers)
            assert res_admin_clear.status_code == 200
            assert res_admin_clear.json()["success"] is True

            res_admin_storage = await client.post("/api/v1/system/clean_storage", headers=admin_headers)
            assert res_admin_storage.status_code == 200
            assert res_admin_storage.json()["success"] is True

            # 5. Admin Bearer JWT -> 200 OK
            admin_jwt = create_access_token(user_id="test_admin", role="admin")
            jwt_admin_headers = {"Authorization": f"Bearer {admin_jwt}"}
            res_jwt_admin = await client.delete("/api/v1/vault/clear", headers=jwt_admin_headers)
            assert res_jwt_admin.status_code == 200
            assert res_jwt_admin.json()["success"] is True
        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)


def test_audit_log_hmac_tamper_detection(tmp_path):
    """Verify HMAC-SHA256 signature calculation, storage, and cryptographic tamper detection."""
    test_db = tmp_path / "test_audit_vault.db"
    logger = AuditLogger(db_path=test_db)

    # 1. Log three events
    entry1 = logger.log(
        user_id="analyst_bob",
        role="analyst",
        action="detonate_file",
        endpoint="/api/v1/sessions/detonate",
        status_code=201,
        target_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    entry2 = logger.log(
        user_id="admin_alice",
        role="admin",
        action="clear_vault",
        endpoint="/api/v1/vault/clear",
        status_code=200,
    )

    assert entry1["verified"] is True
    assert entry2["verified"] is True
    assert len(entry1["hmac_signature"]) == 64

    # 2. Verify recent logs
    recent = logger.get_recent(limit=10)
    assert len(recent) == 2
    assert all(r["verified"] is True for r in recent)

    # 3. Simulate database tampering (an attacker modifies the status code or action in SQLite)
    with logger._connect() as conn:
        conn.execute("UPDATE audit_logs SET status_code = 500 WHERE id = ?", (entry1["id"],))

    # 4. Verify tampering is detected immediately
    tamper_report = logger.tamper_check_all()
    assert tamper_report["all_verified"] is False
    assert tamper_report["tampered_records_count"] == 1
    assert entry1["id"] in tamper_report["tampered_ids"]

    # 5. Check get_recent reflects verified = False for tampered record
    recent_after_tamper = logger.get_recent(limit=10)
    tampered_entry = next(r for r in recent_after_tamper if r["id"] == entry1["id"])
    untampered_entry = next(r for r in recent_after_tamper if r["id"] == entry2["id"])
    assert tampered_entry["verified"] is False
    assert untampered_entry["verified"] is True


@pytest.mark.asyncio
async def test_system_audit_logs_endpoint():
    """Verify GET /api/v1/system/audit_logs returns verified logs and requires admin."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Pre-seed an audit log entry
        audit_logger = AuditLogger.get_instance()
        audit_logger.log(
            user_id="test_analyst",
            role="analyst",
            action="view_report",
            endpoint="/api/v1/reports/sess_demo",
            status_code=200,
        )

        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"

            # Analyst key is rejected with 403
            res_analyst = await client.get(
                "/api/v1/system/audit_logs",
                headers={"X-API-Key": settings.ANALYST_API_KEY},
            )
            assert res_analyst.status_code == 403

            # Admin key succeeds with 200
            res_admin = await client.get(
                "/api/v1/system/audit_logs",
                headers={"X-API-Key": settings.ADMIN_API_KEY},
            )
            assert res_admin.status_code == 200
            data = res_admin.json()
            assert data["status"] == "ok"
            assert data["total"] >= 1
            assert "audit_logs" in data
            assert isinstance(data["audit_logs"], list)
            assert data["audit_logs"][0]["verified"] is True
        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)

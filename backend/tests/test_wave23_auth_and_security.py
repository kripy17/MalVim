"""Tests for Wave 23 Auth Bypass Fix, Cluster Key RBAC Locking & Isolation."""

import os
import pytest
from httpx import ASGITransport, AsyncClient

from app.auth.rbac import UserRole, global_api_key_manager
from app.core.auth import decode_access_token
from app.core.config import settings
from app.main import app


@pytest.mark.asyncio
async def test_token_endpoint_rejects_missing_api_key_when_auth_enabled():
    """Verify POST /api/v1/system/token rejects missing/empty api_key with 401 when auth is enforced."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"

            # 1. Completely missing api_key with user_id -> 401 (no free analyst JWT)
            res_missing = await client.post(
                "/api/v1/system/token",
                json={"user_id": "attacker_x"},
            )
            assert res_missing.status_code == 401, f"Expected 401, got {res_missing.status_code}"

            # 2. Empty / whitespace api_key -> 401
            res_empty = await client.post(
                "/api/v1/system/token",
                json={"user_id": "attacker_x", "api_key": "   "},
            )
            assert res_empty.status_code == 401

            # 3. Invalid api_key -> 401
            res_invalid = await client.post(
                "/api/v1/system/token",
                json={"user_id": "attacker_x", "api_key": "ow_live_fake_key_000"},
            )
            assert res_invalid.status_code == 401

            # 4. Scoped key in global_api_key_manager exchanges cleanly
            raw_token, rec = global_api_key_manager.generate_key(
                tenant_id="default",
                role=UserRole.ANALYST,
                name="Wave23 Scoped Test Key",
                live_mode=False,
            )
            res_scoped = await client.post(
                "/api/v1/system/token",
                json={"api_key": raw_token, "user_id": "scoped_analyst"},
            )
            assert res_scoped.status_code == 200
            data = res_scoped.json()
            assert data["role"] == "analyst"
            decoded = decode_access_token(data["access_token"])
            assert decoded["sub"] == "scoped_analyst"
            assert decoded["role"] == "analyst"
            global_api_key_manager.revoke_key(rec.key_id)

        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)


@pytest.mark.asyncio
async def test_cluster_keys_require_admin_role():
    """Verify GET/POST/DELETE /api/v1/cluster/keys enforce require_admin (401 unauth, 403 analyst, 200 admin)."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"

            # 1. Unauthenticated -> 401
            res_list_unauth = await client.get("/api/v1/cluster/keys")
            assert res_list_unauth.status_code == 401

            res_create_unauth = await client.post(
                "/api/v1/cluster/keys",
                json={"name": "Unauthorized Key", "role": "analyst"},
            )
            assert res_create_unauth.status_code == 401

            res_del_unauth = await client.delete("/api/v1/cluster/keys/key_fake_123")
            assert res_del_unauth.status_code == 401

            # 2. Analyst credentials -> 403 Forbidden (must be admin)
            analyst_headers = {"X-API-Key": settings.ANALYST_API_KEY}
            res_list_analyst = await client.get("/api/v1/cluster/keys", headers=analyst_headers)
            assert res_list_analyst.status_code == 403

            res_create_analyst = await client.post(
                "/api/v1/cluster/keys",
                json={"name": "Analyst Attempt", "role": "analyst"},
                headers=analyst_headers,
            )
            assert res_create_analyst.status_code == 403

            res_del_analyst = await client.delete("/api/v1/cluster/keys/key_fake_123", headers=analyst_headers)
            assert res_del_analyst.status_code == 403

            # 3. Admin credentials -> 200 / 201 Allowed
            admin_headers = {"X-API-Key": settings.ADMIN_API_KEY}
            res_list_admin = await client.get("/api/v1/cluster/keys", headers=admin_headers)
            assert res_list_admin.status_code == 200
            assert isinstance(res_list_admin.json(), list)

            res_create_admin = await client.post(
                "/api/v1/cluster/keys",
                json={"name": "Wave23 Admin Created", "role": "analyst"},
                headers=admin_headers,
            )
            assert res_create_admin.status_code == 201
            key_id = res_create_admin.json()["key_id"]

            res_del_admin = await client.delete(f"/api/v1/cluster/keys/{key_id}", headers=admin_headers)
            assert res_del_admin.status_code == 200
            assert res_del_admin.json()["status"] == "revoked"

        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)

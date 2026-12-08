"""Tests for Security & RBAC Hardening, SSRF Prevention & CORS Configuration (Wave 20)."""

import os
import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.main import app


@pytest.mark.asyncio
async def test_destructive_endpoints_reject_unauthenticated():
    """Verify high-risk mutating/destructive endpoints reject requests without valid credentials when auth is enforced."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            # Enforce authentication
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"

            # 1. DELETE /vault/{session_id}
            res_del_vault = await client.delete("/api/v1/vault/sess_test_123")
            assert res_del_vault.status_code == 401, f"Expected 401, got {res_del_vault.status_code}"

            # 2. POST /vault/batch_delete
            res_batch = await client.post("/api/v1/vault/batch_delete", json={"session_ids": ["s1"]})
            assert res_batch.status_code == 401

            # 3. POST /vault/prune
            res_prune = await client.post("/api/v1/vault/prune", json={})
            assert res_prune.status_code == 401

            # 4. DELETE /vault/retro_hunt/history
            res_retro = await client.delete("/api/v1/vault/retro_hunt/history")
            assert res_retro.status_code == 401

            # 5. DELETE /cluster/tasks/{task_id}
            res_cluster_cancel = await client.delete("/api/v1/cluster/tasks/task_123")
            assert res_cluster_cancel.status_code == 401

            # 6. POST /cluster/harvester/poll
            res_harvester_poll = await client.post("/api/v1/cluster/harvester/poll")
            assert res_harvester_poll.status_code == 401

            # 7. POST /system/siem/test
            res_siem_test = await client.post(
                "/api/v1/system/siem/test",
                json={"target": "splunk", "config": {"endpoint": "https://splunk.test:8088"}},
            )
            assert res_siem_test.status_code == 401

            # 8. Invalid API Key returns 401
            invalid_headers = {"X-API-Key": "completely-invalid-key-token"}
            res_invalid = await client.post(
                "/api/v1/system/siem/test",
                json={"target": "splunk", "config": {"endpoint": "https://splunk.test:8088"}},
                headers=invalid_headers,
            )
            assert res_invalid.status_code == 401
            assert "Invalid API Key" in res_invalid.json().get("detail", "")

        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)


@pytest.mark.asyncio
async def test_destructive_endpoints_accept_valid_credentials():
    """Verify protected endpoints accept valid analyst or admin keys when auth is enforced."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        old_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        try:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"
            analyst_headers = {"X-API-Key": settings.ANALYST_API_KEY}

            # Valid analyst key on /system/siem/test
            res = await client.post(
                "/api/v1/system/siem/test",
                json={
                    "target": "splunk",
                    "config": {
                        "endpoint": "https://splunk.corp.local:8088/services/collector/event",
                        "api_key": "secops-splunk-hec-token",
                    },
                },
                headers=analyst_headers,
            )
            assert res.status_code == 200
            assert res.json()["status"] == "ok"

            # Valid analyst key on /cluster/harvester/poll
            res_poll = await client.post(
                "/api/v1/cluster/harvester/poll",
                headers=analyst_headers,
            )
            assert res_poll.status_code == 200

        finally:
            if old_bypass is not None:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = old_bypass
            else:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)


@pytest.mark.asyncio
async def test_siem_ssrf_and_invalid_scheme_prevention():
    """Verify POST /api/v1/system/siem/test rejects local file schemes, gopher, and invalid URLs with 400."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Local file scheme
        res_file = await client.post(
            "/api/v1/system/siem/test",
            json={"target": "splunk", "config": {"endpoint": "file:///etc/passwd"}},
        )
        assert res_file.status_code == 400
        assert "Only HTTP and HTTPS are permitted" in res_file.json().get("detail", "")

        # 2. Gopher scheme
        res_gopher = await client.post(
            "/api/v1/system/siem/test",
            json={"target": "splunk", "config": {"endpoint": "gopher://127.0.0.1:6379"}},
        )
        assert res_gopher.status_code == 400
        assert "Only HTTP and HTTPS are permitted" in res_gopher.json().get("detail", "")

        # 3. Missing endpoint
        res_empty = await client.post(
            "/api/v1/system/siem/test",
            json={"target": "splunk", "config": {"endpoint": ""}},
        )
        assert res_empty.status_code == 400
        assert "Endpoint URL is required" in res_empty.json().get("detail", "")


def test_cors_configuration_env_override(monkeypatch):
    """Verify CORS origins respect OPENWARE_CORS_ORIGINS environment variable."""
    # Default behavior: explicit loopback origins only (no wildcard with allow_credentials=True)
    monkeypatch.delenv("OPENWARE_CORS_ORIGINS", raising=False)
    assert "http://localhost:5173" in settings.cors_origins
    assert "http://127.0.0.1:8000" in settings.cors_origins
    assert "*" not in settings.cors_origins

    # Explicit override
    monkeypatch.setenv("OPENWARE_CORS_ORIGINS", "https://soc.enterprise.corp, https://analyst.enterprise.corp")
    assert settings.cors_origins == [
        "https://soc.enterprise.corp",
        "https://analyst.enterprise.corp",
    ]

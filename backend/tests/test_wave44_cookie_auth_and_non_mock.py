"""Wave 44 Tests: Cookie-First Web Auth Flow & Non-Mock Integration Defaults.

Validates:
1. POST /api/v1/system/token issues HttpOnly cookie `openware_access_token`;
   GET /api/v1/system/auth/me returns cookie-authenticated metadata cleanly (200 OK
   with authenticated=False when logged out instead of triggering 401 noise);
   POST /api/v1/system/logout deletes the cookie and revokes access to protected routes.
2. global_threat_harvester defaults to use_mock_feed=False, records offline state cleanly
   without fabricating fake samples when upstream feeds are unreachable, and preserves
   opt-in ThreatHarvester(use_mock_feed=True) behavior.
3. CapeV2Adapter._build_mock_windows_report tags synthetic fallback with is_mock=True and
   source='synthetic_fallback'.
4. Frontend authClient.ts never stores raw apiKey in localStorage during exchangeApiKeyForToken,
   and YaraGeneratorModal.tsx contains no hardcoded standby mock rule (e.g. 198.51.100.99).
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.adapters.capev2 import CapeV2Adapter, CapeV2Config
from app.core.config import settings
from app.harvester.threat_harvester import ThreatHarvester, global_threat_harvester
from app.main import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _without_auth_bypass():
    class _Ctx:
        def __enter__(self):
            self.prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
            self.prev_auth_enabled = settings.AUTH_ENABLED
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"
            object.__setattr__(settings, "AUTH_ENABLED", True)
            return self

        def __exit__(self, exc_type, exc, tb):
            object.__setattr__(settings, "AUTH_ENABLED", self.prev_auth_enabled)
            if self.prev_bypass is None:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
            else:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = self.prev_bypass

    return _Ctx()


@pytest.mark.asyncio
async def test_wave44_cookie_login_introspection_and_logout():
    """Verify /system/token -> /system/auth/me -> /vault -> /system/logout lifecycle."""
    transport = ASGITransport(app=app)
    with _without_auth_bypass():
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Anonymous /auth/me returns 200 authenticated=False without 401 noise
            r_anon = await client.get("/api/v1/system/auth/me")
            assert r_anon.status_code == 200
            anon_data = r_anon.json()
            assert anon_data["authenticated"] is False
            assert anon_data["auth_enabled"] is True
            assert anon_data["role"] is None

            # 2. Protected /vault rejects anonymous caller
            r_vault_anon = await client.get("/api/v1/vault")
            assert r_vault_anon.status_code == 401

            # 3. Token exchange sets HttpOnly cookie & populates /system/auth/me
            r_tok = await client.post(
                "/api/v1/system/token",
                json={"api_key": settings.ADMIN_API_KEY, "user_id": "wave44_cookie_admin"},
            )
            assert r_tok.status_code == 200
            assert "openware_access_token" in r_tok.cookies
            client.cookies.set("openware_access_token", r_tok.cookies["openware_access_token"])

            r_me = await client.get("/api/v1/system/auth/me")
            assert r_me.status_code == 200
            me_data = r_me.json()
            assert me_data["authenticated"] is True
            assert me_data["user_id"] == "wave44_cookie_admin"
            assert me_data["role"] == "admin"

            r_vault_ok = await client.get("/api/v1/vault")
            assert r_vault_ok.status_code == 200

            # 4. Logout clears cookie & revokes protected access
            r_out = await client.post("/api/v1/system/logout")
            assert r_out.status_code == 200
            assert r_out.json()["authenticated"] is False
            client.cookies.clear()

            r_me_after = await client.get("/api/v1/system/auth/me")
            assert r_me_after.status_code == 200
            assert r_me_after.json()["authenticated"] is False

            r_vault_after = await client.get("/api/v1/vault")
            assert r_vault_after.status_code == 401


def test_wave44_harvester_non_mock_default_and_offline_resilience():
    """Verify global_threat_harvester defaults to use_mock_feed=False and avoids fake samples offline."""
    assert global_threat_harvester.use_mock_feed is False

    harvester = ThreatHarvester()
    assert harvester.use_mock_feed is False

    with patch.object(httpx.Client, "post", side_effect=httpx.ConnectError("airgapped")):
        samples = harvester.poll_once()

    assert samples == []
    status = harvester.get_status()
    assert status["use_mock_feed"] is False
    assert status["feed_mode"] == "offline"
    assert status["last_error"]
    assert status["samples_harvested_today"] == 0


@pytest.mark.asyncio
async def test_wave44_capev2_synthetic_fallback_tagged():
    """Verify CAPEv2 synthetic fallback explicitly marks info.is_mock=True and source='synthetic_fallback'."""
    adapter = CapeV2Adapter(config=CapeV2Config(mock_mode=True))
    task_id = await adapter.submit_sample(b"MZ\x90\x00" + b"\x00" * 64, filename="sample.exe")
    report = await adapter.get_report(task_id)
    assert report["info"]["is_mock"] is True
    assert report["info"]["source"] == "synthetic_fallback"


def test_wave44_frontend_cookie_first_and_standby_yara_source_hygiene():
    """Verify authClient never stores raw API keys on web login and YaraGeneratorModal omits mock standby rule."""
    auth_client_src = (PROJECT_ROOT / "frontend" / "src" / "utils" / "authClient.ts").read_text(encoding="utf-8")
    assert "apiKey: null" in auth_client_src
    assert "apiKey: apiKey.trim()" not in auth_client_src
    assert "/api/v1/system/auth/me" in auth_client_src
    assert "/api/v1/system/logout" in auth_client_src

    yara_modal_src = (PROJECT_ROOT / "frontend" / "src" / "deck" / "modals" / "YaraGeneratorModal.tsx").read_text(
        encoding="utf-8"
    )
    assert "198.51.100.99" not in yara_modal_src
    assert "powershell.exe -w hidden -enc" not in yara_modal_src
    assert "yara-standby-empty-state" in yara_modal_src

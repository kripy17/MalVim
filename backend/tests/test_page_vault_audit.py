"""Integration Tests for Page 2 Threat Vault Operational Hardening."""

import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.db.vault import ThreatVault, VaultEntry

@pytest.fixture(autouse=True)
def seed_test_vault_entry():
    """Ensure at least one sample entry exists in Threat Vault for testing."""
    vault = ThreatVault.get_instance()
    entry = VaultEntry(
        session_id="sess_vault_audit_test",
        created_at=1700000000.0,
        created_at_iso="2026-11-25T12:00:00Z",
        sample_name="test_ransomware.exe",
        sample_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        sample_md5="d41d8cd98f00b204e9800998ecf8427e",
        sample_size=2048,
        os_profile="Windows 10 Pro 64-bit",
        verdict_score=95,
        verdict_severity="MALICIOUS",
        verdict_confidence=0.98,
        detected_signatures=["WannaCry_Ransomware_Strings", "Process_Injection_T1055"],
        mitre_techniques=[{"id": "T1055", "name": "Process Injection"}],
    )
    vault.archive_entry(entry)
    yield entry


@pytest.mark.asyncio
async def test_vault_screenshot_endpoint_fallback():
    """Verify GET /api/v1/vault/{session_id}/screenshot returns valid PNG for historical session."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/vault/sess_vault_audit_test/screenshot")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "image/png"
        assert len(resp.content) > 100
        # PNG magic bytes
        assert resp.content[:8] == b"\x89PNG\r\n\x1a\n"


@pytest.mark.asyncio
async def test_sessions_screenshot_endpoint_fallback():
    """Verify GET /api/v1/sessions/{session_id}/screenshot returns valid PNG for historical session."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/sessions/sess_vault_audit_test/screenshot")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "image/png"
        assert len(resp.content) > 100
        # PNG magic bytes
        assert resp.content[:8] == b"\x89PNG\r\n\x1a\n"


@pytest.mark.asyncio
async def test_vault_pagination_contract():
    """Verify limit and offset query parameters work as expected."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/vault?limit=10&offset=0")
        assert resp.status_code == 200
        data = resp.json()
        assert "entries" in data
        assert "total" in data
        assert "limit" in data
        assert "offset" in data
        assert data["limit"] == 10
        assert data["offset"] == 0
        assert isinstance(data["entries"], list)
        assert len(data["entries"]) <= 10


@pytest.mark.asyncio
async def test_vault_search_indicators():
    """Verify indexed search query across threat vault."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/vault/search?q=ransomware&limit=10")
        assert resp.status_code == 200
        data = resp.json()
        assert "matches" in data
        assert "count" in data
        assert isinstance(data["matches"], list)

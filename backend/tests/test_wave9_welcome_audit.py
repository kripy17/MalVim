import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app

@pytest.mark.asyncio
async def test_vault_stats_endpoint():
    """Verify GET /api/v1/vault/stats contract for tactical intelligence summary."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/vault/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_detonations" in data
        assert "malicious_count" in data
        assert "suspicious_count" in data
        assert "clean_count" in data
        assert "unique_samples" in data
        assert isinstance(data["total_detonations"], int)
        assert isinstance(data["unique_samples"], int)

@pytest.mark.asyncio
async def test_system_doctor_endpoint():
    """Verify GET /api/v1/system/doctor contract for hardware telemetry footer."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/system/doctor")
        assert resp.status_code == 200
        data = resp.json()
        assert "kvm_available" in data
        assert isinstance(data["kvm_available"], bool)
        assert "free_disk_gb" in data
        assert "checks" in data
        assert isinstance(data["checks"], list)
        if data["checks"]:
            check = data["checks"][0]
            assert "name" in check
            assert "status" in check

@pytest.mark.asyncio
async def test_system_resources_endpoint():
    """Verify GET /api/v1/system/resources contract for live RAM & CPU monitoring."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/system/resources")
        assert resp.status_code == 200
        data = resp.json()
        assert "ram_available_mb" in data
        assert "ram_total_mb" in data
        assert "cpu_percent" in data
        assert data["ram_total_mb"] > 0

@pytest.mark.asyncio
async def test_vault_recent_detonations_endpoint():
    """Verify GET /api/v1/vault?limit=3 returns paginated recent runs."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/v1/vault?limit=3")
        assert resp.status_code == 200
        data = resp.json()
        assert "entries" in data
        assert isinstance(data["entries"], list)
        assert len(data["entries"]) <= 3

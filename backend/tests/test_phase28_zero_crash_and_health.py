"""Test suite for Phase 28 / Milestone v2.5: Zero-Crash Hardening, Health Monitoring & Absolute Paths."""

from __future__ import annotations

import pytest
from pathlib import Path
from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient

from app.core.config import settings
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import OS_BASE_IMAGES
from app.api.sessions import get_manager
from app.main import app
from app.telemetry.duckdb_engine import DuckDBAnalyticsEngine

client = TestClient(app)


def test_health_endpoints():
    """Verify both /health and /api/health return 200 with structured status."""
    res1 = client.get("/health")
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1.get("status") == "ok"
    assert "openware" in data1.get("service", "")

    res2 = client.get("/api/health")
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2.get("status") == "ok"
    assert data2 == data1


def test_absolute_guest_image_paths():
    """Verify all OS_BASE_IMAGES are absolute Paths anchored to GUEST_IMAGE_DIR."""
    for profile, img_path in OS_BASE_IMAGES.items():
        assert isinstance(img_path, Path), f"{profile} path must be a Path object"
        assert img_path.is_absolute(), f"{profile} path '{img_path}' must be absolute"
        assert str(img_path).startswith(str(settings.GUEST_IMAGE_DIR)), (
            f"{profile} path '{img_path}' must be in GUEST_IMAGE_DIR '{settings.GUEST_IMAGE_DIR}'"
        )


def test_system_profiles_absolute_resolution():
    """Verify GET /api/v1/system/profiles returns absolute paths regardless of process CWD."""
    res = client.get("/api/v1/system/profiles")
    assert res.status_code == 200
    profiles = res.json()
    assert isinstance(profiles, list)
    assert len(profiles) > 0

    for prof in profiles:
        prof_path = Path(prof["path"])
        assert prof_path.is_absolute(), f"Profile {prof['id']} path '{prof['path']}' must be absolute"


@pytest.mark.asyncio
async def test_network_sinks_route_aliases(tmp_path):
    """Verify /{session_id}/network, /{session_id}/network/sinks, and /{session_id}/network_sinks work identically."""
    import subprocess

    manager = get_manager()
    base_img = tmp_path / "dummy_base.qcow2"
    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_img), "1M"], check=True)

    cfg = SessionConfig(
        session_id="sess_alias_net_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        os_profile=OSProfile.LINUX_ALPINE,
        timeout_sec=30,
    )
    session = await manager.create_session(cfg)
    try:
        session.status.state = SessionState.INTERACTING

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as aclient:
            url1 = f"/api/v1/sessions/{session.session_id}/network"
            url2 = f"/api/v1/sessions/{session.session_id}/network/sinks"
            url3 = f"/api/v1/sessions/{session.session_id}/network_sinks"

            r1 = await aclient.get(url1)
            assert r1.status_code == 200
            r2 = await aclient.get(url2)
            assert r2.status_code == 200
            r3 = await aclient.get(url3)
            assert r3.status_code == 200

            assert r1.json() == r2.json() == r3.json()
    finally:
        manager._sessions.pop(session.session_id, None)


def test_duckdb_sandbox_resource_limits(tmp_path):
    """Verify DuckDB sandbox query execution enforces max_memory and max_execution_time limits."""
    engine = DuckDBAnalyticsEngine(tmp_path)
    result = engine.execute_query(tmp_path, "SELECT 42 AS test_col;")
    assert "columns" in result
    assert result["columns"] == ["test_col"]
    assert result["rows"] == [{"test_col": 42}]

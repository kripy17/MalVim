"""Unit and integration tests for Wave 21: Real VM Bootability, Clean Vault Truth & Zero Fake Fallbacks."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import OSProfile, SessionConfig, recommended_ram_mb_for_profile
from app.hypervisor.session_manager import SessionManager, get_required_profile_ram_mb
from app.main import app


def test_recommended_ram_mb_for_all_profiles():
    """Verify profile-aware RAM sizing recommendations."""
    assert recommended_ram_mb_for_profile(OSProfile.LINUX_ALPINE) == 512
    assert recommended_ram_mb_for_profile("linux_alpine") == 512
    assert recommended_ram_mb_for_profile(OSProfile.LINUX_UBUNTU) == 1024
    assert recommended_ram_mb_for_profile("linux_ubuntu") == 1024
    assert recommended_ram_mb_for_profile(OSProfile.WINDOWS_10) == 2048
    assert recommended_ram_mb_for_profile(OSProfile.WINDOWS_11) == 2048
    assert recommended_ram_mb_for_profile(OSProfile.LINUX_MIPS) == 1024
    assert recommended_ram_mb_for_profile(OSProfile.LINUX_ARM64) == 1024


def test_min_host_free_ram_buffer_default():
    """Verify default host RAM safety buffer is set to 512 MB."""
    assert settings.MIN_HOST_FREE_RAM_BUFFER_MB == 512


def test_session_config_auto_defaults_ram_by_profile():
    """SessionConfig defaults ram_mb dynamically if not explicitly specified."""
    cfg_alpine = SessionConfig(session_id="test_alp", os_profile=OSProfile.LINUX_ALPINE)
    assert cfg_alpine.ram_mb == 512

    cfg_ubuntu = SessionConfig(session_id="test_ubu", os_profile=OSProfile.LINUX_UBUNTU)
    assert cfg_ubuntu.ram_mb == 1024

    cfg_win = SessionConfig(session_id="test_win", os_profile=OSProfile.WINDOWS_10)
    assert cfg_win.ram_mb == 2048

    cfg_custom = SessionConfig(session_id="test_custom", os_profile=OSProfile.LINUX_ALPINE, ram_mb=1536)
    assert cfg_custom.ram_mb == 1536


@pytest.mark.asyncio
async def test_alpine_boots_on_low_memory_threshold():
    """Verify Alpine Linux requires 512 + 512 = 1024 MB total (boots on 1900 MB free RAM)."""
    with tempfile.TemporaryDirectory(prefix="malvim_test_w21_") as tmp:
        manager = SessionManager(sessions_dir=Path(tmp))
        mock_vm = MagicMock()
        mock_vm.total = 8 * 1024 * 1024 * 1024
        mock_vm.available = 1900 * 1024 * 1024  # 1900 MB available
        mock_vm.used = 6 * 1024 * 1024 * 1024
        mock_vm.free = 500 * 1024 * 1024
        mock_vm.percent = 75.0

        with patch("psutil.virtual_memory", return_value=mock_vm):
            has_ram, ram_info = manager.check_host_resources(OSProfile.LINUX_ALPINE, None)
            assert has_ram is True
            assert ram_info["profile_ram_mb"] == 512
            assert ram_info["min_buffer_mb"] == 512
            assert ram_info["required_mb"] == 1024
            assert ram_info["available_mb"] == 1900.0

        await manager.shutdown_all()


@pytest.mark.asyncio
async def test_intel_stats_zero_fake_fallbacks(tmp_path: Path, monkeypatch):
    """Verify GET /api/v1/intel/stats returns empty lists when DB has no detections, NOT hardcoded fakes."""
    db_file = tmp_path / "clean_empty_vault.db"
    vault = ThreatVault.get_instance(db_path=db_file)
    monkeypatch.setattr(ThreatVault, "get_instance", classmethod(lambda cls, *args, **kwargs: vault))

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/intel/stats")
        assert resp.status_code == 200
        data = resp.json()

        # Zero fake fallbacks: must be empty lists, NOT AsyncRAT:8 or 443:28
        assert data["top_families"] == []
        assert data["top_ports"] == []
        assert data["recent_c2s"] == []
        assert data["total_iocs"] == 0

    ThreatVault.reset_instance()

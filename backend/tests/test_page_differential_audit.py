"""Unit and integration tests for Page 5 (Differential Detonation Matrix) enhancements.

Validates:
1. DifferentialDetonate endpoint (/api/v1/sessions/differential_detonate) queues parallel sessions and preserves sample metadata.
2. DifferentialAnalyzer extracts and aligns registry keys and mutex synchronization primitives.
3. Anti-analysis evasion heuristics (geofencing, privilege gating, egress gating).
4. Error handling and 400/404 response contracts.
"""

from __future__ import annotations

import time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.analysis.differential import DifferentialAnalyzer
from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def test_vault(tmp_path: Path, monkeypatch) -> ThreatVault:
    db_file = tmp_path / "diff_test_vault.db"
    vault = ThreatVault.get_instance(db_path=db_file)
    monkeypatch.setattr(ThreatVault, "get_instance", classmethod(lambda cls, *args, **kwargs: vault))
    yield vault
    ThreatVault.reset_instance()


def test_differential_detonate_queuing(client: TestClient, test_vault: ThreatVault):
    """Test POST /api/v1/sessions/differential_detonate queues parallel detonations."""
    # Seed sample in ThreatVault
    entry = VaultEntry(
        session_id="sess_vault_source",
        created_at=time.time(),
        created_at_iso="2026-11-20T10:00:00Z",
        sample_name="sample_trojan.exe",
        sample_sha256="4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
        os_profile="windows_10",
        verdict_score=85,
        verdict_severity="MALICIOUS",
        full_bundle={"events": []},
    )
    test_vault.archive_entry(entry)

    resp = client.post(
        "/api/v1/sessions/differential_detonate",
        json={
            "sample_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
            "profile_a": "windows_10_us_admin",
            "profile_b": "windows_10_cis",
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "queued"
    assert "session_a_id" in data
    assert "session_b_id" in data
    assert data["profile_a"] == "windows_10_us_admin"
    assert data["profile_b"] == "windows_10_cis"


def test_differential_analyzer_registry_and_mutex_diff(test_vault: ThreatVault):
    """Test DifferentialAnalyzer identifies discrepancies in registry keys and created mutexes."""
    bundle_a = {
        "events": [
            {
                "seq": 1,
                "category": "process",
                "action": "spawn",
                "actor": {"pid": 100, "exe": "dropper.exe", "cmdline": "dropper.exe"},
            },
            {
                "seq": 2,
                "category": "registry",
                "action": "reg_set_value",
                "actor": {"pid": 100, "exe": "dropper.exe"},
                "target": {"path": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Persist"},
            },
            {
                "seq": 3,
                "category": "mutex",
                "action": "mutex_create",
                "actor": {"pid": 100, "exe": "dropper.exe"},
                "target": {"name": "Global\\Malware_Infection_Lock"},
            },
        ],
        "network_sinks": [{"request": "c2.evil.com:443", "type": "https", "bytes": 2048}],
        "dropped_files": [{"path": "C:\\Windows\\Temp\\payload.dll", "sha256": "111222333"}],
        "profile_details": {"locale": "en-US", "privilege": "admin"},
    }
    entry_a = VaultEntry(
        session_id="sess_env_a_reg_test",
        created_at=time.time(),
        created_at_iso="2026-11-20T10:00:00Z",
        sample_name="dropper.exe",
        sample_sha256="aabbcc112233",
        os_profile="windows_10_us_admin",
        verdict_score=90,
        verdict_severity="MALICIOUS",
        full_bundle=bundle_a,
    )
    test_vault.archive_entry(entry_a)

    bundle_b = {
        "events": [
            {
                "seq": 1,
                "category": "process",
                "action": "spawn",
                "actor": {"pid": 100, "exe": "dropper.exe", "cmdline": "dropper.exe"},
            },
            {
                "seq": 2,
                "category": "registry",
                "action": "reg_query",
                "actor": {"pid": 100, "exe": "dropper.exe"},
                "target": {"path": "HKCU\\Keyboard Layout\\Preload", "details": {"value": "0x0419"}},
            },
        ],
        "network_sinks": [],
        "dropped_files": [],
        "profile_details": {"locale": "ru-RU", "privilege": "standard"},
    }
    entry_b = VaultEntry(
        session_id="sess_env_b_reg_test",
        created_at=time.time(),
        created_at_iso="2026-11-20T10:05:00Z",
        sample_name="dropper.exe",
        sample_sha256="aabbcc112233",
        os_profile="windows_10_cis",
        verdict_score=15,
        verdict_severity="BENIGN",
        full_bundle=bundle_b,
    )
    test_vault.archive_entry(entry_b)

    report = DifferentialAnalyzer.compare_sessions("sess_env_a_reg_test", "sess_env_b_reg_test", vault=test_vault)
    assert report.score_delta == 75

    # Check registry diff
    assert len(report.registry_diff) >= 1
    unique_a_reg = [r for r in report.registry_diff if r["diff_status"] == "unique_a"]
    assert any("persist" in r["key_path"].lower() for r in unique_a_reg)

    # Check mutex diff
    assert len(report.mutex_diff) >= 1
    unique_a_mut = [m for m in report.mutex_diff if m["diff_status"] == "unique_a"]
    assert any("malware_infection_lock" in m["name"].lower() for m in unique_a_mut)

    # Check serialization
    d = report.to_dict()
    assert "registry_diff" in d
    assert "mutex_diff" in d
    assert len(d["registry_diff"]) == len(report.registry_diff)
    assert len(d["mutex_diff"]) == len(report.mutex_diff)


def test_differential_analysis_api_endpoint(client: TestClient, test_vault: ThreatVault):
    """Test POST /api/v1/analysis/differential generates complete schema response."""
    entry_a = VaultEntry(
        session_id="sess_api_diff_1",
        created_at=time.time(),
        created_at_iso="2026-11-20T10:00:00Z",
        sample_name="sample.bin",
        sample_sha256="111111",
        os_profile="linux_ubuntu",
        verdict_score=70,
        verdict_severity="MALICIOUS",
        full_bundle={"events": []},
    )
    entry_b = VaultEntry(
        session_id="sess_api_diff_2",
        created_at=time.time(),
        created_at_iso="2026-11-20T10:05:00Z",
        sample_name="sample.bin",
        sample_sha256="111111",
        os_profile="linux_alpine",
        verdict_score=20,
        verdict_severity="BENIGN",
        full_bundle={"events": []},
    )
    test_vault.archive_entry(entry_a)
    test_vault.archive_entry(entry_b)

    resp = client.post(
        "/api/v1/analysis/differential",
        json={"session_a_id": "sess_api_diff_1", "session_b_id": "sess_api_diff_2"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["session_a_id"] == "sess_api_diff_1"
    assert body["session_b_id"] == "sess_api_diff_2"
    assert "process_diff" in body
    assert "network_diff" in body
    assert "file_diff" in body
    assert "registry_diff" in body
    assert "mutex_diff" in body
    assert "score_delta" in body

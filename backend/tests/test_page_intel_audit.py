"""Unit and integration tests for Page 6 (Threat Intel Hub) enhancements.

Validates:
1. Suricata network drop rules generation (/api/v1/intel/rules.suricata).
2. Threat intelligence CSV export (/api/v1/intel/export/csv).
3. Discovery metadata registry (/api/v1/intel/feeds) containing all formats.
4. Parametric IOC search & stats (/api/v1/intel/search, /api/v1/intel/stats).
"""

from __future__ import annotations

import time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.db.vault import ThreatVault, VaultEntry
from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def seed_intel_vault(tmp_path: Path, monkeypatch) -> ThreatVault:
    db_file = tmp_path / "intel_test_vault.db"
    vault = ThreatVault.get_instance(db_path=db_file)
    monkeypatch.setattr(ThreatVault, "get_instance", classmethod(lambda cls, *args, **kwargs: vault))

    # Seed malicious session with C2 indicators and detected RAT
    entry = VaultEntry(
        session_id="sess_intel_mal_1",
        created_at=time.time(),
        created_at_iso="2026-11-25T12:00:00Z",
        sample_name="trojan_async.exe",
        sample_sha256="abcdef1234567890abcdef1234567890",
        os_profile="windows_10",
        verdict_score=95,
        verdict_severity="MALICIOUS",
        detected_rat="AsyncRAT",
        full_bundle={
            "network_sinks": [
                {"request": "185.220.101.5:8888", "type": "tcp", "bytes": 4096},
                {"request": "c2-outbound.evil-domain.org:443", "type": "https", "bytes": 8192},
            ],
            "dropped_files": [{"path": "C:\\mal.exe", "sha256": "444555666"}],
        },
    )
    vault.archive_entry(entry)

    # Directly insert into vault_iocs to simulate indexer
    with vault._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO vault_iocs (ioc_type, ioc_value, context, session_id, first_seen)
            VALUES
                ('ip', '185.220.101.5', 'c2_network_sink', 'sess_intel_mal_1', 1700000000),
                ('domain', 'c2-outbound.evil-domain.org', 'dns_query_c2', 'sess_intel_mal_1', 1700000001),
                ('hash', 'abcdef1234567890abcdef1234567890', 'payload_sha256', 'sess_intel_mal_1', 1700000002)
        """)

    yield vault
    ThreatVault.reset_instance()


def test_intel_suricata_rules_feed(client: TestClient, seed_intel_vault: ThreatVault):
    """Test GET /api/v1/intel/rules.suricata returns valid Suricata drop rules."""
    resp = client.get("/api/v1/intel/rules.suricata")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    text = resp.text
    assert "# OpenWare Automated C2 Suricata / Snort Intrusion Detection Rules" in text
    assert "185.220.101.5" in text
    assert "c2-outbound.evil-domain.org" in text
    assert "drop ip any any -> 185.220.101.5" in text
    assert "drop dns any any -> any any" in text


def test_intel_csv_export(client: TestClient, seed_intel_vault: ThreatVault):
    """Test GET /api/v1/intel/export/csv returns valid CSV format with headers."""
    resp = client.get("/api/v1/intel/export/csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    lines = resp.text.strip().splitlines()
    assert len(lines) >= 2  # Header + at least 1 row
    assert lines[0] == "ioc_type,ioc_value,context,verdict_severity,verdict_score,detected_rat,session_id,first_seen"
    assert any("185.220.101.5" in line for line in lines)
    assert any("AsyncRAT" in line for line in lines)


def test_intel_feeds_discovery_registry(client: TestClient, seed_intel_vault: ThreatVault):
    """Test GET /api/v1/intel/feeds includes Suricata, CSV, and EDL endpoints."""
    resp = client.get("/api/v1/intel/feeds")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "operational"
    assert "suricata_rules" in data
    assert "csv_export" in data
    assert "blocklist_edl" in data
    feed_ids = [f["id"] for f in data.get("feeds", [])]
    assert "suricata_rules" in feed_ids
    assert "csv_export" in feed_ids
    assert "blocklist_edl" in feed_ids


def test_intel_search_and_stats(client: TestClient, seed_intel_vault: ThreatVault):
    """Test GET /api/v1/intel/search and /api/v1/intel/stats."""
    # Search
    resp = client.get("/api/v1/intel/search?q=evil-domain")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] >= 1
    assert any(r["ioc_value"] == "c2-outbound.evil-domain.org" for r in body["results"])

    # Stats
    resp_stats = client.get("/api/v1/intel/stats")
    assert resp_stats.status_code == 200
    stats = resp_stats.json()
    assert stats["total_iocs"] >= 3
    assert stats["top_families"] is not None

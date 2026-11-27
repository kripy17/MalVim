"""Tests for CyberChef Studio & Threat Intelligence IOC Ingestion Bridge (Wave 15)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.vault import ThreatVault


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_cyberchef_static_asset_available(client: TestClient) -> None:
    """Verify that CyberChef offline app assets are present and accessible."""
    from pathlib import Path
    cc_html = Path("frontend/public/cyberchef/index.html")
    assert cc_html.exists()
    assert cc_html.stat().st_size > 1000

    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] in ("ok", "healthy")


def test_save_iocs_endpoint_empty(client: TestClient) -> None:
    """Verify save_iocs with empty payload returns success with count 0."""
    res = client.post("/api/v1/intel/save_iocs", json={"iocs": []})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["saved_count"] == 0
    assert data["session_id"] == "cyberchef_workbench"


def test_save_iocs_endpoint_ingestion_and_search(client: TestClient) -> None:
    """Verify deobfuscated IOCs from CyberChef are persisted in ThreatVault and searchable."""
    test_iocs = [
        "185.220.101.99",
        "malware-c2-drop.top",
        "414d5349204279706173732050617463682053756363657373",
        "http://malicious-domain.xyz/payload.exe",
    ]

    res = client.post(
        "/api/v1/intel/save_iocs",
        json={
            "iocs": test_iocs,
            "context": "cyberchef_deobfuscated",
            "session_id": "cyberchef_test_session",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["saved_count"] >= 3
    assert data["session_id"] == "cyberchef_test_session"

    # Search for the ingested IP
    search_res = client.get("/api/v1/intel/search?q=185.220.101.99")
    assert search_res.status_code == 200
    search_data = search_res.json()
    assert search_data["total"] >= 1
    values = [item["ioc_value"] for item in search_data["results"]]
    assert "185.220.101.99" in values


def test_save_iocs_deduplication(client: TestClient) -> None:
    """Verify re-ingesting the exact same IOC is deduplicated."""
    payload = {
        "iocs": ["198.51.100.88"],
        "context": "cyberchef_dup_test",
        "session_id": "cyberchef_dup_session",
    }
    res1 = client.post("/api/v1/intel/save_iocs", json=payload)
    assert res1.status_code == 200
    count1 = res1.json()["saved_count"]

    res2 = client.post("/api/v1/intel/save_iocs", json=payload)
    assert res2.status_code == 200
    # On second ingest of exact same ioc, saved_count should be 0 because it's already in DB
    assert res2.json()["saved_count"] == 0

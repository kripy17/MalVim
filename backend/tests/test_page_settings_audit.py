"""Tests for Platform Settings, Diagnostics, Storage Housekeeping & SIEM Bridge (Wave 19)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_system_doctor_endpoint(client: TestClient) -> None:
    """Verify system doctor endpoint returns comprehensive host diagnostic checks."""
    res = client.get("/api/v1/system/doctor")
    assert res.status_code == 200
    data = res.json()
    assert "overall_status" in data
    assert "kvm_available" in data
    assert "checks" in data
    assert isinstance(data["checks"], list)
    assert len(data["checks"]) >= 5
    # Check key diagnostic categories
    names = [c["name"] for c in data["checks"]]
    assert any("KVM" in n for n in names)
    assert any("QEMU" in n for n in names)


def test_system_resources_endpoint(client: TestClient) -> None:
    """Verify system resources returns dynamic host CPU, RAM, and concurrency metrics."""
    res = client.get("/api/v1/system/resources")
    assert res.status_code == 200
    data = res.json()
    assert "cpu_percent" in data
    assert "cpu_count" in data
    assert "ram_total_mb" in data
    assert "ram_used_mb" in data
    assert "active_sessions" in data
    assert "max_concurrent_sessions" in data
    assert data["max_concurrent_sessions"] >= 1


def test_system_storage_stats_and_clean(client: TestClient) -> None:
    """Verify storage stats breakdown and admin clean storage invocation."""
    # Storage stats
    stats_res = client.get("/api/v1/system/storage_stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert "vault_db_bytes" in stats
    assert "keyframes_bytes" in stats
    assert "pcaps_bytes" in stats
    assert "orphaned_overlays_bytes" in stats
    assert "total_disk_free_bytes" in stats

    # Clean storage with admin key
    clean_res = client.post(
        "/api/v1/system/clean_storage",
        headers={"X-API-Key": "openware-admin-secret-key"},
    )
    assert clean_res.status_code == 200
    clean_data = clean_res.json()
    assert clean_data["success"] is True
    assert "freed_bytes" in clean_data
    assert "files_removed" in clean_data


def test_system_siem_test_validation(client: TestClient) -> None:
    """Verify dry-run test validation for Splunk, Elasticsearch, and Sentinel."""
    # 1. Splunk validation
    splunk_res = client.post(
        "/api/v1/system/siem/test",
        json={
            "target": "splunk",
            "config": {
                "endpoint": "https://splunk.enterprise.local:8088/services/collector/event",
                "api_key": "secops-splunk-hec-guid",
                "index_name": "openware-sandbox",
            },
        },
    )
    assert splunk_res.status_code == 200
    splunk_data = splunk_res.json()
    assert splunk_data["status"] == "ok"
    assert splunk_data["details"]["dry_run"] is True
    assert splunk_data["details"]["target"] == "splunk"

    # 2. Elasticsearch validation
    es_res = client.post(
        "/api/v1/system/siem/test",
        json={
            "target": "elasticsearch",
            "config": {
                "endpoint": "https://elastic.enterprise.local:9200",
                "api_key": "secops-es-api-key",
                "index_name": "openware-events",
            },
        },
    )
    assert es_res.status_code == 200
    es_data = es_res.json()
    assert es_data["status"] == "ok"
    assert es_data["details"]["target"] == "elasticsearch"

    # 3. Sentinel validation
    sentinel_res = client.post(
        "/api/v1/system/siem/test",
        json={
            "target": "sentinel",
            "config": {
                "workspaceId": "azure-workspace-guid-001",
                "sharedKey": "azure-shared-secret-key",
                "logType": "OpenWareDetonation",
            },
        },
    )
    assert sentinel_res.status_code == 200
    sentinel_data = sentinel_res.json()
    assert sentinel_data["status"] == "ok"
    assert sentinel_data["details"]["target"] == "sentinel"

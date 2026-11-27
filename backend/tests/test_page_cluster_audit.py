"""Tests for OpenWare Cluster Orchestration, Queues, Harvester & RBAC (Wave 18)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_cluster_status_endpoint(client: TestClient) -> None:
    """Verify cluster status returns healthy state, worker telemetry, queue depths, and harvester status."""
    res = client.get("/api/v1/cluster/status")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "queue_depths" in data
    assert "prewarmed_pools" in data
    assert "harvester" in data
    assert "high" in data["queue_depths"]
    assert "normal" in data["queue_depths"]
    assert "batch" in data["queue_depths"]


def test_cluster_task_lifecycle(client: TestClient) -> None:
    """Verify enqueuing a sample detonation task, listing tasks, and cancelling it."""
    payload = {
        "sample_hash": "a" * 64,
        "filename": "suspicious_payload.bin",
        "profile": "linux_alpine",
        "priority": "high",
        "timeout_sec": 90,
    }
    # Enqueue task
    create_res = client.post("/api/v1/cluster/tasks", json=payload)
    assert create_res.status_code == 201
    task_data = create_res.json()
    assert "task_id" in task_data
    task_id = task_data["task_id"]
    assert task_data["priority"] == "high"
    assert task_data["status"] == "queued"

    # List tasks
    list_res = client.get("/api/v1/cluster/tasks")
    assert list_res.status_code == 200
    tasks = list_res.json()
    assert isinstance(tasks, list)
    matching = [t for t in tasks if t["task_id"] == task_id]
    assert len(matching) == 1

    # Get single task details
    detail_res = client.get(f"/api/v1/cluster/tasks/{task_id}")
    assert detail_res.status_code == 200
    assert detail_res.json()["sample_hash"] == "a" * 64

    # Cancel task
    cancel_res = client.delete(f"/api/v1/cluster/tasks/{task_id}")
    assert cancel_res.status_code == 200
    assert cancel_res.json()["status"] == "cancelled"


def test_cluster_harvester_endpoints(client: TestClient) -> None:
    """Verify harvester status, manual poll trigger, and feed toggle."""
    # Harvester status
    status_res = client.get("/api/v1/cluster/harvester/status")
    assert status_res.status_code == 200
    h_data = status_res.json()
    assert "is_active" in h_data
    assert "feed_config" in h_data

    # Harvester manual poll
    poll_res = client.post("/api/v1/cluster/harvester/poll")
    assert poll_res.status_code == 200
    poll_data = poll_res.json()
    assert poll_data["status"] == "completed"
    assert "new_samples_count" in poll_data

    # Harvester toggle
    toggle_res = client.post(
        "/api/v1/cluster/harvester/toggle",
        json={"enabled": True, "feeds": {"malwarebazaar": True}},
    )
    assert toggle_res.status_code == 200
    assert toggle_res.json()["is_active"] is True


def test_cluster_api_key_management(client: TestClient) -> None:
    """Verify generating scoped API keys, listing keys, and revocation."""
    key_payload = {
        "name": "SOC Automation Worker Key",
        "role": "analyst",
        "tenant_id": "default",
        "rate_limit_per_min": 120,
    }
    # Create key
    create_res = client.post("/api/v1/cluster/keys", json=key_payload)
    assert create_res.status_code == 201
    key_data = create_res.json()
    assert "raw_token" in key_data
    assert "key_id" in key_data
    assert key_data["name"] == "SOC Automation Worker Key"
    key_id = key_data["key_id"]

    # List keys
    list_res = client.get("/api/v1/cluster/keys?tenant_id=default")
    assert list_res.status_code == 200
    keys = list_res.json()
    assert any(k["key_id"] == key_id for k in keys)

    # Revoke key
    revoke_res = client.delete(f"/api/v1/cluster/keys/{key_id}")
    assert revoke_res.status_code == 200
    assert revoke_res.json()["status"] == "revoked"

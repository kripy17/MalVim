"""Tests for MITRE ATT&CK Purple Team Benchmark Audit & Enhancements (Wave 17)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_purple_team_catalog_endpoint(client: TestClient) -> None:
    """Verify that Purple Team MITRE ATT&CK technique catalog is accessible and comprehensive."""
    res = client.get("/api/v1/purple_team/catalog")
    assert res.status_code == 200
    catalog = res.json()
    assert isinstance(catalog, list)
    assert len(catalog) >= 11
    # Check key MITRE techniques
    tech_ids = [c["technique_id"] for c in catalog]
    assert "T1059.001" in tech_ids
    assert "T1490" in tech_ids
    assert "T1003.001" in tech_ids


def test_purple_team_available_sessions_endpoint(client: TestClient) -> None:
    """Verify endpoint listing available sessions for purple team evaluation."""
    res = client.get("/api/v1/purple_team/sessions")
    assert res.status_code == 200
    sessions = res.json()
    assert isinstance(sessions, list)
    assert len(sessions) >= 1
    # reference_apt29 is guaranteed
    sess_ids = [s["session_id"] for s in sessions]
    assert "reference_apt29" in sess_ids


def test_purple_team_benchmark_evaluation(client: TestClient) -> None:
    """Verify evaluation of adversarial benchmark returning structured report."""
    res = client.post(
        "/api/v1/purple_team/benchmark",
        json={"session_id": "reference_apt29"},
    )
    assert res.status_code == 200
    report = res.json()
    assert "coverage_percentage" in report
    assert "total_techniques" in report
    assert "detected_techniques" in report
    assert report["total_techniques"] >= 11
    assert report["detected_techniques"] >= 1
    assert report["coverage_percentage"] > 0
    assert "results" in report
    assert len(report["results"]) == report["total_techniques"]

"""Tests for Retrospective Threat Hunter Audit & Enhancements (Wave 16)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.vault import ThreatVault


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_retro_hunt_sigma_execution(client: TestClient) -> None:
    """Verify that Sigma YAML ad-hoc retroactive hunt executes and returns structured match data."""
    sigma_rule = """title: Test PowerShell Execution
id: test_retro_ps
status: experimental
level: high
description: Test rule for retro hunter
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: 'powershell.exe'
    condition: selection
tags:
    - attack.execution
"""
    res = client.post(
        "/api/v1/vault/retro_hunt",
        json={
            "rule_type": "sigma",
            "rule_content": sigma_rule,
            "max_sessions": 50,
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert "hunt_id" in data
    assert data["rule_type"] == "sigma"
    assert "scanned_sessions_count" in data
    assert "matched_sessions_count" in data
    assert "execution_time_ms" in data
    assert isinstance(data["matches"], list)


def test_retro_hunt_yara_execution(client: TestClient) -> None:
    """Verify that YARA ad-hoc retroactive hunt compiles and executes across vault."""
    yara_rule = """rule Test_Retro_Signatures {
    meta:
        description = "Test YARA rule for retro hunter"
        level = "medium"
    strings:
        $s1 = "This program cannot be run in DOS mode" ascii
    condition:
        $s1
}"""
    res = client.post(
        "/api/v1/vault/retro_hunt",
        json={
            "rule_type": "yara",
            "rule_content": yara_rule,
            "max_sessions": 50,
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["rule_type"] == "yara"
    assert "hunt_id" in data
    assert isinstance(data["matches"], list)


def test_retro_hunt_history_and_clear_endpoint(client: TestClient) -> None:
    """Verify retrieval and deletion of historical threat hunts."""
    # Ensure at least one hunt exists in history
    sigma_rule = """title: History Test Rule
id: test_history_rule
status: experimental
level: medium
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: 'cmd.exe'
    condition: selection
"""
    client.post(
        "/api/v1/vault/retro_hunt",
        json={
            "rule_type": "sigma",
            "rule_content": sigma_rule,
            "max_sessions": 10,
        },
    )

    # Fetch history
    res_hist = client.get("/api/v1/vault/retro_hunt/history?limit=20")
    assert res_hist.status_code == 200
    hist_data = res_hist.json()
    assert "history" in hist_data
    assert hist_data["count"] >= 1

    # Clear history
    del_res = client.delete("/api/v1/vault/retro_hunt/history")
    assert del_res.status_code == 200
    del_data = del_res.json()
    assert del_data["status"] == "success"
    assert del_data["deleted_count"] >= 1

    # Verify history is now empty
    verify_res = client.get("/api/v1/vault/retro_hunt/history")
    assert verify_res.status_code == 200
    assert verify_res.json()["count"] == 0

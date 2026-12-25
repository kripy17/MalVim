"""Unit and integration tests for Slice 4: Forensic Dossier, Exports & SOAR Forwarding.

Tests:
1. Standalone HTML report export (/api/v1/sessions/{id}/report.html)
2. Executive PDF dossier compilation (/api/v1/sessions/{id}/report.pdf)
3. Raw PCAP packet capture download (/api/v1/sessions/{id}/pcap & /capture.pcap)
4. OASIS STIX 2.1 & MISP 2.4 threat intelligence exports (/export/stix, /stix2, /export/misp)
5. Analyst Field Notes full CRUD lifecycle (GET, POST, PUT, DELETE /api/v1/sessions/{id}/notes)
6. SIEM & SOAR Forwarder Dry Run (POST /api/v1/sessions/{id}/forward across elasticsearch, splunk, thehive, webhook)
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.main import app
from app.telemetry.annotations import AnalystNote, save_note


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def temp_vault_and_sessions(tmp_path: Path, monkeypatch):
    """Provides isolated vault DB and sessions directory."""
    from app.api.sessions import get_manager, set_manager
    from app.hypervisor.session_manager import SessionManager

    db_file = tmp_path / "slice4_vault.db"
    vault = ThreatVault.get_instance(db_path=db_file)
    monkeypatch.setattr(ThreatVault, "get_instance", classmethod(lambda cls, *args, **kwargs: vault))

    orig_vault_path = settings.VAULT_DB_PATH
    orig_sessions_dir = settings.SESSIONS_DIR
    orig_manager = get_manager()

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    object.__setattr__(settings, "VAULT_DB_PATH", db_file)
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    test_manager = SessionManager(sessions_dir=sessions_dir)
    set_manager(test_manager)

    yield vault, sessions_dir

    set_manager(orig_manager)
    object.__setattr__(settings, "VAULT_DB_PATH", orig_vault_path)
    object.__setattr__(settings, "SESSIONS_DIR", orig_sessions_dir)
    ThreatVault.reset_instance()


def _create_sample_session(sessions_dir: Path, session_id: str = "sess_slice4_test") -> tuple[Path, dict[str, Any]]:
    """Creates a sample session directory with report.json and mock PCAP."""
    s_dir = sessions_dir / session_id
    s_dir.mkdir(parents=True, exist_ok=True)

    report_data = {
        "session_id": session_id,
        "generated_at": "2026-11-23T12:00:00Z",
        "duration_sec": 120,
        "sample": {
            "name": "trojan_stealer.exe",
            "size_bytes": 1048576,
            "architecture": "PE32+ Executable (x86_64)",
            "mime_type": "application/x-dosexec",
            "hashes": {
                "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                "md5": "e4d909c290d0fb1ca068ffaddf22cbd0",
                "sha1": "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed",
            },
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 95,
            "confidence": 0.98,
            "detectedSignatures": ["Stealer.RedLine", "Ransomware.ShadowDelete"],
            "mitreTechniques": [
                {"id": "T1059.001", "name": "PowerShell", "tactic": "Execution"},
                {"id": "T1490", "name": "Inhibit System Recovery", "tactic": "Impact"},
                {"id": "T1071.001", "name": "Web Protocols", "tactic": "Command and Control"},
            ],
        },
        "process_tree": [
            {
                "pid": 1000,
                "ppid": 0,
                "name": "trojan_stealer.exe",
                "exe": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\trojan_stealer.exe",
                "cmdline": "trojan_stealer.exe",
                "startTimeSec": 0.5,
                "risk": "malicious",
                "children": [
                    {
                        "pid": 1044,
                        "ppid": 1000,
                        "name": "powershell.exe",
                        "exe": "C:\\Windows\\System32\\powershell.exe",
                        "cmdline": "powershell.exe -ExecutionPolicy Bypass -NoProfile -enc JAB3...",
                        "startTimeSec": 1.2,
                        "risk": "malicious",
                    },
                    {
                        "pid": 1108,
                        "ppid": 1000,
                        "name": "vssadmin.exe",
                        "exe": "C:\\Windows\\System32\\vssadmin.exe",
                        "cmdline": "vssadmin.exe delete shadows /all /quiet",
                        "startTimeSec": 2.5,
                        "risk": "malicious",
                    },
                ],
            }
        ],
        "events": [
            {
                "seq": 1,
                "relative_sec": 0.5,
                "category": "process",
                "action": "execve",
                "actor": {"pid": 1000, "exe": "trojan_stealer.exe", "cmdline": "trojan_stealer.exe"},
                "severity": "malicious",
            },
            {
                "seq": 2,
                "relative_sec": 1.2,
                "category": "process",
                "action": "spawn",
                "actor": {"pid": 1044, "exe": "powershell.exe", "cmdline": "powershell.exe -enc JAB3..."},
                "severity": "malicious",
            },
        ],
        "network_sinks": [
            {
                "type": "dns",
                "request": "c2.malwaredomain.top",
                "response": "198.51.100.23",
                "bytes": 64,
                "relative_sec": 1.5,
                "status": "sinked",
                "ids_alerts": [{"name": "MALWARE-CNC Suspicious Dynamic DNS Query"}],
            },
            {
                "type": "http",
                "request": "http://198.51.100.23/gate.php",
                "response": "HTTP 200 OK",
                "bytes": 2048,
                "relative_sec": 2.0,
                "status": "sinked",
                "ids_alerts": [{"name": "MALWARE-CNC RedLine Stealer Check-In"}],
            },
        ],
        "dropped_artifacts": [
            {
                "path": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\payload.bin",
                "sha256": "3a7bd3e2360a3d29eea436fcfb7e44c735d117f32d9b183547365b6f01b45397",
                "size_bytes": 40960,
                "threat_verdict": "malicious",
                "yara_rules": ["CobaltStrike_Beacon_Stager"],
            }
        ],
        "registry_modifications": [
            {
                "relative_sec": 1.8,
                "pid": 1000,
                "exe": "trojan_stealer.exe",
                "action": "SetValue",
                "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value": "C:\\Windows\\Temp\\trojan_stealer.exe",
                "is_persistence": True,
            }
        ],
    }

    (s_dir / "report.json").write_text(json.dumps(report_data, indent=2), encoding="utf-8")

    # Write a valid standard PCAP header
    pcap_header = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00"
    (s_dir / "capture.pcap").write_bytes(pcap_header)

    # Save a sample analyst note
    save_note(
        s_dir,
        AnalystNote(
            id="note_seed_001",
            session_id=session_id,
            created_at="2026-11-23T12:05:00Z",
            author="SecOps Analyst Lead",
            title="Volume Shadow Copy Deletion Detected",
            content="Target attempted ransomware anti-recovery technique via vssadmin.exe delete shadows /all /quiet",
            tags=["ransomware", "vssadmin", "anti-recovery"],
            severity="critical",
            timestamp_anchor="T+2.5s",
        ),
    )

    return s_dir, report_data


def test_session_html_report_export(client: TestClient, temp_vault_and_sessions):
    """Test GET /api/v1/sessions/{id}/report.html renders standalone HTML with MITRE tactics and execution steps."""
    _, sessions_dir = temp_vault_and_sessions
    s_dir, _ = _create_sample_session(sessions_dir, "sess_html_001")

    # 1. Inline view
    resp = client.get("/api/v1/sessions/sess_html_001/report.html")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    html_text = resp.text

    assert "MITRE" in html_text
    assert "Execution" in html_text
    assert "trojan_stealer.exe" in html_text
    assert "vssadmin.exe" in html_text
    assert "Section 5: Analyst Field Notes" in html_text
    assert "Volume Shadow Copy Deletion Detected" in html_text

    # 2. Download view
    resp_dl = client.get("/api/v1/sessions/sess_html_001/report.html?download=true")
    assert resp_dl.status_code == 200
    assert "attachment" in resp_dl.headers.get("content-disposition", "")


def test_session_pdf_report_compilation(client: TestClient, temp_vault_and_sessions):
    """Test GET /api/v1/sessions/{id}/report.pdf generates a valid PDF document beginning with %PDF."""
    _, sessions_dir = temp_vault_and_sessions
    _create_sample_session(sessions_dir, "sess_pdf_001")

    resp = client.get("/api/v1/sessions/sess_pdf_001/report.pdf")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")
    assert len(resp.content) > 1000


def test_session_pcap_download(client: TestClient, temp_vault_and_sessions):
    """Test GET /api/v1/sessions/{id}/pcap and /capture.pcap return valid packet capture bytes."""
    _, sessions_dir = temp_vault_and_sessions
    _create_sample_session(sessions_dir, "sess_pcap_001")

    # Test /pcap
    resp = client.get("/api/v1/sessions/sess_pcap_001/pcap")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert len(resp.content) >= 24
    assert resp.content.startswith(b"\xd4\xc3\xb2\xa1") or resp.content.startswith(b"\xa1\xb2\xc3\xd4")

    # Test alias /capture.pcap
    resp_alias = client.get("/api/v1/sessions/sess_pcap_001/capture.pcap")
    assert resp_alias.status_code == 200
    assert resp_alias.headers["content-type"] == "application/vnd.tcpdump.pcap"


def test_session_stix_and_misp_export(client: TestClient, temp_vault_and_sessions):
    """Test GET /api/v1/sessions/{id}/export/stix, /stix2, and /export/misp return valid schema structures."""
    _, sessions_dir = temp_vault_and_sessions
    _create_sample_session(sessions_dir, "sess_schemas_001")

    # 1. STIX 2.1
    resp_stix = client.get("/api/v1/sessions/sess_schemas_001/export/stix")
    assert resp_stix.status_code == 200
    stix_bundle = resp_stix.json()
    assert stix_bundle.get("type") == "bundle"
    assert "objects" in stix_bundle
    types = {obj.get("type") for obj in stix_bundle["objects"]}
    assert "malware" in types or "indicator" in types

    # Test /stix2 alias
    resp_stix2 = client.get("/api/v1/sessions/sess_schemas_001/stix2")
    assert resp_stix2.status_code == 200
    assert resp_stix2.json().get("type") == "bundle"

    # 2. MISP 2.4
    resp_misp = client.get("/api/v1/sessions/sess_schemas_001/export/misp")
    assert resp_misp.status_code == 200
    misp_event = resp_misp.json()
    assert "Event" in misp_event
    assert "Attribute" in misp_event["Event"] or "info" in misp_event["Event"]


def test_analyst_notes_crud_lifecycle(client: TestClient, temp_vault_and_sessions):
    """Test full CRUD lifecycle for analyst field notes: create, list, update, and delete."""
    _, sessions_dir = temp_vault_and_sessions
    _create_sample_session(sessions_dir, "sess_notes_crud")

    # 1. Create a new note
    create_payload = {
        "title": "C2 Beacon Stager Identified",
        "content": "PowerShell commandline contained reflective PE loader downloading secondary stage.",
        "author": "Analyst Alpha",
        "severity": "CRITICAL",
        "timestamp_anchor": "T+1.2s",
        "tags": ["c2", "powershell", "loader"],
    }
    resp_create = client.post("/api/v1/sessions/sess_notes_crud/notes", json=create_payload)
    assert resp_create.status_code == 200
    data_create = resp_create.json()
    assert data_create["status"] == "created"
    note_id = data_create["note"]["id"]
    assert data_create["note"]["title"] == "C2 Beacon Stager Identified"
    assert data_create["note"]["timestamp_anchor"] == "T+1.2s"

    # 2. List notes and verify
    resp_list = client.get("/api/v1/sessions/sess_notes_crud/notes")
    assert resp_list.status_code == 200
    data_list = resp_list.json()
    assert data_list["count"] == 2  # 1 seeded note + 1 created note
    found = [n for n in data_list["notes"] if n["id"] == note_id]
    assert len(found) == 1
    assert found[0]["author"] == "Analyst Alpha"

    # 3. Update note
    update_payload = {
        "title": "C2 Beacon Stager (Cobalt Strike)",
        "content": "Verified Cobalt Strike 4.9 HTTPS beacon stager configuration.",
        "severity": "high",
        "timestamp_anchor": "T+1.5s",
    }
    resp_update = client.put(f"/api/v1/sessions/sess_notes_crud/notes/{note_id}", json=update_payload)
    assert resp_update.status_code == 200
    data_update = resp_update.json()
    assert data_update["status"] == "updated"
    assert data_update["note"]["title"] == "C2 Beacon Stager (Cobalt Strike)"
    assert data_update["note"]["timestamp_anchor"] == "T+1.5s"

    # 4. Delete note
    resp_delete = client.delete(f"/api/v1/sessions/sess_notes_crud/notes/{note_id}")
    assert resp_delete.status_code == 200
    assert resp_delete.json()["status"] == "deleted"

    # 5. List notes and verify deleted
    resp_list_after = client.get("/api/v1/sessions/sess_notes_crud/notes")
    assert resp_list_after.status_code == 200
    assert resp_list_after.json()["count"] == 1
    remaining_ids = [n["id"] for n in resp_list_after.json()["notes"]]
    assert note_id not in remaining_ids


def test_soar_forwarding_dry_run(client: TestClient, temp_vault_and_sessions):
    """Test POST /api/v1/sessions/{id}/forward with dry_run: true across elasticsearch, splunk, thehive, and webhook."""
    _, sessions_dir = temp_vault_and_sessions
    _create_sample_session(sessions_dir, "sess_soar_test")

    # 1. Elasticsearch
    resp_es = client.post(
        "/api/v1/sessions/sess_soar_test/forward",
        json={
            "target": "elasticsearch",
            "config": {
                "endpoint": "https://elastic.enterprise.local:9200",
                "api_key": "elastic-test-key",
                "index_name": "openware-test-events",
            },
            "dry_run": True,
        },
    )
    assert resp_es.status_code == 200
    data_es = resp_es.json()
    assert data_es["success"] is True
    assert data_es["dry_run"] is True
    assert data_es["target"] == "elasticsearch"
    assert data_es["events_count"] >= 1
    assert "preview" in data_es

    # 2. Splunk
    resp_splunk = client.post(
        "/api/v1/sessions/sess_soar_test/forward",
        json={
            "target": "splunk",
            "config": {
                "endpoint": "https://splunk.enterprise.local:8088",
                "api_key": "splunk-hec-token-12345",
            },
            "dry_run": True,
        },
    )
    assert resp_splunk.status_code == 200
    data_splunk = resp_splunk.json()
    assert data_splunk["success"] is True
    assert data_splunk["dry_run"] is True
    assert data_splunk["target"] == "splunk"

    # 3. TheHive
    resp_hive = client.post(
        "/api/v1/sessions/sess_soar_test/forward",
        json={
            "target": "thehive",
            "config": {
                "endpoint": "https://thehive.enterprise.local:9000",
                "api_key": "thehive-bearer-token",
            },
            "dry_run": True,
        },
    )
    assert resp_hive.status_code == 200
    data_hive = resp_hive.json()
    assert data_hive["success"] is True
    assert data_hive["dry_run"] is True
    assert data_hive["target"] == "thehive"

    # 4. Webhook
    resp_webhook = client.post(
        "/api/v1/sessions/sess_soar_test/forward",
        json={
            "target": "webhook",
            "config": {
                "endpoint": "https://webhook.enterprise.local:5000/api/hook",
                "secret": "top-secret-hmac-key",
            },
            "dry_run": True,
        },
    )
    assert resp_webhook.status_code == 200
    data_webhook = resp_webhook.json()
    assert data_webhook["success"] is True
    assert data_webhook["dry_run"] is True
    assert data_webhook["target"] == "webhook"
    assert "X-OpenWare-Event" in data_webhook["headers"]
    assert "X-OpenWare-Signature" in data_webhook["headers"]

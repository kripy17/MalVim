"""Wave 52 unit, security & API tests:
- Track 2: Unified IOC, network_sink, JA3 & dropped_artifact normalization across STIX 2.1, MISP 2.4 & OpenIOC 1.1
- Track 3: SSRF blocking on SIEM/SOAR forwarding & /system/siem/test, follow_redirects=False, AuditLogger hygiene
"""

from __future__ import annotations

import json
import os
import socket
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api.sessions import get_manager
from app.core.config import settings
from app.db.audit import AuditLogger
from app.db.vault import ThreatVault
from app.integrations.soar_forwarders import forward_session_telemetry
from app.main import app
from app.reporting.misp_exporter import export_misp_event
from app.reporting.openioc_exporter import export_openioc_xml
from app.reporting.stix_exporter import export_stix_bundle


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch):
    """Isolate ThreatVault, AuditLogger, and SessionManager dirs per test."""
    old_vault = ThreatVault._instance
    old_audit = AuditLogger._instance
    db_path = tmp_path / "vault_w52.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    old_vault_db_path = settings.VAULT_DB_PATH
    monkeypatch.setenv("MALVIM_VAULT_DB_PATH", str(db_path))
    object.__setattr__(settings, "VAULT_DB_PATH", db_path)
    ThreatVault._instance = ThreatVault(db_path=db_path)
    AuditLogger._instance = AuditLogger(db_path=db_path)
    manager = get_manager()
    old_sessions_dir = manager._sessions_dir
    old_cfg_sessions_dir = settings.SESSIONS_DIR
    manager._sessions_dir = sessions_dir
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    try:
        yield ThreatVault._instance, AuditLogger._instance, manager, sessions_dir
    finally:
        manager._sessions_dir = old_sessions_dir
        object.__setattr__(settings, "SESSIONS_DIR", old_cfg_sessions_dir)
        object.__setattr__(settings, "VAULT_DB_PATH", old_vault_db_path)
        ThreatVault._instance = old_vault
        AuditLogger._instance = old_audit


def test_track2_exporters_normalize_sinks_vault_iocs_dropped_artifacts():
    """STIX, MISP, and OpenIOC extract real C2s, JA3, dropped hashes, exclude 192.168.100.*/127.0.0.1, and omit false ransomware."""
    sample_sha = "11" * 32
    drop_sha = "22" * 32
    drop_md5 = "33" * 16
    ja3_hash = "e7d705a3286e19ea42f587b344ee6865"

    session_data = {
        "session_id": "sess_w52_export_01",
        "sample": {
            "name": "c2_beacon.sh",
            "hashes": {"sha256": sample_sha, "md5": "44" * 16},
            "size_bytes": 512,
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 85,
            "detectedSignatures": ["HTTP C2 Beacon"],
            "mitreTechniques": [{"id": "T1071.001", "name": "Web Protocols"}],
        },
        "iocs": {
            "ips": ["198.51.100.88", "127.0.0.1", "192.168.100.2"],
            "domains": ["c2.evil-drop.example"],
            "urls": ["http://198.51.100.88:8080/gate.php?id=o'hara"],
        },
        "network_sinks": [
            {
                "type": "http",
                "request": "http://192.168.100.2:8080/gate.php",
                "headers": {"host": "192.168.100.2:8080"},
                "status": "intercepted",
            },
            {
                "type": "raw_tcp",
                "request": "TCP CONNECT 203.0.113.77:4444",
                "status": "sinked",
            },
            {
                "type": "dns",
                "request": "DNS query stage2.beacon.example",
                "response": "192.168.100.2",
                "status": "sinked",
            },
            {
                "type": "https",
                "request": "https://tls.c2.example/checkin",
                "sni": "tls.c2.example",
                "ja3": ja3_hash,
                "status": "intercepted",
            },
        ],
        "dropped_artifacts": [
            {
                "name": "stage2.elf",
                "path": "/tmp/.cache/stage2.elf",
                "sha256": drop_sha,
                "md5": drop_md5,
                "size_bytes": 4096,
            }
        ],
        "timeline": [],
    }

    # 1. STIX 2.1 validation
    stix = export_stix_bundle(session_data)
    stix_json = json.dumps(stix)
    assert stix["type"] == "bundle"
    assert "198.51.100.88" in stix_json
    assert "203.0.113.77" in stix_json
    assert "c2.evil-drop.example" in stix_json
    assert "stage2.beacon.example" in stix_json
    assert "tls.c2.example" in stix_json
    assert ja3_hash in stix_json
    assert drop_sha in stix_json
    assert "192.168.100.2" not in stix_json
    assert "127.0.0.1" not in stix_json

    malware_objs = [o for o in stix["objects"] if o["type"] == "malware"]
    assert len(malware_objs) == 1
    assert "ransomware" not in malware_objs[0]["malware_types"]
    assert "backdoor" in malware_objs[0]["malware_types"]
    assert "dropper" in malware_objs[0]["malware_types"]

    # Confirm ransomware IS included when actual ransomware indicators are present
    ransom_data = dict(session_data)
    ransom_data["verdict"] = {
        "verdict": "MALICIOUS",
        "score": 100,
        "detectedSignatures": ["Ransomware Canary Encrypted"],
        "mitreTechniques": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
    }
    stix_ransom = export_stix_bundle(ransom_data)
    ransom_malware = next(o for o in stix_ransom["objects"] if o["type"] == "malware")
    assert "ransomware" in ransom_malware["malware_types"]

    # 2. MISP 2.4 validation
    misp = export_misp_event(session_data)
    misp_attrs = misp["Event"]["Attribute"]
    misp_vals = {a["value"] for a in misp_attrs}
    assert "198.51.100.88" in misp_vals
    assert "203.0.113.77" in misp_vals
    assert "stage2.beacon.example" in misp_vals
    assert "tls.c2.example" in misp_vals
    assert ja3_hash in misp_vals
    assert drop_sha in misp_vals
    assert drop_md5 in misp_vals
    assert "192.168.100.2" not in misp_vals
    assert "127.0.0.1" not in misp_vals
    assert any(a["type"] == "ja3-fingerprint-md5" and a["value"] == ja3_hash for a in misp_attrs)

    # 3. OpenIOC 1.1 XML validation
    xml_str = export_openioc_xml(session_data)
    root = ET.fromstring(xml_str)
    assert root.tag.endswith("ioc")
    assert "198.51.100.88" in xml_str
    assert "203.0.113.77" in xml_str
    assert "stage2.beacon.example" in xml_str
    assert ja3_hash in xml_str
    assert drop_sha in xml_str
    assert drop_md5 in xml_str
    assert "/tmp/.cache/stage2.elf" in xml_str
    assert "192.168.100.2" not in xml_str
    assert "127.0.0.1" not in xml_str


def test_track2_vault_rebuilt_exports_via_api(isolated_env):
    """Vault-archived session served over /export/stix, /export/misp, and /export/openioc retains network & dropped IOCs."""
    vault, _, _, _ = isolated_env
    sess_id = "sess_w52_vault_exports"
    drop_sha = "55" * 32

    vault.archive_report_data(
        {
            "session_id": sess_id,
            "sample": {
                "name": "vault_payload.elf",
                "hashes": {"sha256": "66" * 32, "md5": "77" * 16},
                "size_bytes": 1024,
                "os_profile": "linux_alpine",
            },
            "verdict": {
                "verdict": "MALICIOUS",
                "score": 90,
                "detectedSignatures": ["C2 Outbound"],
                "mitreTechniques": [{"id": "T1071.001", "name": "Web Protocols"}],
            },
            "iocs": {
                "ips": ["198.51.100.99", "192.168.100.2"],
                "domains": ["vault-c2.example"],
                "urls": ["http://vault-c2.example/checkin"],
            },
            "network_sinks": [
                {"type": "raw_tcp", "request": "TCP CONNECT 203.0.113.99:9001", "status": "sinked"}
            ],
            "dropped_artifacts": [
                {"name": "helper.bin", "path": "/tmp/helper.bin", "sha256": drop_sha}
            ],
            "events": [],
        }
    )

    client = TestClient(app)
    r_stix = client.get(f"/api/v1/sessions/{sess_id}/export/stix")
    assert r_stix.status_code == 200
    assert "203.0.113.99" in r_stix.text
    assert "vault-c2.example" in r_stix.text
    assert drop_sha in r_stix.text
    assert "192.168.100.2" not in r_stix.text

    r_misp = client.get(f"/api/v1/sessions/{sess_id}/export/misp")
    assert r_misp.status_code == 200
    assert "203.0.113.99" in r_misp.text
    assert drop_sha in r_misp.text

    r_oioc = client.get(f"/api/v1/sessions/{sess_id}/export/openioc")
    assert r_oioc.status_code == 200
    ET.fromstring(r_oioc.text)
    assert "203.0.113.99" in r_oioc.text
    assert drop_sha in r_oioc.text


def test_track3_siem_ssrf_guard_redirects_and_audit(isolated_env, monkeypatch):
    """Verify SSRF targets are blocked by default (400), opt-in works, redirects disabled, and audit logs never leak secrets."""
    vault, audit, _, sessions_dir = isolated_env
    sess_id = "sess_w52_siem"
    s_dir = sessions_dir / sess_id
    s_dir.mkdir(parents=True, exist_ok=True)
    vault.archive_report_data(
        {
            "session_id": sess_id,
            "sample": {"name": "siem_probe.sh", "hashes": {"sha256": "aa" * 32}},
            "verdict": {"verdict": "CLEAN", "score": 0},
            "events": [],
            "network_sinks": [],
        }
    )

    prev_allow = settings.ALLOW_PRIVATE_SIEM_TARGETS
    prev_auth = settings.AUTH_ENABLED
    prev_analyst_key = settings.ANALYST_API_KEY
    prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")

    object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", False)
    object.__setattr__(settings, "AUTH_ENABLED", True)
    object.__setattr__(settings, "ANALYST_API_KEY", "w52-analyst-secret-token")
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")
    monkeypatch.delenv("MALVIM_ALLOW_PRIVATE_SIEM_TARGETS", raising=False)

    client = TestClient(app)
    headers = {"X-API-Key": "w52-analyst-secret-token"}

    try:
        blocked_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:9200",
            "http://localhost:8080/ingest",
            "http://[::1]:9200",
            "http://10.0.0.5:8088",
            "https://192.168.1.50/hec",
        ]
        for target_url in blocked_urls:
            with pytest.raises(ValueError, match="Blocked SIEM destination"):
                forward_session_telemetry(
                    session_data={"session_id": sess_id, "sample": {"name": "x"}, "verdict": {}},
                    target="webhook",
                    config={"endpoint": target_url},
                    dry_run=True,
                )

            r_siem = client.post(
                "/api/v1/system/siem/test",
                headers=headers,
                json={
                    "target": "elasticsearch",
                    "config": {"endpoint": target_url, "api_key": "SUPER_SECRET_ES_KEY"},
                },
            )
            assert r_siem.status_code == 400, f"Expected 400 for {target_url}, got {r_siem.status_code}"

        # DNS rebinding check: public-looking domain resolving to 169.254.169.254 must fail
        with patch(
            "app.integrations.soar_forwarders.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
        ):
            r_dns_ssrf = client.post(
                "/api/v1/system/siem/test",
                headers=headers,
                json={
                    "target": "webhook",
                    "config": {"endpoint": "https://rebind.evil.test/hook"},
                },
            )
            assert r_dns_ssrf.status_code == 400

        # /forward records audit event without leaking secret token, and blocks private IPs
        r_fwd_blk = client.post(
            f"/api/v1/sessions/{sess_id}/forward",
            headers=headers,
            json={
                "target": "splunk",
                "config": {"endpoint": "http://169.254.169.254/hec", "api_key": "SPLUNK_SECRET_999"},
                "dry_run": True,
            },
        )
        assert r_fwd_blk.status_code == 400

        r_fwd_ok = client.post(
            f"/api/v1/sessions/{sess_id}/forward",
            headers=headers,
            json={
                "target": "splunk",
                "config": {
                    "endpoint": "https://splunk.enterprise.local:8088",
                    "api_key": "SPLUNK_SECRET_999",
                },
                "dry_run": True,
            },
        )
        assert r_fwd_ok.status_code == 200, r_fwd_ok.text

        audit_logs = audit.get_recent(limit=20)
        assert any(row["action"] == "forward_siem_dry_run" and row["user_id"] == "analyst_api_user" for row in audit_logs)
        assert any(row["action"] == "forward_siem_blocked" for row in audit_logs)
        serialized_audit = json.dumps(audit_logs)
        assert "SPLUNK_SECRET_999" not in serialized_audit
        assert "SUPER_SECRET_ES_KEY" not in serialized_audit

        # follow_redirects=False is enforced on live httpx.Client calls
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.text = "ok"
        fake_resp.raise_for_status.return_value = None
        fake_client = MagicMock()
        fake_client.post.return_value = fake_resp
        fake_cm = MagicMock()
        fake_cm.__enter__.return_value = fake_client
        fake_cm.__exit__.return_value = False

        with patch("app.integrations.soar_forwarders.httpx.Client", return_value=fake_cm) as client_cls:
            live_res = forward_session_telemetry(
                session_data={"session_id": sess_id, "sample": {"name": "x"}, "verdict": {}},
                target="webhook",
                config={"endpoint": "https://siem.example.com/hook", "secret": "TOP_SECRET_HMAC"},
                dry_run=False,
            )
            assert live_res["success"] is True
            assert client_cls.call_args.kwargs.get("follow_redirects") is False

        # Explicit opt-in permits private/loopback targets
        object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", True)
        r_opt_in = client.post(
            "/api/v1/system/siem/test",
            headers=headers,
            json={
                "target": "elasticsearch",
                "config": {"endpoint": "http://127.0.0.1:9200", "api_key": "es-local-key"},
            },
        )
        assert r_opt_in.status_code == 200
    finally:
        object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", prev_allow)
        object.__setattr__(settings, "AUTH_ENABLED", prev_auth)
        object.__setattr__(settings, "ANALYST_API_KEY", prev_analyst_key)
        if prev_bypass is None:
            os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
        else:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = prev_bypass

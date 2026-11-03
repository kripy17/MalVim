"""Unit and integration tests for MalVim Persistent Threat Vault & SOAR Webhooks."""

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient, Response

from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.models import SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.integrations.webhooks import WebhookDispatcher
from app.main import app
from app.telemetry.models import ActorInfo, GuestEvent, NetworkSinkEntry


@pytest.fixture
def temp_vault(tmp_path):
    """Provide an isolated ThreatVault instance with a temporary database file."""
    db_file = tmp_path / "test_vault.db"
    ThreatVault.reset_instance()
    vault = ThreatVault(db_path=db_file)
    yield vault
    ThreatVault.reset_instance()


def test_vault_init_and_empty_search(temp_vault):
    """Verify clean SQLite database initialization and empty state query."""
    assert temp_vault.db_path.exists()
    entries, total = temp_vault.list_entries()
    assert entries == []
    assert total == 0

    stats = temp_vault.get_stats()
    assert stats["total_detonations"] == 0
    assert stats["malicious_count"] == 0
    assert stats["unique_samples"] == 0


def test_archive_report_data_and_search_filters(temp_vault):
    """Verify saving report dictionaries and querying with multi-field search and severity filters."""
    # Seed 3 distinct entries: 1 Malicious, 1 Suspicious, 1 Clean
    report_mal = {
        "session_id": "sess_ransom_001",
        "sample": {
            "name": "wannacry_variant.exe",
            "hashes": {
                "sha256": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
                "md5": "db349b97c37d22f5ea1d063f73030fa2",
            },
            "size_bytes": 3514368,
            "os_profile": "win10_x64",
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 100,
            "confidence": 0.99,
            "detectedSignatures": ["Ransomware.WannaCry.ShadowCopyDelete", "YARA: Rule_WannaCry_Killswitch"],
            "mitreTechniques": [{"id": "T1490", "name": "Inhibit System Recovery"}],
            "extractedConfigs": {"family": "WannaCry Ransomware"},
        },
        "iocs": {"c2_ips": ["192.168.100.1"], "domains": ["killswitch.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"]},
        "timeline": [{"action": "vssadmin_delete", "relative_sec": 1.2}],
        "keyframes": [{"relative_sec": 6.0, "label": "Desktop Encrypted"}],
        "network_sinks": [{"protocol": "HTTP", "relative_sec": 1.5}],
    }

    report_susp = {
        "session_id": "sess_dropper_002",
        "sample": {
            "name": "setup_invoice.sh",
            "hashes": {
                "sha256": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
                "md5": "aabbccddeeff0011",
            },
            "size_bytes": 1024,
            "os_profile": "linux_alpine",
        },
        "verdict": {
            "verdict": "SUSPICIOUS",
            "score": 55,
            "confidence": 0.70,
            "detectedSignatures": ["Unsigned ELF Dropper Heuristic"],
            "mitreTechniques": [{"id": "T1059.004", "name": "Unix Shell Execution"}],
            "extractedConfigs": {"family": "ShellDropper"},
        },
        "iocs": {"domains": ["stage2.evil.com"]},
        "timeline": [],
        "keyframes": [],
        "network_sinks": [],
    }

    report_clean = {
        "session_id": "sess_clean_003",
        "sample": {
            "name": "busybox",
            "hashes": {
                "sha256": "cafebabe11223344556677889900aabbccddeeffcafebabe1122334455667788",
                "md5": "cafebabe00112233",
            },
            "size_bytes": 1048576,
            "os_profile": "linux_alpine",
        },
        "verdict": {
            "verdict": "CLEAN",
            "score": 0,
            "confidence": 1.0,
            "detectedSignatures": [],
            "mitreTechniques": [],
            "extractedConfigs": {},
        },
        "iocs": {},
        "timeline": [],
        "keyframes": [],
        "network_sinks": [],
    }

    entry1 = temp_vault.archive_report_data(report_mal)
    entry2 = temp_vault.archive_report_data(report_susp)
    entry3 = temp_vault.archive_report_data(report_clean)

    assert entry1.session_id == "sess_ransom_001"
    assert entry1.verdict_score == 100
    assert entry1.verdict_severity == "MALICIOUS"
    assert entry1.detected_rat == "WannaCry Ransomware"

    # Query all
    entries, total = temp_vault.list_entries()
    assert total == 3
    assert len(entries) == 3

    # Query with severity filter
    mal_entries, mal_total = temp_vault.list_entries(severity="MALICIOUS")
    assert mal_total == 1
    assert mal_entries[0].sample_name == "wannacry_variant.exe"

    susp_entries, susp_total = temp_vault.list_entries(severity="SUSPICIOUS")
    assert susp_total == 1
    assert susp_entries[0].sample_name == "setup_invoice.sh"

    # Text search by hash fragment
    hash_entries, hash_total = temp_vault.list_entries(query="ed01ebfb")
    assert hash_total == 1
    assert hash_entries[0].session_id == "sess_ransom_001"

    # Text search by domain
    domain_entries, domain_total = temp_vault.list_entries(query="stage2.evil.com")
    assert domain_total == 1
    assert domain_entries[0].session_id == "sess_dropper_002"

    # Text search by MITRE technique
    mitre_entries, mitre_total = temp_vault.list_entries(query="T1490")
    assert mitre_total == 1
    assert mitre_entries[0].session_id == "sess_ransom_001"

    # Stats check
    stats = temp_vault.get_stats()
    assert stats["total_detonations"] == 3
    assert stats["malicious_count"] == 1
    assert stats["suspicious_count"] == 1
    assert stats["clean_count"] == 1
    assert stats["unique_samples"] == 3


def test_vault_get_and_delete(temp_vault):
    """Verify retrieving individual session bundles and deleting records."""
    report = {
        "session_id": "sess_to_delete",
        "sample": {"name": "test.elf", "hashes": {"sha256": "abcd1234"}},
        "verdict": {"verdict": "CLEAN", "score": 10},
    }
    temp_vault.archive_report_data(report)

    # Fetch existing
    e = temp_vault.get_entry("sess_to_delete")
    assert e is not None
    assert e.sample_name == "test.elf"
    assert e.full_bundle is not None
    assert e.full_bundle["session_id"] == "sess_to_delete"

    # Fetch non-existing
    assert temp_vault.get_entry("sess_non_existent") is None

    # Delete
    assert temp_vault.delete_entry("sess_to_delete") is True
    assert temp_vault.get_entry("sess_to_delete") is None
    assert temp_vault.delete_entry("sess_to_delete") is False


def test_webhook_dispatcher_formatting():
    """Verify Slack, Discord, and SIEM JSON formatting for detonation results."""
    entry = VaultEntry(
        session_id="sess_alert_99",
        created_at=1730542800.0,
        created_at_iso="2026-11-02T10:20:00Z",
        sample_name="trojan.exe",
        sample_sha256="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        sample_md5="098f6bcd4621d373cade4e832627b4f6",
        sample_size=65536,
        os_profile="win10_x64",
        verdict_score=95,
        verdict_severity="MALICIOUS",
        verdict_confidence=0.98,
        detected_rat="AsyncRAT",
        detected_signatures=["Process Hollowing T1055", "AsyncRAT C2 Config Exfiltrated"],
        mitre_techniques=[{"id": "T1055", "name": "Process Injection"}],
        ioc_summary={"c2_ips": ["192.168.100.2"], "domains": ["gate.evil.com"]},
    )

    # Slack format
    slack_payload = WebhookDispatcher.format_slack(entry)
    assert "🚨 *MalVim Detonation Alert*" in slack_payload["text"]
    assert "attachments" in slack_payload
    attachment = slack_payload["attachments"][0]
    assert attachment["color"] == "#ef4444"
    assert any(f["title"] == "Verdict" and "MALICIOUS" in f["value"] for f in attachment["fields"])
    assert any(f["title"] == "Family / RAT" and "AsyncRAT" in f["value"] for f in attachment["fields"])

    # Discord format
    discord_payload = WebhookDispatcher.format_discord(entry)
    assert "content" in discord_payload
    assert "embeds" in discord_payload
    embed = discord_payload["embeds"][0]
    assert embed["color"] == 15680580  # red
    assert any(f["name"] == "Verdict" and "MALICIOUS" in f["value"] for f in embed["fields"])

    # SIEM format
    siem_payload = WebhookDispatcher.format_siem(entry)
    assert siem_payload["source"] == "malvim"
    assert siem_payload["sourcetype"] == "malware_detonation"
    assert siem_payload["event"]["verdict"]["score"] == 95
    assert siem_payload["event"]["verdict"]["detected_rat"] == "AsyncRAT"

    # Auto-detection
    assert WebhookDispatcher.detect_format("https://hooks.slack.com/services/T00/B00/X00") == "slack"
    assert WebhookDispatcher.detect_format("https://discord.com/api/webhooks/123/abc") == "discord"
    assert WebhookDispatcher.detect_format("https://siem.corp.internal/webhook", override_format="siem") == "siem"


@pytest.mark.asyncio
async def test_webhook_dispatcher_dispatch_success_and_failure():
    """Verify asynchronous HTTP POST delivery and graceful exception resilience."""
    entry = VaultEntry(
        session_id="sess_wh_test",
        created_at=1730542800.0,
        created_at_iso="2026-11-02T10:20:00Z",
        sample_name="sample.bin",
        sample_sha256="1234567890abcdef",
        verdict_score=90,
        verdict_severity="MALICIOUS",
    )

    # 1. Success mock
    mock_resp = Response(status_code=200, json={"ok": True})
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_resp
        success = await WebhookDispatcher.send_webhook(
            entry,
            webhook_url="https://hooks.slack.com/services/test",
            format_type="slack",
        )
        assert success is True
        mock_post.assert_awaited_once()

    # 2. Failure HTTP 500 mock
    mock_fail_resp = Response(status_code=500, text="Internal Server Error")
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_fail_resp
        success = await WebhookDispatcher.send_webhook(
            entry,
            webhook_url="https://hooks.slack.com/services/test",
        )
        assert success is False

    # 3. Network timeout exception resilience
    with patch("httpx.AsyncClient.post", side_effect=Exception("Connection refused")):
        success = await WebhookDispatcher.send_webhook(
            entry,
            webhook_url="https://hooks.slack.com/services/test",
        )
        assert success is False


@pytest.mark.asyncio
async def test_api_vault_endpoints(temp_vault):
    """Verify REST API endpoints for querying, viewing, deleting, and testing webhooks on vault sessions."""
    # Seed vault via singleton
    ThreatVault._instance = temp_vault

    report = {
        "session_id": "sess_api_test_001",
        "sample": {
            "name": "c2_agent.elf",
            "hashes": {"sha256": "deadbeefcafebabe1122334455667788"},
            "size_bytes": 40960,
            "os_profile": "linux_alpine",
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 92,
            "confidence": 0.95,
            "detectedSignatures": ["Linux.Trojan.Cryptominer"],
            "mitreTechniques": [{"id": "T1496", "name": "Resource Hijacking"}],
            "extractedConfigs": {"family": "LinuxCoinMiner"},
        },
        "iocs": {"domains": ["miner.pool.com"]},
        "timeline": [{"action": "connect", "relative_sec": 3.0}],
        "keyframes": [],
        "network_sinks": [],
    }
    temp_vault.archive_report_data(report)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # 1. GET /api/v1/vault
        resp_list = await ac.get("/api/v1/vault?q=c2_agent")
        assert resp_list.status_code == 200
        data = resp_list.json()
        assert data["total"] == 1
        assert len(data["entries"]) == 1
        assert data["entries"][0]["session_id"] == "sess_api_test_001"
        assert data["entries"][0]["sample_name"] == "c2_agent.elf"

        # 2. GET /api/v1/vault/stats
        resp_stats = await ac.get("/api/v1/vault/stats")
        assert resp_stats.status_code == 200
        stats = resp_stats.json()
        assert stats["total_detonations"] == 1
        assert stats["malicious_count"] == 1

        # 3. GET /api/v1/vault/{session_id}
        resp_get = await ac.get("/api/v1/vault/sess_api_test_001")
        assert resp_get.status_code == 200
        entry_data = resp_get.json()
        assert entry_data["session_id"] == "sess_api_test_001"
        assert "full_bundle" in entry_data
        assert entry_data["full_bundle"]["session_id"] == "sess_api_test_001"

        # 4. POST /api/v1/vault/{session_id}/webhook (mock delivery)
        with patch("app.api.vault.WebhookDispatcher.send_webhook", new_callable=AsyncMock) as mock_wh:
            mock_wh.return_value = True
            resp_wh = await ac.post(
                "/api/v1/vault/sess_api_test_001/webhook",
                json={"webhook_url": "https://hooks.slack.com/services/custom", "format_type": "slack"},
            )
            assert resp_wh.status_code == 200
            wh_data = resp_wh.json()
            assert wh_data["status"] == "delivered"
            assert wh_data["delivered"] is True

        # 5. DELETE /api/v1/vault/{session_id}
        resp_del = await ac.delete("/api/v1/vault/sess_api_test_001")
        assert resp_del.status_code == 200
        assert resp_del.json()["status"] == "deleted"

        # 6. Verify 404 after delete
        resp_404 = await ac.get("/api/v1/vault/sess_api_test_001")
        assert resp_404.status_code == 404


@pytest.mark.asyncio
async def test_session_termination_archives_to_vault(tmp_path, temp_vault):
    """Verify that when a HypervisorSession terminates, it automatically archives to ThreatVault."""
    ThreatVault._instance = temp_vault

    session_id = "sess_teardown_auto_vault"
    config = SessionConfig(
        session_id=session_id,
        custom_sessions_dir=tmp_path / "sessions",
    )
    session = HypervisorSession(config=config, vnc_display=23, ws_port=6096)
    await session.initialize()

    # Seed an event
    ev = GuestEvent(
        session_id=session_id,
        seq=1,
        relative_sec=0.5,
        category="process",
        action="process_create",
        actor=ActorInfo(pid=100, exe="test.elf"),
    )
    session.events_history.append(ev)

    # Terminate session
    await session.terminate(reason="test_termination")

    # Verify session is in vault
    entry = temp_vault.get_entry(session_id)
    assert entry is not None
    assert entry.session_id == session_id
    assert entry.events_count >= 1


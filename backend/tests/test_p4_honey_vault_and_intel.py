"""Unit and Integration Tests for Phase P4:
1. Honey-Vault Decoy Trap & Canary Credential Detection.
2. Anti-Analysis Evasion Radar & Countermeasure Scorecard.
3. 400ms COW Micro-Checkpoints (Time-Travel Branching).
4. Global Threat Intel Hub & Firewall Blocklist Export (/intel).
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.honey_vault import (
    HONEY_DECOYS,
    HoneyVaultManager,
    inspect_path_for_honey_vault,
    inspect_event_for_honey_vault,
)
from app.analysis.evasion_radar import (
    EVASION_SIGNATURES,
    EvasionRadar,
    inspect_event_for_evasion,
)
from app.api.sessions import get_manager
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession
from app.main import app
from app.telemetry.models import GuestEvent, ActorInfo, EventTarget


# ---------------------------------------------------------------------------
# Unit Tests: Honey-Vault Decoy Trap
# ---------------------------------------------------------------------------


def test_honey_vault_path_inspection():
    """Verify canary paths detect common infostealer access patterns."""
    # AWS Credentials
    b_aws = inspect_path_for_honey_vault("C:\\Users\\Analyst\\.aws\\credentials", pid=101, process_name="redline.exe")
    assert b_aws is not None
    assert b_aws.decoy_type == "aws_credentials"
    assert b_aws.mitre_technique == "T1552.001"

    # Chrome Login Data
    b_chrome = inspect_path_for_honey_vault(
        "C:\\Users\\User\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
        pid=102,
        process_name="stealer.exe",
    )
    assert b_chrome is not None
    assert b_chrome.decoy_type == "chrome_login_data"

    # KeePass Vault
    b_kdbx = inspect_path_for_honey_vault("D:\\Backups\\vault.kdbx", pid=103, process_name="agent_tesla.exe")
    assert b_kdbx is not None
    assert b_kdbx.decoy_type == "keepass_database"

    # Bitcoin Wallet
    b_btc = inspect_path_for_honey_vault("C:\\Users\\User\\AppData\\Roaming\\Bitcoin\\wallet.dat", pid=104, process_name="cli.exe")
    assert b_btc is not None
    assert b_btc.decoy_type == "crypto_wallet"

    # SSH Key
    b_ssh = inspect_path_for_honey_vault("/home/analyst/.ssh/id_rsa", pid=105, process_name="darkcomet")
    assert b_ssh is not None
    assert b_ssh.decoy_type == "ssh_private_key"


def test_honey_vault_system_whitelist():
    """Ensure legitimate operating system processes do not trigger canary breaches."""
    b_svchost = inspect_path_for_honey_vault("C:\\Users\\Admin\\.aws\\credentials", pid=4, process_name="svchost.exe")
    assert b_svchost is None

    b_explorer = inspect_path_for_honey_vault(
        "C:\\Users\\User\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
        pid=500,
        process_name="explorer.exe",
    )
    assert b_explorer is None


def test_honey_vault_event_inspection():
    """Verify GuestEvent stream inspection records breaches and escalates verdict."""
    manager = HoneyVaultManager(session_id="test_sess_hv")

    ev = GuestEvent(
        session_id="test_sess_hv",
        action="read",
        category="file",
        severity="info",
        actor=ActorInfo(pid=888, exe="C:\\temp\\malware.exe", cmdline="malware.exe"),
        target=EventTarget(type="file", path="C:\\Users\\Admin\\.aws\\credentials"),
    )

    breach = manager.process_event(ev)
    assert breach is not None
    assert manager.is_breached is True
    assert ev.severity == "malicious"
    assert "honey_vault:breached" in ev.tags


# ---------------------------------------------------------------------------
# Unit Tests: Anti-Analysis Evasion Radar
# ---------------------------------------------------------------------------


def test_evasion_radar_detection():
    """Verify evasion patterns identify sleep delays, debugger checks, and hypervisor scans."""
    radar = EvasionRadar(session_id="test_sess_er")

    # 1. Extended sleep delay
    ev_sleep = GuestEvent(
        session_id="test_sess_er",
        action="Sleep(120000)",
        category="api_call",
        actor=ActorInfo(pid=999, exe="dropper.exe"),
    )
    t1 = radar.process_event(ev_sleep)
    assert t1 is not None
    assert t1.id == "timing_delay"
    assert "Hypervisor Time-Warp" in t1.countermeasure

    # 2. PEB BeingDebugged check
    ev_peb = GuestEvent(
        session_id="test_sess_er",
        action="IsDebuggerPresent",
        category="api_call",
        actor=ActorInfo(pid=999, exe="dropper.exe"),
    )
    t2 = radar.process_event(ev_peb)
    assert t2 is not None
    assert t2.id == "debugger_peb"
    assert "Thwarted (Zero Spoofed" in t2.countermeasure

    # 3. Mouse Activity Query
    ev_mouse = GuestEvent(
        session_id="test_sess_er",
        action="GetCursorPos",
        category="api_call",
        actor=ActorInfo(pid=999, exe="dropper.exe"),
    )
    t3 = radar.process_event(ev_mouse)
    assert t3 is not None
    assert t3.id == "mouse_activity"
    assert "Mouse Jitter" in t3.countermeasure

    assert radar.thwarted_count == 3
    summary = radar.get_summary()
    assert summary["thwarted_count"] == 3


# ---------------------------------------------------------------------------
# Integration Tests: Micro-Checkpoints, Honey-Vault & Evasion API
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_session():
    """Setup a live mock HypervisorSession for API endpoint testing."""
    manager = get_manager()
    cfg = SessionConfig(
        session_id="sess_p4_test",
        sample_path=None,
        os_profile="linux_alpine",
        timeout_sec=300,
        ram_mb=1024,
        smp_cores=1,
    )
    session = HypervisorSession(config=cfg, vnc_display=99, ws_port=6099)
    session.status.state = SessionState.RUNNING
    manager._sessions["sess_p4_test"] = session
    yield session
    manager._sessions.pop("sess_p4_test", None)


@pytest.mark.asyncio
async def test_micro_checkpoints_api(mock_session):
    """Test 400ms COW micro-checkpoint creation, retrieval and revert endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Create Checkpoint
        res_create = await client.post(
            "/api/v1/sessions/sess_p4_test/checkpoint",
            json={"name": "pre_payload_launch"},
        )
        assert res_create.status_code == 200
        data_create = res_create.json()
        assert data_create["status"] == "created"
        assert data_create["tag"] == "pre_payload_launch"
        assert "elapsed_ms" in data_create
        assert len(data_create["checkpoints"]) == 1

        # List Checkpoints
        res_list = await client.get("/api/v1/sessions/sess_p4_test/checkpoints")
        assert res_list.status_code == 200
        data_list = res_list.json()
        assert data_list["count"] == 1
        assert data_list["checkpoints"][0]["tag"] == "pre_payload_launch"

        # Revert Checkpoint
        res_revert = await client.post(
            "/api/v1/sessions/sess_p4_test/revert",
            json={"checkpoint_id": "pre_payload_launch"},
        )
        assert res_revert.status_code == 200
        data_revert = res_revert.json()
        assert data_revert["status"] == "reverted"
        assert data_revert["reverted_to"] == "pre_payload_launch"
        assert "elapsed_ms" in data_revert


@pytest.mark.asyncio
async def test_honey_vault_api_endpoints(mock_session):
    """Test Honey-Vault status and breach reporting API endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Initial status - zero breaches
        res_init = await client.get("/api/v1/sessions/sess_p4_test/honey_vault")
        assert res_init.status_code == 200
        data_init = res_init.json()
        assert data_init["breached"] is False
        assert data_init["breach_count"] == 0
        assert len(data_init["decoys_seeded"]) >= 4

        # 2. Simulate stealer breach
        res_breach = await client.post(
            "/api/v1/sessions/sess_p4_test/honey_vault/breach",
            json={
                "pid": 31337,
                "process_name": "infostealer.exe",
                "target_file": "AppData\\Roaming\\.aws\\credentials",
                "decoy_type": "aws_credentials",
            },
        )
        assert res_breach.status_code == 200
        data_breach = res_breach.json()
        assert data_breach["status"] == "breach_recorded"
        assert data_breach["breach"]["decoy_type"] == "aws_credentials"
        assert data_breach["summary"]["breached"] is True

        # Verify session verdict automatically escalated to MALICIOUS with score 100
        assert mock_session.status.verdict == "MALICIOUS"
        assert mock_session.status.verdict_score == 100


@pytest.mark.asyncio
async def test_evasion_radar_api_endpoints(mock_session):
    """Test Evasion Radar status and trick reporting API endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Initial status
        res_init = await client.get("/api/v1/sessions/sess_p4_test/evasion_radar")
        assert res_init.status_code == 200
        data_init = res_init.json()
        assert data_init["thwarted_count"] == 0
        assert len(data_init["catalog"]) >= 4

        # Report trick
        res_trick = await client.post(
            "/api/v1/sessions/sess_p4_test/evasion_radar/trick",
            json={
                "trick_id": "debugger_peb",
                "pid": 1234,
                "process_name": "mal.exe",
                "details": {"test": True},
            },
        )
        assert res_trick.status_code == 200
        data_trick = res_trick.json()
        assert data_trick["status"] == "trick_recorded"
        assert data_trick["trick"]["id"] == "debugger_peb"
        assert data_trick["summary"]["thwarted_count"] == 1


# ---------------------------------------------------------------------------
# Integration Tests: Global Threat Intel Hub (/intel)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_intel_stats_endpoint():
    """Test /api/v1/intel/stats aggregation metrics."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/intel/stats")
        assert res.status_code == 200
        data = res.json()
        assert "total_iocs" in data
        assert "iocs_by_type" in data
        assert "top_families" in data
        assert "top_ports" in data
        assert len(data["top_ports"]) > 0


@pytest.mark.asyncio
async def test_intel_blocklist_feed_endpoint():
    """Test /api/v1/intel/blocklist.txt returns compliant plain-text EDL feed."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/intel/blocklist.txt")
        assert res.status_code == 200
        assert "text/plain" in res.headers["content-type"]
        body = res.text
        assert "# OpenWare Automated Threat Intelligence & C2 Firewall Blocklist Feed (EDL)" in body
        assert "# Unique Indicators:" in body
        # Should not contain 127.0.0.1 or private range in blocklist entries
        lines = [line.strip() for line in body.splitlines() if line and not line.startswith("#")]
        for item in lines:
            assert not item.startswith("127.")
            assert not item.startswith("10.")
            assert not item.startswith("192.168.")


@pytest.mark.asyncio
async def test_intel_search_endpoint():
    """Test /api/v1/intel/search querying across vault and active sessions."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/intel/search?q=&limit=10")
        assert res.status_code == 200
        data = res.json()
        assert "total" in data
        assert "results" in data
        assert isinstance(data["results"], list)

"""Comprehensive Unit and Integration Tests for Phase 7:
Sandbox Safety, Host Hardening, Honeytoken Defenses, and Defanged Downloads.
"""

import base64
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from app.analysis.canary import (
    CANARY_FILES,
    calculate_entropy,
    inspect_command_line_for_recovery_inhibition,
    inspect_file_for_ransomware,
)
from app.analysis.verdict import calculate_verdict
from app.api.sessions import download_defanged_artifact, set_manager
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app
from app.network.honeytoken_detector import (
    HONEYTOKEN_SIGNATURES,
    HoneytokenDetector,
)
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient


# -----------------------------------------------------------------------------
# 1. Honeytoken Detector Tests
# -----------------------------------------------------------------------------


def test_honeytoken_detector_text_matching():
    """Verify honeytoken detector matches plaintext, unquoted, and base64 strings."""
    detector = HoneytokenDetector()

    # Plain text AWS key match
    matches = detector.inspect_text("Found credential AKIAIOSFODNN7CANARY in logs", location="stdout")
    assert len(matches) == 1
    assert matches[0].token_id == "aws_access_key"
    assert matches[0].token_value == "AKIAIOSFODNN7CANARY"
    assert "honeytoken:aws" in matches[0].tags

    # URL encoded corporate username
    matches_url = detector.inspect_text("user=sec_admin%40corp.internal&action=auth", location="query")
    assert len(matches_url) == 1
    assert matches_url[0].token_id == "corp_username"
    assert matches_url[0].token_value == "sec_admin@corp.internal"

    # Base64 encoded canary token
    raw_key = "malvim-canary-key"
    b64_key = base64.b64encode(raw_key.encode("ascii")).decode("ascii")
    matches_b64 = detector.inspect_text(f"Authorization: Basic {b64_key}", location="header")
    assert len(matches_b64) >= 1
    assert any(m.token_id == "ssh_key" for m in matches_b64)

    # Empty string produces zero matches
    assert detector.inspect_text("") == []


def test_honeytoken_detector_http_components():
    """Verify HTTP request inspection across path, query, headers, and body."""
    detector = HoneytokenDetector()

    # 1. In path query
    m_path = detector.inspect_http("GET", "/exfil?aws_key=AKIAIOSFODNN7CANARY", {})
    assert len(m_path) == 1
    assert m_path[0].token_id == "aws_access_key"

    # 2. In HTTP Header
    m_header = detector.inspect_http("POST", "/upload", {"X-Wallet": "bc1qcanarytoken"})
    assert len(m_header) == 1
    assert m_header[0].token_id == "crypto_wallet"

    # 3. In HTTP Body (bytes and str)
    body_str = "username=sec_admin@corp.internal&password=Hunter2!CanaryToken"
    m_body = detector.inspect_http("POST", "/login", {}, body=body_str)
    assert len(m_body) == 2
    ids = {m.token_id for m in m_body}
    assert "corp_username" in ids
    assert "corp_password" in ids


def test_honeytoken_detector_dns():
    """Verify DNS query inspection detects honeytoken leak in tunneling."""
    detector = HoneytokenDetector()

    m_dns = detector.inspect_dns("AKIAIOSFODNN7CANARY.attacker.com")
    assert len(m_dns) == 1
    assert m_dns[0].token_id == "aws_access_key"
    assert m_dns[0].location == "dns_query"

    # Benign query has no hits
    assert detector.inspect_dns("api.github.com") == []


def test_honeytoken_verdict_conclusive_malicious():
    """Verify honeytoken exfiltration event forces score=100 and MALICIOUS verdict."""
    event = GuestEvent(
        session_id="sess_honeytoken_test",
        seq=1,
        timestamp_ns=1000000,
        relative_sec=1.5,
        category="security",
        action="honeytoken_exfiltration",
        actor=ActorInfo(pid=1337, exe="/tmp/stealer.bin", cmdline="./stealer.bin"),
        target=EventTarget(type="socket", addr="198.51.100.1", port=443),
        tags=["honeytoken:tripped", "honeytoken:aws", "T1555", "T1048"],
        severity="malicious",
        source="honeytoken_detector",
    )

    verdict = calculate_verdict([event])
    assert verdict.score == 100
    assert verdict.verdict == "MALICIOUS"
    assert "Conclusive Infostealer Exfiltration" in verdict.detectedSignatures
    assert any(t["id"] == "T1555" for t in verdict.mitreTechniques)
    assert any(t["id"] == "T1048" for t in verdict.mitreTechniques)


# -----------------------------------------------------------------------------
# 2. Ransomware Canary & Entropy Tests
# -----------------------------------------------------------------------------


def test_shannon_entropy_calculation():
    """Verify calculate_entropy correctly distinguishes plaintext from encrypted data."""
    # Empty byte sequence
    assert calculate_entropy(b"") == 0.0

    # Low entropy: repeated single byte (entropy = 0)
    assert calculate_entropy(b"A" * 1000) == 0.0

    # Moderate entropy: standard ASCII text (usually 3.0 to 4.8)
    plain_text = b"This is a confidential corporate report for payroll analysis 2026." * 10
    ent_text = calculate_entropy(plain_text)
    assert 3.0 <= ent_text <= 5.0

    # High entropy: pseudorandom/encrypted data (>= 7.5)
    random_bytes = os.urandom(2048)
    ent_rand = calculate_entropy(random_bytes)
    assert ent_rand >= 7.5


def test_ransomware_canary_extension_and_deletion():
    """Verify canary traps detect extension renaming, encryption, and deletion."""
    # 1. Renamed to ransomware extension
    res_ext = inspect_file_for_ransomware(
        path="/root/Desktop/payroll_2026.docx.locked",
        content=b"test encrypted",
    )
    assert res_ext is not None
    assert res_ext["rule"] == "Ransomware Extension Appended"
    assert "T1486" in res_ext["tags"]

    # 2. High entropy written to canary file
    high_ent_data = os.urandom(1024)
    res_ent = inspect_file_for_ransomware(
        path="/root/Desktop/payroll_2026.docx",
        content=high_ent_data,
    )
    assert res_ent is not None
    assert res_ent["rule"] == "Canary File Encrypted (High Entropy)"
    assert res_ent["entropy"] >= 7.5
    assert "data_encrypted" in res_ent["tags"]

    # 3. Deletion of canary file
    res_del = inspect_file_for_ransomware(
        path="/root/Documents/financials.xlsx",
        is_deleted=True,
    )
    assert res_del is not None
    assert res_del["rule"] == "Canary File Deletion"
    assert "canary:deleted" in res_del["tags"]

    # 4. Normal document read/write without high entropy
    res_normal = inspect_file_for_ransomware(
        path="/root/Documents/notes.txt",
        content=b"normal notes content",
    )
    assert res_normal is None


def test_recovery_inhibition_command_inspection():
    """Verify detection of shadow copy deletion and boot recovery inhibition."""
    commands = [
        ("vssadmin.exe delete shadows /all /quiet", "VSSAdmin Shadow Copy Deletion"),
        ("wmic shadowcopy delete", "WMIC Shadow Copy Invalidation"),
        ("wbadmin delete catalog -quiet", "WBAdmin Backup Catalog Deletion"),
        ("bcdedit /set {default} bootstatuspolicy ignoreallfailures", "BCDEdit Ignore Boot Failures"),
        ("bcdedit.exe /set {default} recoveryenabled no", "BCDEdit Disable System Recovery"),
    ]

    for cmd, expected_rule in commands:
        match = inspect_command_line_for_recovery_inhibition(cmd)
        assert match is not None, f"Failed to match command: {cmd}"
        assert match["rule"] == expected_rule
        assert match["mitre_technique"] == "T1490"

    # Benign commands should not match
    assert inspect_command_line_for_recovery_inhibition("dir C:\\Windows\\System32") is None
    assert inspect_command_line_for_recovery_inhibition("uname -a") is None


def test_ransomware_verdict_triggers_malicious():
    """Verify ransomware canary trip event sets score >= 95 and MALICIOUS verdict."""
    event = GuestEvent(
        session_id="sess_canary_test",
        seq=1,
        timestamp_ns=2000000,
        relative_sec=2.1,
        category="security",
        action="ransomware_canary_tripped",
        actor=ActorInfo(pid=2048, exe="/tmp/ransomware.exe", cmdline="./ransomware.exe"),
        target=EventTarget(type="file", path="/root/Desktop/payroll_2026.docx.locked"),
        tags=["ransomware", "canary:tripped", "data_encrypted", "T1486", "T1490"],
        severity="malicious",
        source="canary_trap",
    )

    verdict = calculate_verdict([event])
    assert verdict.score >= 95
    assert verdict.verdict == "MALICIOUS"
    assert "Ransomware Canary Tripped" in verdict.detectedSignatures
    assert any(t["id"] == "T1486" for t in verdict.mitreTechniques)
    assert any(t["id"] == "T1490" for t in verdict.mitreTechniques)


# -----------------------------------------------------------------------------
# 3. Emergency Panic Kill Switch Tests
# -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_panic_kill_hypervisor_session():
    """Verify HypervisorSession.panic() terminates process instantly and unlinks sockets."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_panic_"))
    try:
        config = SessionConfig(
            session_id="sess_panic_test",
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=60,
        )
        session = HypervisorSession(config=config, vnc_display=18, ws_port=6088)

        # Mock hypervisor process
        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.returncode = None
        mock_proc.poll.return_value = None
        mock_proc.kill.return_value = None
        mock_proc.wait = AsyncMock(return_value=0)
        session._process = mock_proc

        # Create dummy socket files to verify unlinking
        session.session_dir.mkdir(parents=True, exist_ok=True)
        session.agent_socket_path.touch()

        # Execute panic kill
        status_info = await session.panic()

        assert status_info.state == SessionState.TERMINATED
        mock_proc.kill.assert_called_once()
        assert not session.agent_socket_path.exists()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_panic_kill_api_endpoint():
    """Verify POST /api/v1/sessions/{session_id}/panic returns 200 with panicked status."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_panic_api_"))
    try:
        manager = SessionManager(sessions_dir=tmpdir / "sessions")
        set_manager(manager)

        config = SessionConfig(
            session_id="sess_panic_api",
            custom_sessions_dir=tmpdir / "sessions",
            timeout_sec=60,
        )
        session = HypervisorSession(config=config, vnc_display=19, ws_port=6089)
        mock_proc = MagicMock()
        mock_proc.pid = 88888
        mock_proc.returncode = None
        mock_proc.poll.return_value = None
        mock_proc.kill.return_value = None
        session._process = mock_proc
        manager._sessions["sess_panic_api"] = session

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post("/api/v1/sessions/sess_panic_api/panic")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "panicked"
            assert data["session"]["session_id"] == "sess_panic_api"
            assert data["session"]["state"] == "terminated"

            # Panic on non-existent session returns 404
            resp_404 = await client.post("/api/v1/sessions/nonexistent_session/panic")
            assert resp_404.status_code == 404
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# -----------------------------------------------------------------------------
# 4. Defanged Artifact Download & Path Traversal Tests
# -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_defanged_artifact_download_and_security_headers():
    """Verify artifact download appends .malware, strips execute bits, and blocks traversal."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_artifact_"))
    try:
        manager = SessionManager(sessions_dir=tmpdir / "sessions")
        set_manager(manager)

        sess_dir = tmpdir / "sessions" / "sess_artifact_1"
        sess_dir.mkdir(parents=True, exist_ok=True)

        # Create dummy malicious executable
        target_art = sess_dir / "dropped_payload.exe"
        target_art.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00binarypayload")
        os.chmod(target_art, 0o755)  # executable

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Successful defanged download
            resp = await client.get("/api/v1/sessions/sess_artifact_1/artifacts/dropped_payload.exe")
            assert resp.status_code == 200
            assert resp.content == b"MZ\x90\x00\x03\x00\x00\x00binarypayload"
            assert 'filename="dropped_payload.exe.malware"' in resp.headers["content-disposition"]
            assert resp.headers["x-content-type-options"] == "nosniff"
            assert resp.headers["content-type"] == "application/octet-stream"

            # Check execute bits stripped on host
            mode = target_art.stat().st_mode & 0o777
            assert mode & 0o111 == 0  # no execute bit

            # 2. Path traversal attack attempt: direct method verification
            with pytest.raises(HTTPException) as exc_info:
                await download_defanged_artifact("sess_artifact_1", "../../etc/passwd")
            assert exc_info.value.status_code == 400
            assert "traversal" in exc_info.value.detail.lower()

            # 3. Path traversal attack attempt with URL encoded segment
            resp_encoded = await client.get("/api/v1/sessions/sess_artifact_1/artifacts/%2e%2e/passwd")
            assert resp_encoded.status_code == 400
            assert "traversal" in resp_encoded.json()["detail"].lower()

            # 4. Non-existent file returns 404
            not_found_resp = await client.get("/api/v1/sessions/sess_artifact_1/artifacts/does_not_exist.bin")
            assert not_found_resp.status_code == 404
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# -----------------------------------------------------------------------------
# 5. In-Guest Honeytoken Seeding Verification
# -----------------------------------------------------------------------------


def test_guest_cloud_init_honeytoken_seeding():
    """Verify guest scripts define all honeytokens and canaries in cloud-init."""
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "guest" / "make_cidata_iso.py"
    assert script_path.exists(), f"Expected script at {script_path}"
    content = script_path.read_text(encoding="utf-8")

    # Verify honeytokens are present in cloud-init write_files
    for sig in HONEYTOKEN_SIGNATURES.values():
        val = sig["value"]
        assert val in content, f"Honeytoken '{val}' missing from make_cidata_iso.py"

    # Verify ransomware canaries
    for canary_name in CANARY_FILES:
        assert canary_name in content, f"Canary '{canary_name}' missing from make_cidata_iso.py"

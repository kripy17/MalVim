"""Unit and integration tests for Phase: Improvement Wave 5.

Automated YARA Rule Generator Card, String Escaping & Synthesis Endpoint.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
import yara

from app.analysis.rule_synthesizer import (
    RuleSynthesizer,
    escape_yara_string,
    sanitize_yara_rule_name,
)
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.session_manager import SessionManager
from app.main import app
from app.telemetry.models import EventTarget, GuestEvent


@pytest.fixture
def temp_sessions_dir():
    with tempfile.TemporaryDirectory(prefix="malvim_test_w5_") as tmp:
        yield Path(tmp)


def test_escape_yara_string_handles_special_characters():
    """Verify escape_yara_string correctly escapes quotes, backslashes, and non-printable bytes."""
    raw = r'C:\Windows\System32\cmd.exe /c "powershell -enc aQBlAHgA" ' + "\x00\x01\t\n\r"
    escaped = escape_yara_string(raw)

    assert r"\\" in escaped
    assert r'\"' in escaped
    assert r"\t" in escaped
    assert r"\n" in escaped
    assert r"\r" in escaped
    assert r"\x00" in escaped
    assert r"\x01" in escaped

    # Verify YARA compiler compiles it without syntax error
    rule_src = f"""rule test_escape_valid {{
    meta:
        description = "test"
    strings:
        $s1 = "{escaped}" ascii wide
    condition:
        all of them
}}"""
    compiled = yara.compile(source=rule_src)
    assert compiled is not None


def test_sanitize_yara_rule_name():
    """Verify sanitize_yara_rule_name produces valid YARA identifiers."""
    assert sanitize_yara_rule_name("malware_trojan") == "malware_trojan"
    # Starting with digit gets prepended
    assert sanitize_yara_rule_name("123bad_sample").startswith("rule_123bad")
    # Special characters replaced with underscores
    assert sanitize_yara_rule_name("trojan.exe-v2.1!") == "trojan_exe_v2_1_"
    # Reserved YARA keyword gets prepended
    assert sanitize_yara_rule_name("rule").startswith("malware_rule_rule")
    assert sanitize_yara_rule_name("meta").startswith("malware_rule_meta")
    assert sanitize_yara_rule_name(None).startswith("malware_rule_")


def test_synthesizer_live_yara_with_various_toggles():
    """Verify RuleSynthesizer.synthesize_live_session_yara handles all toggle permutations."""
    synthesizer = RuleSynthesizer()

    sample_hashes = {
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "imphash": "b3456789abcdef0123456789abcdef01",
    }
    sample_strings = [
        "http://malicious-c2.example/beacon",
        "cmd.exe /c powershell -ExecutionPolicy Bypass",
        r"C:\Windows\System32\drivers\etc\hosts",
    ]
    sample_mutexes = ["Global\\MalwareMutex_99", "Local\\CryptoLockerTrap"]
    sample_c2 = ["198.51.100.45", "command-and-control.darknet"]

    # 1. Full synthesis with all toggles enabled
    full_res = synthesizer.synthesize_live_session_yara(
        session_id="sess_test_full",
        sample_name="trojan_dropper.exe",
        hashes=sample_hashes,
        strings=sample_strings,
        mutexes=sample_mutexes,
        c2_indicators=sample_c2,
        include_hashes=True,
        include_strings=True,
        include_mutexes=True,
        include_c2=True,
    )
    assert full_res["is_valid"] is True
    assert full_res["indicators_count"] >= 8
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in full_res["yara_rule"]
    assert "MalwareMutex_99" in full_res["yara_rule"]
    assert "command-and-control.darknet" in full_res["yara_rule"]

    # Verify YARA compile
    compiled_full = yara.compile(source=full_res["yara_rule"])
    assert compiled_full is not None

    # 2. Exclude hashes and mutexes
    no_hash_res = synthesizer.synthesize_live_session_yara(
        session_id="sess_test_nohash",
        sample_name="trojan_dropper.exe",
        hashes=sample_hashes,
        strings=sample_strings,
        mutexes=sample_mutexes,
        c2_indicators=sample_c2,
        include_hashes=False,
        include_strings=True,
        include_mutexes=False,
        include_c2=True,
    )
    assert no_hash_res["is_valid"] is True
    assert "$hash_" not in no_hash_res["yara_rule"]
    assert "$mutex_" not in no_hash_res["yara_rule"]
    assert "$str_" in no_hash_res["yara_rule"]
    assert "$c2_" in no_hash_res["yara_rule"]
    assert yara.compile(source=no_hash_res["yara_rule"]) is not None

    # 3. Only hashes enabled
    only_hash_res = synthesizer.synthesize_live_session_yara(
        session_id="sess_test_onlyhash",
        sample_name="trojan_dropper.exe",
        hashes=sample_hashes,
        strings=sample_strings,
        mutexes=sample_mutexes,
        c2_indicators=sample_c2,
        include_hashes=True,
        include_strings=False,
        include_mutexes=False,
        include_c2=False,
    )
    assert only_hash_res["is_valid"] is True
    assert "$hash_" in only_hash_res["yara_rule"]
    assert "$str_" not in only_hash_res["yara_rule"]
    assert yara.compile(source=only_hash_res["yara_rule"]) is not None


@pytest.mark.asyncio
async def test_api_synthesize_yara_endpoint_success(temp_sessions_dir):
    """Verify POST /api/v1/sessions/{session_id}/synthesize_yara with live indicators."""
    mock_vm = MagicMock()
    mock_vm.total = 32 * 1024 * 1024 * 1024
    mock_vm.available = 16 * 1024 * 1024 * 1024
    mock_vm.used = 16 * 1024 * 1024 * 1024
    mock_vm.free = 16 * 1024 * 1024 * 1024
    mock_vm.percent = 50.0

    with patch("psutil.virtual_memory", return_value=mock_vm):
        manager = SessionManager(sessions_dir=temp_sessions_dir)
        from app.api.sessions import set_manager
        set_manager(manager)

        cfg = SessionConfig(session_id="sess_yara_live", custom_sessions_dir=temp_sessions_dir)
        session = await manager.create_session(cfg)
        session.status.state = SessionState.RUNNING
        session.sample_name = "ransomware_stager.exe"
        session.preflight_report = {
            "hashes": {
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "md5": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
            "strings_summary": {
                "suspicious_keywords": ["VirtualAlloc", "WriteProcessMemory"],
                "ips": ["203.0.113.88"],
                "urls": ["http://c2.attacker-infrastructure.com/checkin"],
            },
            "obfuscated_strings": [
                {"decoded_string": "powershell.exe -w hidden -enc JABz"},
            ],
        }

        # Add mock events for mutex and socket
        mock_events = [
            GuestEvent(
                session_id="sess_yara_live",
                category="sync",
                action="create_mutex",
                target=EventTarget(type="mutex", path=r"\BaseNamedObjects\DarkComet_v5"),
            ),
            GuestEvent(
                session_id="sess_yara_live",
                category="network",
                action="connect",
                target=EventTarget(type="socket", addr="198.51.100.99", port=4444),
            ),
        ]
        session.events_history = mock_events
        session._events = mock_events

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Test POST with query parameters
            resp = await client.post(
                "/api/v1/sessions/sess_yara_live/synthesize_yara",
                params={"include_mutexes": "true", "include_c2": "true"},
            )
            assert resp.status_code == 200
            data = resp.json()

            assert data["session_id"] == "sess_yara_live"
            assert "yara_rule" in data
            assert data["is_valid"] is True
            assert data["indicators_count"] >= 4
            assert "DarkComet_v5" in data["yara_rule"]
            assert "198.51.100.99" in data["yara_rule"]
            assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" in data["yara_rule"]

            # 2. Test POST with JSON body payload and custom rule_name
            payload = {
                "rule_name": "custom_darkcomet_rule",
                "include_hashes": False,
                "include_strings": True,
                "include_mutexes": True,
                "include_c2": False,
            }
            resp_body = await client.post(
                "/api/v1/sessions/sess_yara_live/synthesize_yara",
                json=payload,
            )
            assert resp_body.status_code == 200
            body_data = resp_body.json()

            assert body_data["rule_name"] == "custom_darkcomet_rule"
            assert "$hash_" not in body_data["yara_rule"]
            assert "DarkComet_v5" in body_data["yara_rule"]
            assert body_data["is_valid"] is True

        await manager.shutdown_all()


@pytest.mark.asyncio
async def test_api_synthesize_yara_missing_session_returns_404():
    """Verify POST /api/v1/sessions/{session_id}/synthesize_yara returns 404 for unknown session."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/sessions/non_existent_session_id/synthesize_yara")
        assert resp.status_code == 404
        assert "not found" in resp.json()["detail"].lower()

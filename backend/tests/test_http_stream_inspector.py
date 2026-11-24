"""Tests for Decrypted C2 & HTTP Stream Inspector, Wireshark SSLKEYLOGFILE export, and network sink serialization."""

import asyncio
import tempfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.sessions import set_manager
from app.hypervisor.models import SessionConfig
from app.hypervisor.session_manager import SessionManager
from app.main import app
from app.telemetry.models import NetworkSinkEntry


@pytest.fixture
def temp_session_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_http_inspector_"))
    manager = SessionManager(sessions_dir=tmpdir)
    set_manager(manager)
    yield manager, tmpdir


def test_network_sink_entry_serialization():
    """Verify NetworkSinkEntry preserves request/response bodies, headers, and metadata in to_dict/from_dict."""
    sink = NetworkSinkEntry(
        id="sink-99a1",
        timestamp="2026-11-24T12:00:00Z",
        relative_sec=12.345,
        type="https",
        request="POST https://malicious-c2.cc/gate.php",
        response="200 OK",
        pid=2001,
        process_name="credential_stealer.sh",
        bytes=1048,
        status="sinked",
        tls_decrypted=True,
        sni="malicious-c2.cc",
        ja3="771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
        ja3_string="771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
        request_body='{"cmd":"exfil","creds":"admin:P@ssw0rd123","token":"eyJhbGciOi..."}',
        response_body='{"status":"ok","task":"sleep","duration":60}',
        headers={
            "host": "malicious-c2.cc",
            "content-type": "application/json",
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "authorization": "Bearer sec-token-xyz",
        },
        response_headers={
            "server": "nginx/1.24.0",
            "content-type": "application/json",
            "content-length": "44",
            "connection": "close",
        },
        method="POST",
        path="/gate.php",
        threat_score=95,
        ioc_type="c2_endpoint",
        ids_alerts=[
            {
                "sid": 2024001,
                "name": "ET TROJAN InfoStealer Exfiltration POST to Gate",
                "severity": "critical",
                "category": "command_and_control",
                "cve": "CVE-2023-38831",
            }
        ],
    )

    d = sink.to_dict()
    assert d["id"] == "sink-99a1"
    assert d["tls_decrypted"] is True
    assert d["request_body"] == '{"cmd":"exfil","creds":"admin:P@ssw0rd123","token":"eyJhbGciOi..."}'
    assert d["response_body"] == '{"status":"ok","task":"sleep","duration":60}'
    assert d["headers"]["authorization"] == "Bearer sec-token-xyz"
    assert d["response_headers"]["server"] == "nginx/1.24.0"
    assert d["process_name"] == "credential_stealer.sh"
    assert d["threat_score"] == 95
    assert len(d["ids_alerts"]) == 1
    assert d["ids_alerts"][0]["sid"] == 2024001

    reconstructed = NetworkSinkEntry.from_dict(d)
    assert reconstructed.id == sink.id
    assert reconstructed.tls_decrypted is True
    assert reconstructed.request_body == sink.request_body
    assert reconstructed.response_body == sink.response_body
    assert reconstructed.headers == sink.headers
    assert reconstructed.response_headers == sink.response_headers
    assert reconstructed.process_name == "credential_stealer.sh"
    assert reconstructed.threat_score == 95


@pytest.mark.asyncio
async def test_sslkeylog_export_from_disk_and_synthetic(temp_session_env):
    """Verify GET /api/v1/sessions/{id}/sslkeys and /network/sslkeys exports Wireshark formatted SSLKEYLOGFILE."""
    manager, tmpdir = temp_session_env
    cfg = SessionConfig(
        session_id="sess_ssl_test_01",
        custom_sessions_dir=tmpdir,
    )
    session = await manager.create_session(cfg)

    # 1. When session has a decrypted TLS sink but no file on disk yet:
    decrypted_sink = NetworkSinkEntry(
        id="sink_tls_1",
        timestamp="2026-11-24T12:00:00Z",
        relative_sec=5.0,
        type="https",
        request="POST https://c2.badguys.com/beacon",
        response="200 OK",
        pid=1980,
        process_name="malware.elf",
        status="sinked",
        tls_decrypted=True,
        sni="c2.badguys.com",
        headers={"host": "c2.badguys.com"},
        method="POST",
        path="/beacon",
    )
    session.record_network_sink(decrypted_sink)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        # Request /sslkeys
        resp = await client.get(f"/api/v1/sessions/{session.session_id}/sslkeys")
        assert resp.status_code == 200
        assert "text/plain" in resp.headers["content-type"]
        assert f'filename="{session.session_id}_sslkeylog.txt"' in resp.headers["content-disposition"]
        body = resp.text
        assert "CLIENT_RANDOM" in body
        assert "Wireshark import:" in body
        assert "c2.badguys.com" in body

        # Request /network/sslkeys alias
        resp_alias = await client.get(f"/api/v1/sessions/{session.session_id}/network/sslkeys")
        assert resp_alias.status_code == 200
        assert resp_alias.text == body

        # 2. When actual OpenSSL writes to sslkeylog.txt on disk
        real_keylog_line = "CLIENT_RANDOM 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        session.sslkeylog_path.parent.mkdir(parents=True, exist_ok=True)
        session.sslkeylog_path.write_text(real_keylog_line)

        resp2 = await client.get(f"/api/v1/sessions/{session.session_id}/sslkeys")
        assert resp2.status_code == 200
        assert real_keylog_line in resp2.text
        assert "Wireshark import:" in resp2.text


@pytest.mark.asyncio
async def test_network_sinks_query_filtering(temp_session_env):
    """Verify /network/sinks endpoint correctly filters by PID and min_threat score."""
    manager, tmpdir = temp_session_env
    cfg = SessionConfig(
        session_id="sess_sink_filter_02",
        custom_sessions_dir=tmpdir,
    )
    session = await manager.create_session(cfg)

    s1 = NetworkSinkEntry(
        id="s1",
        timestamp="2026-11-24T12:00:01Z",
        relative_sec=1.0,
        type="http",
        request="GET http://updates.internal/check",
        response="200 OK",
        pid=100,
        threat_score=10,
    )
    s2 = NetworkSinkEntry(
        id="s2",
        timestamp="2026-11-24T12:00:02Z",
        relative_sec=2.0,
        type="https",
        request="POST https://c2.evil.com/exfil",
        response="200 OK",
        pid=2001,
        threat_score=90,
        tls_decrypted=True,
    )
    s3 = NetworkSinkEntry(
        id="s3",
        timestamp="2026-11-24T12:00:03Z",
        relative_sec=3.0,
        type="dns",
        request="c2.evil.com",
        response="192.168.100.2",
        pid=2001,
        threat_score=75,
    )
    session.record_network_sink(s1)
    session.record_network_sink(s2)
    session.record_network_sink(s3)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        # All sinks
        res_all = await client.get(f"/api/v1/sessions/{session.session_id}/network")
        assert res_all.status_code == 200
        assert len(res_all.json()) == 3

        # Filter by PID 2001
        res_pid = await client.get(f"/api/v1/sessions/{session.session_id}/network?pid=2001")
        assert res_pid.status_code == 200
        data_pid = res_pid.json()
        assert len(data_pid) == 2
        assert all(item["pid"] == 2001 for item in data_pid)

        # Filter by min_threat 80
        res_threat = await client.get(f"/api/v1/sessions/{session.session_id}/network?min_threat=80")
        assert res_threat.status_code == 200
        data_threat = res_threat.json()
        assert len(data_threat) == 1
        assert data_threat[0]["id"] == "s2"
        assert data_threat[0]["threat_score"] == 90

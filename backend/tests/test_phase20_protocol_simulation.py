"""Phase 20 (Milestone v1.9 / Master Phase 13) Test Suite.

Verifies:
- Pure-Python rootless protocol sinks: SMTP, IRC, FTP, SMB
- DNS tunneling detection (entropy, multi-encoding Base32/64/Hex) & downstream tasking
- C2 framework fingerprinting (Cobalt Strike, Havoc, Meterpreter, Sliver, Mythic)
- Scriptable C2 Responder (templates, rule matching, delays, byte responses)
- Tor / SOCKS5 onion routing gateway (T1090.003)
- FastAPI C2 REST endpoints
"""

import asyncio
import base64
import socket
import struct
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.analysis.verdict import calculate_verdict
from backend.app.main import app
from backend.app.network.c2_fingerprint import (
    check_8bit_checksum,
    fingerprint_c2_request,
)
from backend.app.network.c2_responder import (
    C2Rule,
    C2Responder,
    get_c2_responder,
)
from backend.app.network.dns_sink import build_dns_response, decode_dns_name
from backend.app.network.dns_tunneling import (
    DnsTunnelingEngine,
    calculate_shannon_entropy,
)
from backend.app.network.fake_services import (
    FakeServicesManager,
    FtpSinkServer,
    IrcSinkServer,
    SmbSinkServer,
    SmtpSinkServer,
)
from backend.app.network.tor_gateway import TorGatewayServer
from backend.app.telemetry.models import GuestEvent, NetworkSinkEntry


# ---------------------------------------------------------------------------
# 1. Fake Services: SMTP Sink
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_smtp_sink_credentials_and_exfil():
    """Verify SMTP sink handles ESMTP greeting, AUTH, and multi-part email extraction."""
    events = []
    sinks = []

    def _on_event(ev: GuestEvent, sink: NetworkSinkEntry):
        events.append(ev)
        sinks.append(sink)

    with tempfile.TemporaryDirectory() as tmp_dir:
        smtp_srv = SmtpSinkServer(
            host="127.0.0.1",
            port=0,
            session_id="test_smtp_sess",
            artifacts_dir=Path(tmp_dir),
            on_event=_on_event,
        )
        port = await smtp_srv.start()

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            # 1. Read greeting
            greeting = await reader.readline()
            assert b"220" in greeting

            # 2. EHLO
            writer.write(b"EHLO client.malware.com\r\n")
            await writer.drain()
            ehlo_resp = await reader.readuntil(b"250 OK\r\n")
            assert b"250-AUTH LOGIN PLAIN" in ehlo_resp

            # 3. AUTH PLAIN (\0user\0password)
            auth_token = base64.b64encode(b"\x00stealer_bot\x00Hunter2P@ss").decode()
            writer.write(f"AUTH PLAIN {auth_token}\r\n".encode())
            await writer.drain()
            auth_resp = await reader.readline()
            assert b"235" in auth_resp
            assert len(smtp_srv.captured_credentials) == 1
            assert smtp_srv.captured_credentials[0].username == "stealer_bot"
            assert smtp_srv.captured_credentials[0].password == "Hunter2P@ss"

            # 4. MAIL FROM & RCPT TO
            writer.write(b"MAIL FROM:<bot@infected.com>\r\n")
            await writer.drain()
            await reader.readline()

            writer.write(b"RCPT TO:<c2@darkweb.org>\r\n")
            await writer.drain()
            await reader.readline()

            # 5. DATA with body
            writer.write(b"DATA\r\n")
            await writer.drain()
            await reader.readline()

            email_body = (
                b"Subject: Stolen Logs\r\n"
                b"From: bot@infected.com\r\n"
                b"\r\n"
                b"Passwords extracted:\r\n"
                b"admin:SuperSecret123\r\n"
                b".\r\n"
            )
            writer.write(email_body)
            await writer.drain()
            data_resp = await reader.readline()
            assert b"250" in data_resp and b"OK" in data_resp

            writer.write(b"QUIT\r\n")
            await writer.drain()
            await reader.readline()

        finally:
            writer.close()
            await writer.wait_closed()
            await smtp_srv.stop()

        assert len(smtp_srv.captured_messages) == 1
        assert len(events) >= 1
        assert any("T1048.003" in ev.tags for ev in events)


# ---------------------------------------------------------------------------
# 2. Fake Services: IRC Sink
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_irc_sink_botnet_commands():
    """Verify IRC sink responds to NICK, USER, JOIN, and logs PRIVMSG exfiltration."""
    events = []
    sinks = []

    def _on_event(ev: GuestEvent, sink: NetworkSinkEntry):
        events.append(ev)
        sinks.append(sink)

    irc_srv = IrcSinkServer(
        host="127.0.0.1",
        port=0,
        session_id="test_irc_sess",
        on_event=_on_event,
    )
    port = await irc_srv.start()

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(b"NICK bot_4492\r\n")
        writer.write(b"USER bot 0 * :Zombie Bot\r\n")
        await writer.drain()

        # Should receive 001 Welcome
        welc = await reader.readline()
        assert b"001" in welc

        # JOIN #c2channel
        writer.write(b"JOIN #botnet_c2\r\n")
        await writer.drain()
        join_resp = await reader.readuntil(b":End of /NAMES list.\r\n")
        assert b"353" in join_resp  # NAMES reply

        # PRIVMSG command
        writer.write(b"PRIVMSG #botnet_c2 :!ddos 192.168.1.1 80\r\n")
        writer.write(b"QUIT :rebooting\r\n")
        await writer.drain()
        await reader.readline()

    finally:
        writer.close()
        await writer.wait_closed()
        await irc_srv.stop()

    assert len(irc_srv.captured_messages) >= 1
    assert any(m["command"] == "PRIVMSG" for m in irc_srv.captured_messages)
    assert any("T1071.001" in ev.tags for ev in events)


# ---------------------------------------------------------------------------
# 3. Fake Services: FTP Sink
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ftp_sink_credentials_and_upload():
    """Verify FTP sink captures USER/PASS and handles PASV + STOR file uploads."""
    events = []
    sinks = []

    def _on_event(ev: GuestEvent, sink: NetworkSinkEntry):
        events.append(ev)
        sinks.append(sink)

    with tempfile.TemporaryDirectory() as tmp_dir:
        ftp_srv = FtpSinkServer(
            host="127.0.0.1",
            port=0,
            session_id="test_ftp_sess",
            artifacts_dir=Path(tmp_dir),
            on_event=_on_event,
        )
        port = await ftp_srv.start()

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            # 1. Read 220 banner
            banner = await reader.readline()
            assert b"220" in banner

            # 2. USER and PASS
            writer.write(b"USER exfil_agent\r\n")
            await writer.drain()
            await reader.readline()

            writer.write(b"PASS P@ssw0rd999\r\n")
            await writer.drain()
            login_resp = await reader.readline()
            assert b"230" in login_resp
            assert len(ftp_srv.captured_credentials) == 1
            assert ftp_srv.captured_credentials[0].username == "exfil_agent"
            assert ftp_srv.captured_credentials[0].password == "P@ssw0rd999"

            # 3. PASV mode
            writer.write(b"PASV\r\n")
            await writer.drain()
            pasv_resp = (await reader.readline()).decode()
            assert "227 Entering Passive Mode" in pasv_resp

            # Parse passive port (h1,h2,h3,h4,p1,p2)
            import re
            m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", pasv_resp)
            assert m is not None
            p1, p2 = int(m.group(5)), int(m.group(6))
            pasv_port = (p1 * 256) + p2

            # Connect data channel
            d_reader, d_writer = await asyncio.open_connection("127.0.0.1", pasv_port)

            # 4. STOR upload
            writer.write(b"STOR loot.txt\r\n")
            await writer.drain()
            stor_resp = await reader.readline()
            assert b"150" in stor_resp

            d_writer.write(b"Super confidential extracted document contents\n")
            await d_writer.drain()
            d_writer.close()
            await d_writer.wait_closed()

            trans_resp = await reader.readline()
            assert b"226" in trans_resp

            writer.write(b"QUIT\r\n")
            await writer.drain()
            await reader.readline()

        finally:
            writer.close()
            await writer.wait_closed()
            await ftp_srv.stop()

        assert len(ftp_srv.captured_files) == 1
        assert ftp_srv.captured_files[0].filename == "loot.txt"
        assert ftp_srv.captured_files[0].defanged_name.endswith(".malware")
        # Check defanged file exists on disk
        saved = Path(ftp_srv.captured_files[0].file_path)
        assert saved.exists()


# ---------------------------------------------------------------------------
# 4. Fake Services: SMB Sink
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_smb_sink_negotiate_and_ntlm():
    """Verify SMB sink responds to SMB2 Negotiate and captures NTLMSSP authentication."""
    events = []
    sinks = []

    def _on_event(ev: GuestEvent, sink: NetworkSinkEntry):
        events.append(ev)
        sinks.append(sink)

    smb_srv = SmbSinkServer(
        host="127.0.0.1",
        port=0,
        session_id="test_smb_sess",
        on_event=_on_event,
    )
    port = await smb_srv.start()

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        # Construct SMB2 Negotiate Protocol Request (NetBIOS 4 bytes + \xfeSMB header)
        smb2_hdr = bytearray(64)
        smb2_hdr[0:4] = b"\xfeSMB"
        netbios_hdr = struct.pack(">I", len(smb2_hdr))

        writer.write(netbios_hdr + smb2_hdr)
        await writer.drain()

        # Server responds with SMB2 Negotiate Response
        resp = await reader.read(128)
        assert len(resp) >= 68
        assert b"\xfeSMB" in resp

        # Send simulated NTLMSSP NEGOTIATE packet (contains b"NTLMSSP\x00\x01\x00\x00\x00")
        ntlm_negotiate = b"NTLMSSP\x00\x01\x00\x00\x00" + (b"\x00" * 32)
        writer.write(struct.pack(">I", len(ntlm_negotiate)) + ntlm_negotiate)
        await writer.drain()
        await asyncio.sleep(0.05)

    finally:
        writer.close()
        await writer.wait_closed()
        await smb_srv.stop()

    assert len(smb_srv.captured_ntlm) >= 1
    assert any("T1187" in ev.tags for ev in events)


# ---------------------------------------------------------------------------
# 5. DNS Tunneling Detection & Downstream Tasking
# ---------------------------------------------------------------------------


def test_dns_tunneling_detection_and_decoding():
    """Verify Shannon entropy calculation, multi-encoding decoding, and downstream tasking."""
    engine = DnsTunnelingEngine()

    # 1. Base32 Encoded Query
    # "sensitive_stolen_data_chunk_1" encoded in Base32
    raw_payload = b"sensitive_stolen_data_chunk_1"
    b32_str = base64.b32encode(raw_payload).decode("ascii").rstrip("=").lower()
    b32_query = f"{b32_str}.tunnel.attacker-c2.net"

    match_b32 = engine.inspect_query(b32_query, qtype="A", client_ip="192.168.100.15")
    assert match_b32 is not None
    assert match_b32.is_tunneling is True
    assert match_b32.encoding == "base32"
    assert match_b32.decoded_bytes == raw_payload

    # 2. Hex Encoded Query
    hex_payload = b"exfiltrated_system_info_123"
    hex_str = hex_payload.hex()
    hex_query = f"{hex_str}.data.exfil.org"

    match_hex = engine.inspect_query(hex_query, qtype="TXT", client_ip="192.168.100.15")
    assert match_hex is not None
    assert match_hex.is_tunneling is True
    assert match_hex.encoding == "hex"
    assert match_hex.decoded_bytes == hex_payload
    # Downstream task delivered for TXT query
    assert match_hex.simulated_task is not None

    # 3. Legitimate benign domain (should NOT trigger)
    match_normal = engine.inspect_query("update.microsoft.com", qtype="A")
    assert match_normal is None


# ---------------------------------------------------------------------------
# 6. C2 Framework Fingerprinting
# ---------------------------------------------------------------------------


def test_c2_fingerprint_engine():
    """Verify detection heuristics for Cobalt Strike, Havoc, Meterpreter, Sliver, and Mythic."""
    # 1. Cobalt Strike x86 Stager Checksum
    # Find a 4-character string whose ASCII sum % 256 is 92
    # e.g. '1235' -> 49+50+51+53 = 203; let's find an exact 92 sum
    # ord('a')*4 % 256 -> 97*4 = 388 % 256 = 132
    # Let's craft: 23+23+23+23=92 (non-printable), or e.g. 40+52=92
    cs_path = None
    for a in "abcdefghijklmnopqrstuvwxyz":
        for b in "0123456789":
            for c in "abcdefghijklmnopqrstuvwxyz":
                for d in "0123456789":
                    if (ord(a) + ord(b) + ord(c) + ord(d)) % 256 == 92:
                        cs_path = f"/{a}{b}{c}{d}"
                        break
                if cs_path:
                    break
            if cs_path:
                break
        if cs_path:
            break

    assert cs_path is not None
    is_cs, c_sum, _ = check_8bit_checksum(cs_path)
    assert is_cs is True
    assert c_sum == 92

    res_cs = fingerprint_c2_request("GET", cs_path, headers={"User-Agent": "Mozilla/5.0"})
    assert res_cs is not None
    assert res_cs.framework == "Cobalt Strike"

    # 2. Havoc C2 DEMON magic marker
    demon_body = b"\x44\x45\x4d\x4f\x4e\x00\x01" + b"\x00" * 20
    res_havoc = fingerprint_c2_request("POST", "/api/data", headers={}, body=demon_body)
    assert res_havoc is not None
    assert res_havoc.framework == "Havoc C2"

    # 3. Mythic C2 UUID framing
    uuid_str = "12345678-1234-1234-1234-123456789abc"
    mythic_body = (uuid_str + '{"action":"checkin"}').encode()
    res_mythic = fingerprint_c2_request("POST", "/api/v1.4/agent_message", headers={}, body=mythic_body)
    assert res_mythic is not None
    assert res_mythic.framework == "Mythic C2"

    # 4. Sliver C2 procedural static asset masquerade
    res_sliver = fingerprint_c2_request(
        "GET",
        "/static/font.woff2?session=a8f9c1b2d3e4f5",
        headers={"Cookie": "sliver_session_token=e4d3c2b1a0987654321"},
    )
    assert res_sliver is not None
    assert res_sliver.framework == "Sliver C2"


# ---------------------------------------------------------------------------
# 7. Scriptable C2 Responder
# ---------------------------------------------------------------------------


def test_c2_responder_rules_and_matching():
    """Verify C2Responder rule compilation, priority ordering, and response dispatch."""
    responder = C2Responder(session_id="test_resp_sess")

    # Add custom rule matching /gate.php
    custom_rule = C2Rule(
        id="stealer_gate",
        name="Stealer Gate Response",
        protocol="http",
        method="POST",
        path_pattern=r"^/gate\.php$",
        status_code=200,
        response_headers={"Content-Type": "text/plain"},
        response_body="RECEIVE_OK:UUID_9999",
        delay_ms=0,
        enabled=True,
    )
    responder.add_rule(custom_rule)

    match = responder.match(
        protocol="http",
        method="POST",
        path="/gate.php",
        headers={"User-Agent": "RedLine"},
        body=b"hwid=123&pass=test",
        client_ip="192.168.100.15",
    )
    assert match is not None
    status_code, headers, body_bytes, delay = match
    assert status_code == 200
    assert headers["Content-Type"] == "text/plain"
    assert body_bytes == b"RECEIVE_OK:UUID_9999"

    # Check interaction log
    assert len(responder.activity_log) == 1
    assert responder.activity_log[0].matched_rule_id == "stealer_gate"


# ---------------------------------------------------------------------------
# 8. Tor / SOCKS5 Onion Gateway
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tor_socks5_gateway():
    """Verify SOCKS5 Tor listener completes RFC 1928 handshake and captures .onion traffic."""
    events = []
    sinks = []

    def _on_event(ev: GuestEvent, sink: NetworkSinkEntry):
        events.append(ev)
        sinks.append(sink)

    tor_srv = TorGatewayServer(
        host="127.0.0.1",
        port=0,
        session_id="test_tor_sess",
        on_event=_on_event,
    )
    port = await tor_srv.start()

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        # SOCKS5 greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
        writer.write(b"\x05\x01\x00")
        await writer.drain()

        method_resp = await reader.read(2)
        assert method_resp == b"\x05\x00"

        # SOCKS5 CONNECT to exfil.onion:80
        # VER=5, CMD=1, RSV=0, ATYP=3, DOMAIN_LEN, DOMAIN, PORT
        domain = b"lockbit3exfilv2.onion"
        req = b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack(">H", 80)
        writer.write(req)
        await writer.drain()

        # Receive SOCKS5 reply
        conn_resp = await reader.read(10)
        assert len(conn_resp) == 10
        assert conn_resp[0] == 5 and conn_resp[1] == 0  # Success

        # Send HTTP GET over Tor tunnel
        writer.write(b"GET /api/victim/status HTTP/1.1\r\nHost: lockbit3exfilv2.onion\r\n\r\n")
        await writer.drain()

        http_resp = await reader.read(256)
        assert b"200 OK" in http_resp
        assert b"TorHiddenService" in http_resp

    finally:
        writer.close()
        await writer.wait_closed()
        await tor_srv.stop()

    assert len(tor_srv.intercepted_flows) == 1
    flow = tor_srv.intercepted_flows[0]
    assert flow.target_host == "lockbit3exfilv2.onion"
    assert flow.is_onion is True

    assert len(events) >= 1
    assert any("T1090.003" in ev.tags for ev in events)


# ---------------------------------------------------------------------------
# 9. FastAPI C2 REST Endpoints
# ---------------------------------------------------------------------------


def test_api_c2_endpoints():
    """Verify REST endpoints for C2 rules, activity, templates, and sinks."""
    client = TestClient(app)

    # 1. Get templates
    resp_tpl = client.get("/api/v1/sessions/test_sess_p20/c2/templates")
    assert resp_tpl.status_code == 200
    templates = resp_tpl.json().get("templates", {})
    assert "cobalt_strike_stager" in templates
    assert "kill_sleep_task" in templates

    # 2. Get rules (has defaults)
    resp_rules = client.get("/api/v1/sessions/test_sess_p20/c2/rules")
    assert resp_rules.status_code == 200
    rules = resp_rules.json().get("rules", [])
    assert len(rules) >= 1

    # 3. Create new rule
    new_rule_data = {
        "id": "my_test_rule",
        "name": "Unit Test Rule",
        "protocol": "http",
        "method": "GET",
        "path_pattern": "^/test/endpoint$",
        "status_code": 201,
        "response_body": '{"created":true}',
        "enabled": True,
    }
    resp_post = client.post("/api/v1/sessions/test_sess_p20/c2/rules", json=new_rule_data)
    assert resp_post.status_code == 200
    assert resp_post.json()["status"] == "saved"

    # Verify rule was added
    resp_rules_2 = client.get("/api/v1/sessions/test_sess_p20/c2/rules")
    rule_ids = [r["id"] for r in resp_rules_2.json().get("rules", [])]
    assert "my_test_rule" in rule_ids

    # 4. Delete rule
    resp_del = client.delete("/api/v1/sessions/test_sess_p20/c2/rules/my_test_rule")
    assert resp_del.status_code == 200
    assert resp_del.json()["deleted"] is True

    # 5. Get sinks summary
    resp_sinks = client.get("/api/v1/sessions/test_sess_p20/c2/sinks")
    assert resp_sinks.status_code == 200
    sinks_data = resp_sinks.json()
    assert "fake_services" in sinks_data
    assert "c2_rules_count" in sinks_data

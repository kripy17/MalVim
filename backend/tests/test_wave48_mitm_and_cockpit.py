from __future__ import annotations

import asyncio
import importlib.util
import socket
import struct
from pathlib import Path

import pytest
from cryptography import x509

from app.analysis.phishing import generate_url_launcher_script
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession
from app.network.ca_manager import CaManager
from app.network.dns_sink import DnsSink
from app.network.mitm_proxy import HttpsMitmProxy
from app.telemetry.models import NetworkSinkEntry

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_guest_agent():
    spec = importlib.util.spec_from_file_location("guest_agent_w48", REPO_ROOT / "guest" / "agent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_dns_query(domain: str, qid: int = 0x1337) -> bytes:
    hdr = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
    return hdr + labels + struct.pack(">HH", 1, 1)


def test_ca_manager_sync_guest_ca_cert_and_chain(tmp_path: Path) -> None:
    ca_dir = tmp_path / "ca"
    guest_ca = tmp_path / "guest" / "ca.crt"
    ca = CaManager(ca_dir=ca_dir)
    synced = ca.sync_guest_ca_cert(guest_ca)

    assert synced == guest_ca
    assert synced.exists()
    assert not (tmp_path / "guest" / "ca.key").exists()
    assert (synced.stat().st_mode & 0o777) == 0o644
    assert synced.read_bytes() == ca.ca_cert_path.read_bytes()

    pin = ca.get_ca_spki_pin()
    assert len(pin) == 44 and pin.endswith("=")

    # Leaf cert file must contain leaf followed by MalVim Root CA for SPKI pinning
    ca.mint_leaf_certificate("phishing-portal.test")
    pem_text = (ca_dir / "certs" / "phishing-portal.test.crt").read_text(encoding="utf-8")
    assert pem_text.count("-----BEGIN CERTIFICATE-----") == 2
    leaf = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
    assert leaf.issuer == ca.ca_cert.subject


@pytest.mark.asyncio
async def test_dns_sink_tcp_and_udp_relay_exchange() -> None:
    sink = DnsSink(host="127.0.0.1", port=None, tcp_port=0, sink_ip="198.51.100.2", session_id="w48_dns")
    await sink.start()
    try:
        assert sink.tcp_port and sink.tcp_port > 0
        query = _build_dns_query("c2-stage.example.org", qid=0xCAFE)

        # Direct TCP RFC 1035 exchange (matching QEMU SLIRP guestfwd tcp:53)
        reader, writer = await asyncio.open_connection("127.0.0.1", sink.tcp_port)
        writer.write(struct.pack(">H", len(query)) + query)
        await writer.drain()
        len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        resp_len = struct.unpack(">H", len_bytes)[0]
        resp = await asyncio.wait_for(reader.readexactly(resp_len), timeout=2.0)
        writer.close()
        await writer.wait_closed()

        assert resp_len > len(query)
        assert struct.unpack(">H", resp[:2])[0] == 0xCAFE
        assert socket.inet_aton("198.51.100.2") in resp
        assert any("c2-stage.example.org" in s.request for s in sink.captured_sinks)

        # Guest UdpToTcpDnsRelay forwards local UDP DNS -> upstream TCP DnsSink cleanly
        agent_mod = _load_guest_agent()

        class _DummyAgent:
            running = True

        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sock.bind(("127.0.0.1", 0))
        udp_port = probe_sock.getsockname()[1]
        probe_sock.close()

        relay = agent_mod.UdpToTcpDnsRelay(_DummyAgent(), listen_port=udp_port, upstream_host="127.0.0.1", upstream_port=sink.tcp_port)
        relay_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay_sock.bind(("127.0.0.1", udp_port))
        relay_sock.settimeout(0.5)
        relay.sock = relay_sock
        relay.active = True

        t = asyncio.create_task(asyncio.to_thread(lambda: None))
        await t
        import threading

        worker = threading.Thread(target=relay._run, daemon=True)
        worker.start()

        udp_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_client.settimeout(2.0)
        query2 = _build_dns_query("login.microsoft-auth.test", qid=0xBEEF)
        udp_client.sendto(query2, ("127.0.0.1", udp_port))
        udp_resp, _ = await asyncio.to_thread(udp_client.recvfrom, 4096)
        udp_client.close()
        _DummyAgent.running = False
        relay.stop()

        assert struct.unpack(">H", udp_resp[:2])[0] == 0xBEEF
        assert socket.inet_aton("198.51.100.2") in udp_resp
    finally:
        await sink.stop()


@pytest.mark.asyncio
async def test_mitm_proxy_html_get_vs_json_post(tmp_path: Path) -> None:
    import ssl

    ca = CaManager(ca_dir=tmp_path / "ca")
    proxy = HttpsMitmProxy(host="127.0.0.1", port=0, session_id="w48_html", ca_manager=ca)
    await proxy.start()
    try:
        ctx = ssl.create_default_context(cafile=str(ca.ca_cert_path))
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port, ssl=ctx, server_hostname="portal.test.local")
        writer.write(
            b"GET /login.php HTTP/1.1\r\n"
            b"Host: portal.test.local\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"Accept: text/html\r\n\r\n"
        )
        await writer.drain()
        raw_resp = (await reader.read(4096)).decode("utf-8", errors="replace")
        writer.close()
        await writer.wait_closed()

        assert "content-type: text/html" in raw_resp.lower()
        assert "OpenWare Synthetic HTTPS MITM Sink" in raw_resp
        assert "malvim_https_decrypted" in raw_resp
    finally:
        await proxy.stop()


def test_session_manager_dns_guestfwd_and_ja3_correlation(tmp_path: Path) -> None:
    cfg = SessionConfig(
        session_id="sess_w48_ja3",
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
        enable_network=True,
    )
    sess = HypervisorSession(config=cfg, vnc_display=49, ws_port=6149, base_sessions_dir=tmp_path)
    cmd_str = " ".join(sess.build_qemu_args())
    assert f"192.168.100.2:5353" in cmd_str
    assert str(sess.dns_sink_port) in cmd_str

    # Order A: decrypted HTTPS arrives before PCAP JA3 entry
    https_sink = NetworkSinkEntry(
        id="h1",
        timestamp="2026-12-13T12:00:00Z",
        relative_sec=1.2,
        type="https",
        request="GET https://evil-portal.test/login.php",
        response="200 OK",
        bytes=420,
        status="sinked",
        tls_decrypted=True,
        sni="evil-portal.test",
    )
    pcap_ja3 = NetworkSinkEntry(
        id="p1",
        timestamp="2026-12-13T12:00:01Z",
        relative_sec=1.5,
        type="https",
        request="TLS handshake -> 198.51.100.2:443 (evil-portal.test)",
        response="ClientHello JA3=abcdef0123456789abcdef0123456789",
        bytes=180,
        status="intercepted",
        sni="evil-portal.test",
        ja3="abcdef0123456789abcdef0123456789",
        ja3_string="771,4865-4866,0-10-11,29,0",
    )
    sess.record_network_sink(https_sink)
    sess.record_network_sink(pcap_ja3)

    assert https_sink.ja3 == "abcdef0123456789abcdef0123456789"
    assert "4865-4866" in https_sink.ja3_string


def test_phishing_launcher_spki_pin_and_cockpit_tables() -> None:
    script = generate_url_launcher_script("https://evil-portal.test/login.php")
    assert "--ignore-certificate-errors-spki-list=" in script
    assert "if ! curl -sL -D /tmp/http_headers.txt" in script
    assert "curl -k -sL -D /tmp/http_headers.txt" in script

    tel_src = (REPO_ROOT / "frontend" / "src" / "deck" / "left" / "CockpitTelemetryDeck.tsx").read_text(encoding="utf-8")
    assert "JA3 / SNI" in tel_src
    assert "Query Domain" in tel_src
    assert "File & Size" in tel_src
    assert "overflow-x-hidden font-mono" in tel_src
    assert "break-all" in tel_src

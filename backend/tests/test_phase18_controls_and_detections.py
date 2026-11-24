"""Phase 18 integration & unit tests: QMP lifecycle controls, VirtIO guest shell,
usb-tablet HID args, Sigma rule engine, TLS ClientHello JA3 fingerprinting,
and DoH/DoT/QUIC evasion detection.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.blind_spots import BlindSpotDetector
from app.analysis.sigma_engine import SigmaEngine, get_sigma_engine
from app.analysis.verdict import calculate_verdict
from app.api.sessions import get_manager
from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession
from app.hypervisor.virtio_reader import VirtioReader
from app.main import app
from app.network.dns_sink import DnsSinkProtocol
from app.network.ids_engine import NetworkIdsEngine
from app.network.pcap_parser import extract_tls_client_hello_ja3, parse_pcap_stream
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry


def _load_guest_module(name: str):
    """Import a guest/*.py agent script safely by path."""
    root = Path(__file__).resolve().parents[2]
    mod_path = root / "guest" / f"{name}.py"
    mod_name = f"guest_{name}"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _build_ethernet_ipv4_tcp_pcap(src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Construct a valid single-packet libpcap binary stream for Ethernet/IPv4/TCP."""
    tcp_hdr = struct.pack(">HHIIHHHH", src_port, dst_port, 1, 0, (5 << 12) | 0x018, 65535, 0, 0)
    ip_total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        0x1234,
        0,
        64,
        6,
        0,
        bytes([192, 168, 100, 15]),
        bytes([93, 184, 216, 34]),
    )
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    frame = eth_hdr + ip_hdr + tcp_hdr + payload
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000000, 500000, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


def _build_ethernet_ipv4_udp_pcap(src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Construct a valid single-packet libpcap binary stream for Ethernet/IPv4/UDP."""
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)
    ip_total_len = 20 + udp_len
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        0x2234,
        0,
        64,
        17,
        0,
        bytes([192, 168, 100, 15]),
        bytes([8, 8, 8, 8]),
    )
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    frame = eth_hdr + ip_hdr + udp_hdr + payload
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000001, 100000, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


def _build_tls_client_hello(
    sni_host: str = "c2.evil.invalid",
    ciphers: tuple[int, ...] = (0x0A0A, 0x1301, 0x1302),  # includes GREASE 0x0A0A
    curves: tuple[int, ...] = (0x1A1A, 29, 23),  # includes GREASE 0x1A1A
    point_formats: tuple[int, ...] = (0,),
) -> bytes:
    """Build a raw TLS 1.2/1.3 ClientHello byte payload matching RFC 5246/8446."""
    sni_bytes = sni_host.encode("ascii")
    sni_entry = struct.pack(">BH", 0, len(sni_bytes)) + sni_bytes
    ext_sni = struct.pack(">HHH", 0x0000, len(sni_entry) + 2, len(sni_entry)) + sni_entry

    grp_items = b"".join(struct.pack(">H", g) for g in curves)
    ext_groups = struct.pack(">HHH", 0x000A, len(grp_items) + 2, len(grp_items)) + grp_items

    fmt_items = bytes(point_formats)
    ext_pf = struct.pack(">HHB", 0x000B, len(fmt_items) + 1, len(fmt_items)) + fmt_items

    ext_grease = struct.pack(">HH", 0x2A2A, 0)  # GREASE extension 0x2A2A
    extensions = ext_grease + ext_sni + ext_groups + ext_pf

    cipher_bytes = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (
        struct.pack(">H", 0x0303)  # TLS 1.2 (771)
        + (b"\x42" * 32)  # Random
        + b"\x00"  # SessionID length 0
        + struct.pack(">H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"  # Compression methods [0]
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = struct.pack(">BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


# ---------------------------------------------------------------------------
# 1. USB Tablet Calibration & Real AF_UNIX QMP / VirtIO Lifecycle Tests
# ---------------------------------------------------------------------------

def test_qemu_args_include_usb_tablet_calibration():
    """Verify HypervisorSession configures QEMU USB tablet for 1:1 mouse calibration."""
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="mv_args_") as tmpdir:
        cfg = SessionConfig(session_id="sess_tablet_cfg", os_profile=OSProfile.LINUX_ALPINE)
        session = HypervisorSession(cfg, vnc_display=9, ws_port=6089, base_sessions_dir=Path(tmpdir))
        args = session.build_qemu_args()
        assert "-usb" in args
        idx = args.index("-usb")
        assert args[idx : idx + 3] == ["-usb", "-device", "usb-tablet"]


@pytest.mark.asyncio
async def test_qmp_lifecycle_and_virtio_exec_end_to_end():
    """Exercise pause, resume, checkpoint save/revert, reboot, and bidirectional guest exec over AF_UNIX."""
    guest_linux = _load_guest_module("agent")
    guest_win = _load_guest_module("win_agent")

    qmp_commands_seen: list[dict] = []

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="mv_p18_") as tmpdir:
        base_dir = Path(tmpdir)
        cfg = SessionConfig(session_id="sess_qmp_live", os_profile=OSProfile.LINUX_ALPINE)
        session = HypervisorSession(cfg, vnc_display=11, ws_port=6091, base_sessions_dir=base_dir)
        session.session_dir.mkdir(parents=True, exist_ok=True)
        session.status.state = SessionState.RUNNING

        # Start real AF_UNIX QMP server
        async def handle_qmp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            writer.write((json.dumps({"QMP": {"version": {"qemu": {"major": 8}}, "capabilities": []}}) + "\n").encode())
            await writer.drain()
            while True:
                line = await reader.readline()
                if not line:
                    break
                cmd = json.loads(line.decode("utf-8"))
                qmp_commands_seen.append(cmd)
                ret_val = "" if cmd.get("execute") == "human-monitor-command" else {}
                writer.write((json.dumps({"return": ret_val}) + "\n").encode())
                await writer.drain()
            writer.close()

        qmp_srv = await asyncio.start_unix_server(handle_qmp_client, path=str(session.qmp_socket_path))

        # Start real AF_UNIX VirtIO server backed by real guest/agent.py execute_command
        agent_events_emitted: list[dict] = []

        class _BridgeChannel:
            def __init__(self, writer: asyncio.StreamWriter) -> None:
                self._writer = writer

            def emit(self, ev: dict) -> bool:
                agent_events_emitted.append(ev)
                self._writer.write((json.dumps(ev) + "\n").encode("utf-8"))
                return True

        async def handle_virtio_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            dummy_channel = _BridgeChannel(writer)
            agent = guest_linux.InGuestAgent(channel=dummy_channel, auto_detonate=False)
            while True:
                line = await reader.readline()
                if not line:
                    break
                payload = json.loads(line.decode("utf-8"))
                if payload.get("action") == "exec":
                    agent.execute_command(
                        cmd_id=str(payload.get("cmd_id", "")),
                        command=str(payload.get("command", "")),
                        timeout=float(payload.get("timeout", 10.0)),
                    )
                    await writer.drain()
            writer.close()

        virtio_srv = await asyncio.start_unix_server(handle_virtio_client, path=str(session.agent_socket_path))

        virtio_reader = VirtioReader(
            session_id=session.session_id,
            socket_path=session.agent_socket_path,
            events_queue=session.events_queue,
            events_history=session.events_history,
        )
        session._virtio_reader = virtio_reader
        reader_task = asyncio.create_task(virtio_reader.run())

        manager = get_manager()
        manager._sessions[session.session_id] = session

        try:
            # Wait briefly for VirtioReader to connect to AF_UNIX server
            for _ in range(30):
                if virtio_reader._writer is not None:
                    break
                await asyncio.sleep(0.05)
            assert virtio_reader._writer is not None

            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as ac:
                # 1. Pause (QMP stop)
                r_pause = await ac.post(f"/api/v1/sessions/{session.session_id}/pause")
                assert r_pause.status_code == 200
                assert r_pause.json()["is_paused"] is True
                assert session.status.is_paused is True

                # 2. Resume (QMP cont)
                r_resume = await ac.post(f"/api/v1/sessions/{session.session_id}/resume")
                assert r_resume.status_code == 200
                assert r_resume.json()["is_paused"] is False
                assert session.status.is_paused is False

                # 3. Checkpoint save & revert (QMP savevm / loadvm)
                r_save = await ac.post(
                    f"/api/v1/sessions/{session.session_id}/checkpoint/save",
                    json={"tag": "ckpt_alpha"},
                )
                assert r_save.status_code == 200
                assert r_save.json()["tag"] == "ckpt_alpha"
                assert len(r_save.json()["checkpoints"]) == 1

                r_rev = await ac.post(
                    f"/api/v1/sessions/{session.session_id}/checkpoint/revert",
                    json={"tag": "ckpt_alpha"},
                )
                assert r_rev.status_code == 200
                assert r_rev.json()["reverted_to"] == "ckpt_alpha"
                assert r_rev.json()["is_paused"] is False

                # 4. Restart / system_reset
                r_rst = await ac.post(f"/api/v1/sessions/{session.session_id}/restart")
                assert r_rst.status_code == 200
                assert r_rst.json()["status"] == "restarted"

                # 5. Bidirectional guest exec (VirtioReader -> real guest/agent.py)
                r_exec = await ac.post(
                    f"/api/v1/sessions/{session.session_id}/exec",
                    json={"command": "echo malvim_virtio_ok", "timeout_sec": 5.0},
                )
                assert r_exec.status_code == 200
                ex = r_exec.json()
                assert ex["exit_code"] == 0
                assert "malvim_virtio_ok" in ex["stdout"]

                # 6. Verify failure modes (409 when completed, 503 when QMP/VirtIO unavailable)
                session.status.state = SessionState.COMPLETED
                assert (await ac.post(f"/api/v1/sessions/{session.session_id}/pause")).status_code == 409

                session.status.state = SessionState.RUNNING
                session.qmp_socket_path.unlink(missing_ok=True)
                assert (await ac.post(f"/api/v1/sessions/{session.session_id}/pause")).status_code == 503

                await virtio_reader.close()
                session._virtio_reader = None
                assert (
                    await ac.post(
                        f"/api/v1/sessions/{session.session_id}/exec",
                        json={"command": "echo fail", "timeout_sec": 2.0},
                    )
                ).status_code == 503

            exec_names = [c.get("execute") for c in qmp_commands_seen]
            hmp_lines = [
                c.get("arguments", {}).get("command-line", "")
                for c in qmp_commands_seen
                if c.get("execute") == "human-monitor-command"
            ]
            assert "qmp_capabilities" in exec_names
            assert "stop" in exec_names
            assert "cont" in exec_names
            assert "system_reset" in exec_names
            assert "savevm ckpt_alpha" in hmp_lines
            assert "loadvm ckpt_alpha" in hmp_lines

            # Verify Windows guest agent also handles action="exec" cleanly
            emitted_win: list[dict] = []

            class _WinChannel:
                def emit(self, ev: dict) -> bool:
                    emitted_win.append(ev)
                    return True

            win_agent = guest_win.WindowsAgent(channel=_WinChannel(), tools_dir=base_dir, dumps_dir=base_dir)
            win_agent.handle_command({"action": "exec", "cmd_id": "wcmd_1", "command": "echo win_agent_ok"})
            assert len(emitted_win) >= 1
            assert emitted_win[0]["type"] == "system:command_output"
            assert emitted_win[0]["target"]["details"]["cmd_id"] == "wcmd_1"
            assert emitted_win[0]["target"]["details"]["exit_code"] == 0
            assert "win_agent_ok" in emitted_win[0]["target"]["details"]["stdout"]
        finally:
            await virtio_reader.close()
            reader_task.cancel()
            try:
                await reader_task
            except asyncio.CancelledError:
                pass
            virtio_srv.close()
            qmp_srv.close()
            manager._sessions.pop(session.session_id, None)


# ---------------------------------------------------------------------------
# 2. Clean-Room Sigma Engine & Score Breakdown Tests
# ---------------------------------------------------------------------------

def test_sigma_engine_loads_starter_rules_and_keeps_clean_baseline():
    """Verify starter Sigma rules load cleanly and do not false-positive on clean /bin/ls."""
    engine = get_sigma_engine()
    assert len(engine.rules) >= 6

    clean_ev = GuestEvent(
        session_id="sess_sigma_clean",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=101, exe="/bin/ls", cmdline="/bin/ls -la"),
        severity="clean",
    )
    assert engine.evaluate(events=[clean_ev]) == []
    clean_verdict = calculate_verdict([clean_ev])
    assert clean_verdict.verdict == "CLEAN"
    assert clean_verdict.score == 0


def test_sigma_engine_matches_and_populates_verdict_breakdown():
    """Verify encoded PowerShell & shadow-copy deletion rules trigger Sigma matches and score breakdown."""
    ps_ev = GuestEvent(
        session_id="sess_sigma_ps",
        seq=12,
        relative_sec=2.1,
        category="process",
        action="execve",
        actor=ActorInfo(
            pid=4040,
            exe="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdline="powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
        ),
        severity="info",
    )
    vss_ev = GuestEvent(
        session_id="sess_sigma_ps",
        seq=14,
        relative_sec=3.4,
        category="process",
        action="execve",
        actor=ActorInfo(
            pid=4052,
            exe="C:\\Windows\\System32\\vssadmin.exe",
            cmdline="vssadmin.exe delete shadows /all /quiet",
        ),
        severity="info",
    )
    cred_ev = GuestEvent(
        session_id="sess_sigma_ps",
        seq=15,
        relative_sec=4.0,
        category="file",
        action="open",
        actor=ActorInfo(pid=4055, exe="/bin/cat", cmdline="cat /etc/shadow"),
        target=EventTarget(type="file", path="/etc/shadow"),
        severity="info",
    )

    engine = SigmaEngine()
    matches = engine.evaluate(events=[ps_ev, vss_ev, cred_ev])
    titles = {m.title for m in matches}
    assert "Encoded or In-Memory PowerShell Execution" in titles
    assert "Ransomware Shadow Copy & Recovery Inhibition" in titles
    assert "Sensitive OS Credential Store Access" in titles

    verdict = calculate_verdict([ps_ev, vss_ev, cred_ev])
    assert verdict.verdict == "MALICIOUS"
    assert verdict.score >= 60
    assert any(sig.startswith("Sigma: ") for sig in verdict.detectedSignatures)
    assert any(item.get("category") == "sigma" for item in verdict.score_breakdown)
    assert sum(item["points"] for item in verdict.score_breakdown) == verdict.score


# ---------------------------------------------------------------------------
# 3. TLS ClientHello JA3 Fingerprinting & DoH/DoT/QUIC Evasion Tests
# ---------------------------------------------------------------------------

def test_tls_client_hello_ja3_extraction_filters_grease_and_captures_sni():
    """Verify JA3 extractor filters GREASE values cleanly and computes exact MD5 + SNI."""
    client_hello = _build_tls_client_hello(
        sni_host="c2.evil.invalid",
        ciphers=(0x0A0A, 0x1301, 0x1302),
        curves=(0x1A1A, 29, 23),
        point_formats=(0,),
    )
    ja3_hash, ja3_str, sni = extract_tls_client_hello_ja3(client_hello)
    expected_str = f"771,{0x1301}-{0x1302},0-10-11,29-23,0"
    assert ja3_str == expected_str
    assert ja3_hash == hashlib.md5(expected_str.encode("ascii")).hexdigest()
    assert sni == "c2.evil.invalid"

    pcap_bytes = _build_ethernet_ipv4_tcp_pcap(51234, 443, client_hello)
    summary, _ = parse_pcap_stream(io.BytesIO(pcap_bytes))
    assert len(summary.network_sinks) == 1
    sink = summary.network_sinks[0]
    assert sink.type == "https"
    assert sink.sni == "c2.evil.invalid"
    assert sink.ja3 == ja3_hash
    assert sink.ja3_string == expected_str


def test_doh_dot_quic_blocking_ids_and_blind_spots():
    """Verify DoH, DoT, QUIC, and known-malicious JA3 trigger blocking, IDS rules, and blind spots."""
    # 1. PCAP dissection of DoT (TCP/853) + QUIC (UDP/443)
    dot_hello = _build_tls_client_hello(sni_host="dns.google")
    dot_pcap = _build_ethernet_ipv4_tcp_pcap(54321, 853, dot_hello)
    dot_summary, _ = parse_pcap_stream(io.BytesIO(dot_pcap))
    assert len(dot_summary.network_sinks) == 1
    assert dot_summary.network_sinks[0].type == "dot"
    assert dot_summary.network_sinks[0].status == "blocked"
    assert dot_summary.network_sinks[0].sni == "dns.google"

    quic_pcap = _build_ethernet_ipv4_udp_pcap(54322, 443, b"\xc0\x00\x00\x00\x01" + b"\x00" * 32)
    quic_summary, _ = parse_pcap_stream(io.BytesIO(quic_pcap))
    assert len(quic_summary.network_sinks) == 1
    assert quic_summary.network_sinks[0].type == "quic"
    assert quic_summary.network_sinks[0].status == "blocked"

    # 2. DNS sink detection for DoH resolver domains (e.g., cloudflare-dns.com)
    captured_sink_pairs: list[tuple[GuestEvent, NetworkSinkEntry]] = []
    proto = DnsSinkProtocol(
        sink_ip="192.168.100.2",
        session_id="sess_doh",
        on_event=lambda ev, sk: captured_sink_pairs.append((ev, sk)),
    )
    # Build DNS A query for cloudflare-dns.com
    qname = b"\x0ecloudflare-dns\x03com\x00"
    dns_pkt = struct.pack(">HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    proto.datagram_received(dns_pkt, ("192.168.100.15", 5353))
    assert len(captured_sink_pairs) == 1
    ev_doh, sink_doh = captured_sink_pairs[0]
    assert sink_doh.type == "doh"
    assert sink_doh.status == "blocked"
    assert "T1572" in ev_doh.tags

    # 3. IDS Engine rules 2024016 (DoH/DoT), 2024017 (QUIC), 2024018 (JA3)
    ids = NetworkIdsEngine()
    assert len(ids.rules) >= 18

    dot_alerts = ids.inspect_flow(dot_summary.network_sinks[0])
    assert any(a.sid == 2024016 and a.mitre_technique == "T1572" for a in dot_alerts)

    quic_alerts = ids.inspect_flow(quic_summary.network_sinks[0])
    assert any(a.sid == 2024017 and a.mitre_technique == "T1572" for a in quic_alerts)

    ja3_sink = NetworkSinkEntry(
        id="j1",
        timestamp="2026-01-01T00:00:00Z",
        type="https",
        request="TLS handshake -> 185.220.101.4:443",
        ja3="72a589da586844d7f0818ce684948eea",
    )
    ja3_alerts = ids.inspect_flow(ja3_sink)
    assert any(a.sid == 2024018 and a.mitre_technique == "T1071.001" for a in ja3_alerts)

    # 4. BlindSpotDetector catches doh_quic_evasion
    spots = BlindSpotDetector.detect_blind_spots(
        events=[ev_doh],
        network_sinks=[dot_summary.network_sinks[0], quic_summary.network_sinks[0], sink_doh],
    )
    assert any(sp["type"] == "doh_quic_evasion" for sp in spots)

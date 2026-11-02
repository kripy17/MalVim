"""Tests for MalVim Wildcard Synthetic DNS Sink."""

import asyncio
import socket
import struct
import pytest
from app.network.dns_sink import DnsSink, build_dns_response, decode_dns_name


def test_decode_dns_name():
    """Verify decoding of RFC 1035 label wire sequences."""
    wire = b"\x07example\x03com\x00"
    domain, end = decode_dns_name(wire, 0)
    assert domain == "example.com"
    assert end == len(wire)


def test_build_dns_response():
    """Verify build_dns_response answers queries with simulated IP."""
    # Build query for 'test.local'
    hdr = struct.pack(">HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0)
    question = b"\x04test\x05local\x00" + struct.pack(">HH", 1, 1)  # Type A, Class IN
    query_bytes = hdr + question

    resp_bytes = build_dns_response(query_bytes, sink_ipv4="192.168.100.2")
    assert len(resp_bytes) > len(query_bytes)

    # Check response header
    resp_id, resp_flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", resp_bytes[:12])
    assert resp_id == 0x4321
    assert resp_flags == 0x8180
    assert qdcount == 1
    assert ancount == 1

    # Check that IP 192.168.100.2 is in response
    expected_ip = socket.inet_aton("192.168.100.2")
    assert expected_ip in resp_bytes


@pytest.mark.asyncio
async def test_dns_sink_live_udp_exchange():
    """Verify live UDP client query and event generation against DnsSink."""
    sink = DnsSink(host="127.0.0.1", port=10553, sink_ip="192.168.100.2", session_id="test_dns_sess")
    await sink.start()

    try:
        # Send UDP query from client
        loop = asyncio.get_running_loop()
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_sock.setblocking(False)

        hdr = struct.pack(">HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0)
        question = b"\x0asuspicious\x07duckdns\x03org\x00" + struct.pack(">HH", 1, 1)
        query_bytes = hdr + question

        await loop.sock_sendto(client_sock, query_bytes, ("127.0.0.1", 10553))

        # Receive response with timeout
        resp_data = await asyncio.wait_for(loop.sock_recv(client_sock, 1024), timeout=3.0)
        client_sock.close()

        assert len(resp_data) > 12
        resp_id = struct.unpack(">H", resp_data[:2])[0]
        assert resp_id == 0x9999
        assert socket.inet_aton("192.168.100.2") in resp_data

        # Give event emission a moment
        await asyncio.sleep(0.05)

        # Verify captured events
        assert len(sink.captured_events) >= 1
        event = sink.captured_events[0]
        assert event.category == "network"
        assert event.action == "dns_query"
        assert event.target is not None
        assert "duckdns.org" in (event.target.domain or "")
        # Because duckdns.org is in SUSPICIOUS_DOMAINS:
        assert event.severity == "suspicious"
        assert "T1071.004" in event.tags

        # Verify captured sinks
        assert len(sink.captured_sinks) >= 1
        sink_entry = sink.captured_sinks[0]
        assert sink_entry.type == "dns"
        assert sink_entry.response == "192.168.100.2"
        assert sink_entry.status == "sinked"

    finally:
        await sink.stop()

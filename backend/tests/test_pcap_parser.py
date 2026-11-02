"""Tests for MalVim Zero-Dependency Libpcap Binary Parser."""

import io
import struct
import tempfile
from pathlib import Path

import pytest
from app.network.dns_sink import build_dns_response
from app.network.pcap_parser import (
    build_synthetic_ipv4_tcp_packet,
    build_synthetic_ipv4_udp_dns_packet,
    create_synthetic_pcap_bytes,
    parse_pcap_file,
    parse_pcap_stream,
)


def test_empty_and_truncated_pcap():
    """Verify parser gracefully handles empty or truncated pcap input."""
    summary, packets = parse_pcap_stream(io.BytesIO(b""))
    assert summary.total_packets == 0
    assert summary.total_bytes == 0
    assert len(packets) == 0

    # Truncated global header (less than 24 bytes)
    summary, packets = parse_pcap_stream(io.BytesIO(b"\xd4\xc3\xb2\xa1\x02\x00"))
    assert summary.total_packets == 0


def test_synthetic_pcap_parsing_dns_and_http():
    """Verify parsing of synthetic PCAP containing DNS and HTTP packets."""
    # 1. Build DNS query packet: query 'malware-c2.duckdns.org'
    # Minimal DNS query wire bytes for malware-c2.duckdns.org (A record)
    query_hdr = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
    query_question = (
        b"\x0amalware-c2\x07duckdns\x03org\x00"  # 10malware-c2.7duckdns.3org
        + struct.pack(">HH", 1, 1)  # Type A, Class IN
    )
    dns_wire = query_hdr + query_question

    pkt_dns = build_synthetic_ipv4_udp_dns_packet(
        src_ip="192.168.100.15",
        dst_ip="192.168.100.2",
        src_port=54321,
        dst_port=53,
        dns_query_data=dns_wire,
    )

    # 2. Build HTTP GET packet: 'GET /panel/gate.php HTTP/1.1\r\nHost: c2.net\r\n\r\n'
    http_payload = b"GET /panel/gate.php HTTP/1.1\r\nHost: c2.net\r\nUser-Agent: winhttp\r\n\r\n"
    pkt_http = build_synthetic_ipv4_tcp_packet(
        src_ip="192.168.100.15",
        dst_ip="192.168.100.2",
        src_port=49152,
        dst_port=80,
        tcp_payload=http_payload,
    )

    # 3. Create PCAP byte stream
    pcap_data = create_synthetic_pcap_bytes([pkt_dns, pkt_http])

    summary, packets = parse_pcap_stream(io.BytesIO(pcap_data))

    assert summary.total_packets == 2
    assert summary.total_bytes > 0
    assert "192.168.100.15" in summary.unique_ips
    assert "192.168.100.2" in summary.unique_ips
    assert 53 in summary.unique_ports
    assert 80 in summary.unique_ports

    # DNS assertions
    assert any("duckdns.org" in q for q in summary.dns_queries)

    # HTTP assertions
    assert any("GET /panel/gate.php" in req for req in summary.http_requests)

    # Sinks conversion assertions
    assert len(summary.network_sinks) >= 2
    sink_types = {s.type for s in summary.network_sinks}
    assert "dns" in sink_types
    assert "http" in sink_types


def test_parse_pcap_file_from_disk():
    """Verify parse_pcap_file reads from temporary file path correctly."""
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        pkt = build_synthetic_ipv4_tcp_packet(
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=1234,
            dst_port=8080,
            tcp_payload=b"POST /api/exfil HTTP/1.1\r\n\r\n",
        )
        tmp.write(create_synthetic_pcap_bytes([pkt]))
        tmp_path = Path(tmp.name)

    try:
        summary = parse_pcap_file(tmp_path)
        assert summary.total_packets == 1
        assert "10.0.0.1" in summary.unique_ips
        assert "10.0.0.2" in summary.unique_ips
        assert 8080 in summary.unique_ports
        assert len(summary.http_requests) == 1
        assert "POST /api/exfil" in summary.http_requests[0]
    finally:
        tmp_path.unlink(missing_ok=True)

"""MalVim Safe Network Simulation & PCAP Recording Engine."""

from .dns_sink import DnsSink, DnsSinkProtocol, build_dns_response, decode_dns_name
from .http_sink import HttpSink, create_sink_ssl_context
from .pcap_parser import (
    PcapSummary,
    build_synthetic_ipv4_tcp_packet,
    build_synthetic_ipv4_udp_dns_packet,
    create_synthetic_pcap_bytes,
    parse_pcap_file,
    parse_pcap_stream,
)

__all__ = [
    "DnsSink",
    "DnsSinkProtocol",
    "build_dns_response",
    "decode_dns_name",
    "HttpSink",
    "create_sink_ssl_context",
    "PcapSummary",
    "parse_pcap_file",
    "parse_pcap_stream",
    "create_synthetic_pcap_bytes",
    "build_synthetic_ipv4_tcp_packet",
    "build_synthetic_ipv4_udp_dns_packet",
]

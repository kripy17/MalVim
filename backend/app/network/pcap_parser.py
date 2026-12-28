"""MalVim Zero-Dependency Libpcap Binary Parser.

Pure-Python binary reader parsing standard libpcap files (.pcap) captured by
QEMU filter-dump or tcpdump. Dissects Ethernet, IPv4, TCP, UDP, DNS, and HTTP
records into structured NetworkSinkEntry models.
"""

from __future__ import annotations

import hashlib
import logging
import socket
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from ..telemetry.models import NetworkSinkEntry
from .dns_sink import decode_dns_name

logger = logging.getLogger("malvim.network.pcap_parser")

# Global libpcap magic numbers
PCAP_MAGIC_MICROSECONDS_NATIVE = 0xA1B2C3D4
PCAP_MAGIC_MICROSECONDS_SWAPPED = 0xD4C3B2A1
PCAP_MAGIC_NANOSECONDS_NATIVE = 0xA1B23C4D
PCAP_MAGIC_NANOSECONDS_SWAPPED = 0x4D3CB2A1

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101


@dataclass
class PacketRecord:
    """Dissected packet record extracted from PCAP stream."""

    ts_sec: int
    ts_usec: int
    captured_len: int
    wire_len: int
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    payload: bytes = b""
    ja3: str = ""
    sni: str = ""


def _is_grease(val: int) -> bool:
    """Return True if a 16-bit TLS identifier matches RFC 8701 GREASE (0x?A?A)."""
    return (val & 0x0F0F) == 0x0A0A and (val >> 8) == (val & 0xFF)


def extract_tls_client_hello_ja3(payload: bytes) -> tuple[str, str, str]:
    """Extract (ja3_hash, ja3_string, sni) from a raw TLS ClientHello payload.

    Returns ("", "", "") cleanly when `payload` is not a complete TLS ClientHello.
    """
    try:
        # TLS Record (5 bytes): 0x16 Handshake, TLS 0x03xx
        if len(payload) < 48 or payload[0] != 0x16 or payload[1] != 0x03:
            return "", "", ""

        # Handshake header (4 bytes): 0x01 ClientHello
        if payload[5] != 0x01:
            return "", "", ""

        client_version = struct.unpack(">H", payload[9:11])[0]
        cursor = 11 + 32  # Skip 32-byte Random
        if cursor >= len(payload):
            return "", "", ""

        sid_len = payload[cursor]
        cursor += 1 + sid_len
        if cursor + 2 > len(payload):
            return "", "", ""

        cs_len = struct.unpack(">H", payload[cursor : cursor + 2])[0]
        cursor += 2
        if cursor + cs_len > len(payload):
            return "", "", ""

        ciphers: list[str] = []
        for idx in range(0, cs_len - 1, 2):
            cs = struct.unpack(">H", payload[cursor + idx : cursor + idx + 2])[0]
            if not _is_grease(cs):
                ciphers.append(str(cs))
        cursor += cs_len
        if cursor >= len(payload):
            return "", "", ""

        comp_len = payload[cursor]
        cursor += 1 + comp_len

        extensions: list[str] = []
        curves: list[str] = []
        point_formats: list[str] = []
        sni = ""

        if cursor + 2 <= len(payload):
            ext_total_len = struct.unpack(">H", payload[cursor : cursor + 2])[0]
            cursor += 2
            ext_end = min(len(payload), cursor + ext_total_len)

            while cursor + 4 <= ext_end:
                ext_type, ext_len = struct.unpack(">HH", payload[cursor : cursor + 4])
                cursor += 4
                if cursor + ext_len > ext_end:
                    break
                ext_data = payload[cursor : cursor + ext_len]
                cursor += ext_len

                if _is_grease(ext_type):
                    continue

                extensions.append(str(ext_type))

                if ext_type == 0x0000 and len(ext_data) >= 2:
                    sni_list_len = struct.unpack(">H", ext_data[:2])[0]
                    p = 2
                    limit = min(len(ext_data), 2 + sni_list_len)
                    while p + 3 <= limit:
                        name_type = ext_data[p]
                        name_len = struct.unpack(">H", ext_data[p + 1 : p + 3])[0]
                        p += 3
                        if p + name_len <= limit and name_type == 0:
                            sni = ext_data[p : p + name_len].decode("utf-8", errors="ignore")
                            break
                        p += name_len
                elif ext_type == 0x000A and len(ext_data) >= 2:
                    grp_len = struct.unpack(">H", ext_data[:2])[0]
                    limit = min(len(ext_data), 2 + grp_len)
                    for i in range(2, limit - 1, 2):
                        grp = struct.unpack(">H", ext_data[i : i + 2])[0]
                        if not _is_grease(grp):
                            curves.append(str(grp))
                elif ext_type == 0x000B and len(ext_data) >= 1:
                    fmt_len = ext_data[0]
                    limit = min(len(ext_data), 1 + fmt_len)
                    for b in ext_data[1:limit]:
                        point_formats.append(str(b))

        ja3_string = ",".join([
            str(client_version),
            "-".join(ciphers),
            "-".join(extensions),
            "-".join(curves),
            "-".join(point_formats),
        ])
        ja3_hash = hashlib.md5(ja3_string.encode("ascii"), usedforsecurity=False).hexdigest()
        return ja3_hash, ja3_string, sni
    except Exception:
        return "", "", ""


@dataclass
class PcapSummary:
    """High-level analysis summary extracted from a libpcap capture file."""

    total_packets: int = 0
    total_bytes: int = 0
    unique_ips: list[str] = field(default_factory=list)
    unique_ports: list[int] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    http_requests: list[str] = field(default_factory=list)
    network_sinks: list[NetworkSinkEntry] = field(default_factory=list)


def parse_pcap_stream(stream: BinaryIO) -> tuple[PcapSummary, list[PacketRecord]]:
    """Parse raw bytes stream containing standard 24-byte libpcap capture."""
    header_bytes = stream.read(24)
    if len(header_bytes) < 24:
        return PcapSummary(), []

    # Detect endianness from magic number
    magic = struct.unpack("=I", header_bytes[:4])[0]
    if magic in (PCAP_MAGIC_MICROSECONDS_NATIVE, PCAP_MAGIC_NANOSECONDS_NATIVE):
        endian = "="
    elif magic in (PCAP_MAGIC_MICROSECONDS_SWAPPED, PCAP_MAGIC_NANOSECONDS_SWAPPED):
        endian = "<" if struct.unpack("<I", header_bytes[:4])[0] == magic else ">"
    else:
        # Default to native little-endian if standard PCAP
        endian = "<"

    _, _, _, _, _, snaplen, linktype = struct.unpack(f"{endian}IHHIIII", header_bytes)

    packets: list[PacketRecord] = []
    unique_ips_set: set[str] = set()
    unique_ports_set: set[int] = set()
    dns_queries: list[str] = []
    http_requests: list[str] = []
    network_sinks: list[NetworkSinkEntry] = []
    total_bytes = 0

    first_packet_epoch: float | None = None

    while True:
        record_hdr = stream.read(16)
        if len(record_hdr) < 16:
            break

        ts_sec, ts_usec, cap_len, orig_len = struct.unpack(f"{endian}IIII", record_hdr)
        packet_bytes = stream.read(cap_len)
        if len(packet_bytes) < cap_len:
            break

        total_bytes += orig_len
        pkt_time = ts_sec + (ts_usec / 1_000_000.0)
        if first_packet_epoch is None:
            first_packet_epoch = pkt_time
        rel_sec = round(max(0.0, pkt_time - first_packet_epoch), 3)
        time_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts_sec))

        record = PacketRecord(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            captured_len=cap_len,
            wire_len=orig_len,
        )

        offset = 0
        ethertype = 0x0800

        # Handle Ethernet frame (14 bytes)
        if linktype == LINKTYPE_ETHERNET:
            if len(packet_bytes) < 14:
                continue
            ethertype = struct.unpack(">H", packet_bytes[12:14])[0]
            offset = 14

            # Handle 802.1Q VLAN tagging (EtherType 0x8100)
            if ethertype == 0x8100 and len(packet_bytes) >= 18:
                ethertype = struct.unpack(">H", packet_bytes[16:18])[0]
                offset = 18

        # Dissect IPv4
        if ethertype == 0x0800:
            if len(packet_bytes) < offset + 20:
                continue
            ip_hdr = packet_bytes[offset : offset + 20]
            version_ihl = ip_hdr[0]
            ihl = (version_ihl & 0x0F) * 4
            proto_num = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            record.src_ip = src_ip
            record.dst_ip = dst_ip
            unique_ips_set.add(src_ip)
            unique_ips_set.add(dst_ip)

            l4_offset = offset + ihl
            l4_bytes = packet_bytes[l4_offset:]

            # UDP
            if proto_num == 17 and len(l4_bytes) >= 8:
                record.protocol = "UDP"
                src_port, dst_port, udp_len, _ = struct.unpack(">HHHH", l4_bytes[:8])
                record.src_port = src_port
                record.dst_port = dst_port
                unique_ports_set.add(src_port)
                unique_ports_set.add(dst_port)

                payload = l4_bytes[8:udp_len]
                record.payload = payload

                # DNS query dissection (port 53)
                if (dst_port == 53 or src_port == 53) and len(payload) >= 12:
                    try:
                        domain, _ = decode_dns_name(payload, 12)
                        if domain and "." in domain:
                            dns_queries.append(domain)
                            network_sinks.append(
                                NetworkSinkEntry(
                                    id=str(uuid.uuid4())[:8],
                                    timestamp=time_iso,
                                    relative_sec=rel_sec,
                                    type="dns",
                                    request=f"DNS query {domain}",
                                    response=dst_ip,
                                    bytes=orig_len,
                                    status="intercepted",
                                )
                            )
                    except Exception:
                        pass
                elif dst_port == 443 or src_port == 443:
                    network_sinks.append(
                        NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time_iso,
                            relative_sec=rel_sec,
                            type="quic",
                            request=f"QUIC UDP/{dst_port} -> {dst_ip}:{dst_port}",
                            response="Blocked QUIC UDP/443 evasion tunnel",
                            bytes=orig_len,
                            status="blocked",
                        )
                    )
                elif dst_port == 853 or src_port == 853:
                    network_sinks.append(
                        NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time_iso,
                            relative_sec=rel_sec,
                            type="dot",
                            request=f"DoT/DoQ UDP/853 -> {dst_ip}:{dst_port}",
                            response="Blocked encrypted DNS UDP/853 evasion",
                            bytes=orig_len,
                            status="blocked",
                        )
                    )

            # TCP
            elif proto_num == 6 and len(l4_bytes) >= 20:
                record.protocol = "TCP"
                src_port, dst_port, seq, ack, offset_flags = struct.unpack(">HHIIH", l4_bytes[:14])
                tcp_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
                record.src_port = src_port
                record.dst_port = dst_port
                unique_ports_set.add(src_port)
                unique_ports_set.add(dst_port)

                payload = l4_bytes[tcp_hdr_len:]
                record.payload = payload

                # HTTP dissection
                if payload:
                    for prefix in (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"CONNECT "):
                        if payload.startswith(prefix):
                            first_line = payload.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                            http_requests.append(first_line)
                            network_sinks.append(
                                NetworkSinkEntry(
                                    id=str(uuid.uuid4())[:8],
                                    timestamp=time_iso,
                                    relative_sec=rel_sec,
                                    type="http",
                                    request=first_line,
                                    response=f"{dst_ip}:{dst_port}",
                                    bytes=orig_len,
                                    status="intercepted",
                                )
                            )
                            break
                    else:
                        # Detect TLS Client Hello (0x16 0x03) on HTTPS (443) or DoT (853)
                        if payload.startswith(b"\x16\x03") and (
                            dst_port in (443, 853) or src_port in (443, 853)
                        ):
                            ja3_hash, ja3_string, sni = extract_tls_client_hello_ja3(payload)
                            record.ja3 = ja3_hash
                            record.sni = sni
                            is_dot = dst_port == 853 or src_port == 853
                            sni_suffix = f" ({sni})" if sni else ""
                            network_sinks.append(
                                NetworkSinkEntry(
                                    id=str(uuid.uuid4())[:8],
                                    timestamp=time_iso,
                                    relative_sec=rel_sec,
                                    type="dot" if is_dot else "https",
                                    request=(
                                        f"DoT handshake -> {dst_ip}:853{sni_suffix}"
                                        if is_dot
                                        else f"TLS handshake -> {dst_ip}:{dst_port}{sni_suffix}"
                                    ),
                                    response=(
                                        "Blocked DoT port 853"
                                        if is_dot
                                        else (f"ClientHello JA3={ja3_hash}" if ja3_hash else "ClientHello")
                                    ),
                                    bytes=orig_len,
                                    status="blocked" if is_dot else "intercepted",
                                    sni=sni,
                                    ja3=ja3_hash,
                                    ja3_string=ja3_string,
                                )
                            )

        packets.append(record)

    summary = PcapSummary(
        total_packets=len(packets),
        total_bytes=total_bytes,
        unique_ips=sorted(list(unique_ips_set)),
        unique_ports=sorted(list(unique_ports_set)),
        dns_queries=dns_queries,
        http_requests=http_requests,
        network_sinks=network_sinks,
    )

    return summary, packets


def parse_pcap_file(pcap_path: Path) -> PcapSummary:
    """Parse a pcap file from disk into a PcapSummary."""
    if not pcap_path.exists() or pcap_path.stat().st_size < 24:
        return PcapSummary()

    with open(pcap_path, "rb") as f:
        summary, _ = parse_pcap_stream(f)
        try:
            from .ids_engine import get_ids_engine
            ids_engine = get_ids_engine()
            for sink in summary.network_sinks:
                if not sink.ids_alerts:
                    alerts = ids_engine.inspect_flow(sink)
                    sink.ids_alerts = [a.to_dict() for a in alerts]
        except Exception:
            pass
        return summary


def create_synthetic_pcap_bytes(
    packets: list[bytes],
    linktype: int = LINKTYPE_ETHERNET,
    snaplen: int = 65535,
) -> bytes:
    """Create raw libpcap binary bytes from a list of packet payloads for testing."""
    # 24-byte libpcap global header (standard little-endian)
    hdr = struct.pack(
        "<IHHIIII",
        PCAP_MAGIC_MICROSECONDS_NATIVE,
        2,  # Major version
        4,  # Minor version
        0,  # GMT to local correction
        0,  # Accuracy of timestamps
        snaplen,
        linktype,
    )

    now = time.time()
    ts_sec = int(now)
    ts_usec = int((now - ts_sec) * 1_000_000)

    records = [hdr]
    for pkt in packets:
        orig_len = len(pkt)
        cap_len = min(orig_len, snaplen)
        rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, cap_len, orig_len)
        records.append(rec_hdr + pkt[:cap_len])
        ts_usec += 1000

    return b"".join(records)


def build_synthetic_ipv4_udp_dns_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    dns_query_data: bytes,
) -> bytes:
    """Build an in-memory Ethernet + IPv4 + UDP + DNS packet buffer."""
    # Ethernet header (14 bytes)
    eth_hdr = struct.pack(
        ">6s6sH",
        b"\x00\x11\x22\x33\x44\x55",  # Dst MAC
        b"\x52\x54\x00\x12\x34\x56",  # Src MAC
        0x0800,  # EtherType IPv4
    )

    # UDP payload & header (8 bytes)
    udp_len = 8 + len(dns_query_data)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)

    # IPv4 header (20 bytes)
    ip_total_len = 20 + udp_len
    ip_src = socket.inet_aton(src_ip)
    ip_dst = socket.inet_aton(dst_ip)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,  # Version 4, IHL 5
        0,  # DSCP/ECN
        ip_total_len,
        12345,  # ID
        0,  # Flags / Frag offset
        64,  # TTL
        17,  # Protocol UDP
        0,  # Checksum (0 for simplicity)
        ip_src,
        ip_dst,
    )

    return eth_hdr + ip_hdr + udp_hdr + dns_query_data


def build_synthetic_ipv4_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_payload: bytes,
) -> bytes:
    """Build an in-memory Ethernet + IPv4 + TCP packet buffer."""
    eth_hdr = struct.pack(
        ">6s6sH",
        b"\x00\x11\x22\x33\x44\x55",
        b"\x52\x54\x00\x12\x34\x56",
        0x0800,
    )

    # TCP header (20 bytes)
    tcp_hdr_len = 20
    tcp_len = tcp_hdr_len + len(tcp_payload)
    offset_flags = (5 << 12) | 0x018  # Data offset 5 (20 bytes), PSH+ACK
    tcp_hdr = struct.pack(
        ">HHIIHHHH",
        src_port,
        dst_port,
        1000,  # Seq
        2000,  # Ack
        offset_flags,
        64240,  # Window
        0,  # Checksum
        0,  # Urgent
    )

    ip_total_len = 20 + tcp_len
    ip_src = socket.inet_aton(src_ip)
    ip_dst = socket.inet_aton(dst_ip)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        23456,
        0,
        64,
        6,  # Protocol TCP
        0,
        ip_src,
        ip_dst,
    )

    return eth_hdr + ip_hdr + tcp_hdr + tcp_payload

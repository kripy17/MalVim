"""MalVim Synthetic Wildcard DNS Sink.

Asynchronous rootless UDP DNS sink responding to guest queries with simulated
gateway IP (192.168.100.2) and emitting structured telemetry without external
DNS libraries or root privileges.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import time
import uuid
from typing import Any, Callable

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.network.dns_sink")

# Known dynamic DNS and onion indicators for automated ATT&CK tagging
SUSPICIOUS_DOMAINS = (
    ".onion",
    ".duckdns.org",
    ".ddns.net",
    ".no-ip.biz",
    ".no-ip.com",
    ".hopto.org",
    ".zapto.org",
    ".ngrok.io",
    ".ngrok-free.app",
    ".localtunnel.me",
    ".serveo.net",
)

DOH_DOT_RESOLVERS = (
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
    "dns.nextdns.io",
)


def decode_dns_name(data: bytes, offset: int = 12) -> tuple[str, int]:
    """Decode an RFC 1035 label-encoded domain name from raw wire format.

    Returns (decoded_name, end_offset).
    """
    labels: list[str] = []
    curr = offset
    visited: set[int] = set()
    initial_end: int | None = None

    while curr < len(data):
        if curr in visited:
            break
        visited.add(curr)

        length = data[curr]
        if length == 0:
            curr += 1
            if initial_end is None:
                initial_end = curr
            break

        # Check for DNS pointer compression (0xC0 prefix)
        if (length & 0xC0) == 0xC0:
            if curr + 1 >= len(data):
                break
            if initial_end is None:
                initial_end = curr + 2
            pointer_offset = ((length & 0x3F) << 8) | data[curr + 1]
            curr = pointer_offset
            continue

        curr += 1
        if curr + length > len(data):
            break

        label_bytes = data[curr : curr + length]
        try:
            labels.append(label_bytes.decode("ascii", errors="replace"))
        except Exception:
            labels.append(label_bytes.hex())
        curr += length

    domain = ".".join(labels)
    end = initial_end if initial_end is not None else curr
    return domain, end


def build_dns_response(
    query_data: bytes,
    sink_ipv4: str = "192.168.100.2",
    sink_ipv6: str = "::1",
    custom_txt: str | None = None,
) -> bytes:
    """Build a compliant RFC 1035 DNS response answering with synthetic sink IP."""
    if len(query_data) < 12:
        return b""

    query_id, flags, qdcount, _, _, _ = struct.unpack(">HHHHHH", query_data[:12])
    domain, question_end = decode_dns_name(query_data, 12)

    if question_end + 4 > len(query_data):
        return b""

    qtype, qclass = struct.unpack(">HH", query_data[question_end : question_end + 4])
    question_section = query_data[12 : question_end + 4]

    # Flags: Response (1), Opcode (0), Authoritative (1), Recursion Desired (1), Recursion Available (1)
    resp_flags = 0x8180
    ancount = 1
    answer_payload = b""

    if qtype in (1, 255):  # Type A or ANY -> return IPv4
        # Pointer to question name (offset 12 = 0xc00c)
        # Type A (1), Class IN (1), TTL (60s), RDLENGTH (4)
        rdata = socket.inet_aton(sink_ipv4)
        answer_payload = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, len(rdata)) + rdata
    elif qtype == 28:  # Type AAAA
        if sink_ipv6:
            rdata = socket.inet_pton(socket.AF_INET6, sink_ipv6)
            answer_payload = struct.pack(">HHHIH", 0xC00C, 28, 1, 60, len(rdata)) + rdata
        else:
            ancount = 0
            answer_payload = b""
    elif qtype == 16:  # Type TXT
        txt_str = (custom_txt or "malvim-sink").encode("utf-8")[:255]
        rdata = bytes([len(txt_str)]) + txt_str
        answer_payload = struct.pack(">HHHIH", 0xC00C, 16, 1, 60, len(rdata)) + rdata
    else:
        # Fallback to Type A answer anyway for malware sink continuity
        rdata = socket.inet_aton(sink_ipv4)
        answer_payload = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, len(rdata)) + rdata

    header = struct.pack(">HHHHHH", query_id, resp_flags, 1, ancount, 0, 0)
    return header + question_section + answer_payload


class DnsSinkProtocol(asyncio.DatagramProtocol):
    """AsyncIO Datagram Protocol for receiving DNS queries and returning sink answers."""

    def __init__(
        self,
        sink_ip: str = "192.168.100.2",
        sink_ipv6: str = "::1",
        session_id: str = "",
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.sink_ip = sink_ip
        self.sink_ipv6 = sink_ipv6
        self.session_id = session_id
        self.on_event = on_event
        self.transport: asyncio.DatagramTransport | None = None
        self.start_time = time.time()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        logger.info("DNS Sink protocol bound on %s", self.transport)

    def process_query(self, data: bytes, addr: tuple[str, int]) -> bytes | None:
        """Decode raw DNS wire query, emit telemetry, and build synthetic response."""
        if len(data) < 12:
            return None

        try:
            domain, question_end = decode_dns_name(data, 12)
            qtype = 1
            if question_end + 2 <= len(data):
                qtype = struct.unpack(">H", data[question_end : question_end + 2])[0]

            type_name = {1: "A", 28: "AAAA", 16: "TXT", 255: "ANY"}.get(qtype, f"TYPE_{qtype}")

            # Check DNS Tunneling
            tunnel_match = None
            try:
                from .dns_tunneling import get_dns_tunneling_engine
                tunnel_match = get_dns_tunneling_engine().inspect_query(domain, type_name, addr[0])
            except Exception as tunnel_err:
                logger.debug("DNS tunneling inspect error: %s", tunnel_err)

            custom_txt = tunnel_match.simulated_task if (tunnel_match and tunnel_match.simulated_task) else None
            response_packet = build_dns_response(
                data,
                sink_ipv4=self.sink_ip,
                sink_ipv6=self.sink_ipv6,
                custom_txt=custom_txt,
            )

            # Determine severity and MITRE tags
            dom_l = domain.lower().rstrip(".")
            is_doh_resolver = any(dom_l == r or dom_l.endswith(f".{r}") for r in DOH_DOT_RESOLVERS)
            is_suspicious = any(dom_l.endswith(s) for s in SUSPICIOUS_DOMAINS)

            if tunnel_match:
                severity = "malicious"
                tags = ["T1071.004", "T1048.003", "dns-tunneling", f"encoding:{tunnel_match.encoding}"]
                entry_type = "dns_tunnel"
                entry_status = "sinked"
                entry_resp = f"{self.sink_ip} [Task: {custom_txt}]" if custom_txt else f"{self.sink_ip} (Tunnel Exfil)"
            elif is_doh_resolver:
                severity = "suspicious"
                tags = ["T1071.004", "T1572", "doh-evasion"]
                entry_type = "doh"
                entry_status = "blocked"
                entry_resp = f"{self.sink_ip} (DoH Resolver Blocked)"
            elif is_suspicious:
                severity = "suspicious"
                tags = ["T1071.004", "c2-dynamic-dns"]
                entry_type = "dns"
                entry_status = "sinked"
                entry_resp = self.sink_ip
            else:
                severity = "info"
                tags = ["dns-query"]
                entry_type = "dns"
                entry_status = "sinked"
                entry_resp = self.sink_ip

            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            rel_sec = round(time.time() - self.start_time, 3)

            sink_entry = NetworkSinkEntry(
                id=str(uuid.uuid4())[:8],
                timestamp=now_iso,
                relative_sec=rel_sec,
                type=entry_type,
                request=f"{type_name} {domain}",
                response=entry_resp,
                bytes=len(data) + len(response_packet),
                status=entry_status,
                sni=domain if is_doh_resolver else "",
            )

            target_details: dict[str, Any] = {"client": addr[0], "client_port": addr[1]}
            if tunnel_match:
                target_details["tunneling"] = tunnel_match.to_dict()

            guest_event = GuestEvent(
                session_id=self.session_id,
                timestamp_ns=time.time_ns(),
                relative_sec=rel_sec,
                category="network",
                action="dns_tunneling" if tunnel_match else "dns_query",
                actor=ActorInfo(exe="dns_resolver"),
                target=EventTarget(
                    type="dns",
                    domain=domain,
                    query_type=type_name,
                    addr=self.sink_ip,
                    details=target_details,
                ),
                tags=tags,
                severity=severity,
                source="fake_dns",
            )

            if self.on_event:
                self.on_event(guest_event, sink_entry)

            return response_packet

        except Exception as err:
            logger.warning("Error processing DNS datagram from %s: %s", addr, err)
            return None

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        response_packet = self.process_query(data, addr)
        if self.transport and response_packet:
            self.transport.sendto(response_packet, addr)


class DnsSink:
    """Manager for the asynchronous UDP + TCP DNS sink server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int | None = 1053,
        tcp_port: int | None = None,
        sink_ip: str = "192.168.100.2",
        sink_ipv6: str = "::1",
        session_id: str = "",
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.tcp_port = tcp_port
        self.sink_ip = sink_ip
        self.sink_ipv6 = sink_ipv6
        self.session_id = session_id
        self.on_event = on_event
        self.transport: asyncio.DatagramTransport | None = None
        self.protocol: DnsSinkProtocol | None = None
        self.tcp_server: asyncio.Server | None = None
        self.captured_events: list[GuestEvent] = []
        self.captured_sinks: list[NetworkSinkEntry] = []

    def _handle_event(self, event: GuestEvent, sink: NetworkSinkEntry) -> None:
        self.captured_events.append(event)
        self.captured_sinks.append(sink)
        if self.on_event:
            self.on_event(event, sink)

    def _ensure_protocol(self) -> DnsSinkProtocol:
        if self.protocol is None:
            self.protocol = DnsSinkProtocol(
                sink_ip=self.sink_ip,
                sink_ipv6=self.sink_ipv6,
                session_id=self.session_id,
                on_event=self._handle_event,
            )
        return self.protocol

    async def _handle_tcp_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Handle RFC 1035 2-byte length-prefixed TCP DNS queries (used over SLIRP guestfwd)."""
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        proto = self._ensure_protocol()
        try:
            while True:
                try:
                    len_hdr = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                msg_len = struct.unpack(">H", len_hdr)[0]
                if msg_len < 12 or msg_len > 4096:
                    break
                payload = await asyncio.wait_for(reader.readexactly(msg_len), timeout=5.0)
                resp = proto.process_query(payload, (str(peer[0]), int(peer[1])))
                if resp:
                    writer.write(struct.pack(">H", len(resp)) + resp)
                    await writer.drain()
        except Exception as err:
            logger.debug("TCP DNS connection closed (%s): %s", peer, err)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> None:
        """Start listening for UDP (when port is set) and/or TCP DNS queries (when tcp_port is set)."""
        loop = asyncio.get_running_loop()
        if self.port is not None:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: DnsSinkProtocol(
                    sink_ip=self.sink_ip,
                    sink_ipv6=self.sink_ipv6,
                    session_id=self.session_id,
                    on_event=self._handle_event,
                ),
                local_addr=(self.host, self.port),
            )
            self.transport = transport
            self.protocol = protocol
            logger.info("DnsSink UDP listening on %s:%d (sink IP %s)", self.host, self.port, self.sink_ip)
        if self.tcp_port is not None:
            self._ensure_protocol()
            self.tcp_server = await asyncio.start_server(
                self._handle_tcp_connection,
                host=self.host,
                port=self.tcp_port,
            )
            self.tcp_port = self.tcp_server.sockets[0].getsockname()[1]
            logger.info("DnsSink TCP listening on %s:%d (sink IP %s)", self.host, self.tcp_port, self.sink_ip)

    async def stop(self) -> None:
        """Stop listening and close UDP/TCP transports."""
        if self.transport and not self.transport.is_closing():
            self.transport.close()
            self.transport = None
        if self.tcp_server:
            self.tcp_server.close()
            try:
                await asyncio.wait_for(self.tcp_server.wait_closed(), timeout=1.0)
            except Exception:
                pass
            self.tcp_server = None
        logger.info("DnsSink stopped.")

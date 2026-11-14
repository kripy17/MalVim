"""MalVim Tor & SOCKS5 Synthetic Gateway (Milestone v1.9 / Master Phase 13).

Provides an in-process, rootless pure-Python SOCKS5 listener (RFC 1928) for
intercepting onion-routed traffic (.onion domains and Tor proxy chains).
Emits T1090.003 (Proxy: Multi-hop Proxy) forensic telemetry and safely sinks
adversary communications without allowing packets to escape to the darknet.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.network.tor_gateway")


@dataclass
class TorInterception:
    """Record of an intercepted SOCKS5 / .onion connection attempt."""

    id: str
    target_host: str
    target_port: int
    client_ip: str
    client_port: int
    is_onion: bool
    payload_preview: str
    bytes_transferred: int
    timestamp_iso: str
    relative_sec: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TorGatewayServer:
    """Async pure-Python SOCKS5 daemon simulating Tor onion routing."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        session_id: str = "",
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.intercepted_flows: list[TorInterception] = []
        self.start_time = time.time()

    async def _handle_socks5_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        client_ip, client_port = peer[0], peer[1]

        try:
            # 1. Version identifier / method selection message
            greeting = await asyncio.wait_for(reader.read(2), timeout=5.0)
            if len(greeting) < 2 or greeting[0] != 5:
                # Not SOCKS5
                writer.close()
                await writer.wait_closed()
                return

            nmethods = greeting[1]
            methods = await reader.read(nmethods)

            # Accept NO AUTHENTICATION REQUIRED (\x00)
            writer.write(b"\x05\x00")
            await writer.drain()

            # 2. Connection request
            req_header = await asyncio.wait_for(reader.read(4), timeout=5.0)
            if len(req_header) < 4 or req_header[0] != 5 or req_header[1] != 1:  # 1 = CONNECT
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")  # Command not supported
                await writer.drain()
                writer.close()
                await writer.wait_closed()
                return

            atyp = req_header[3]
            target_host = ""
            target_port = 0

            if atyp == 1:  # IPv4
                addr_bytes = await reader.read(4)
                target_host = socket.inet_ntoa(addr_bytes)
            elif atyp == 3:  # Domain name
                domain_len = (await reader.read(1))[0]
                domain_bytes = await reader.read(domain_len)
                target_host = domain_bytes.decode("ascii", errors="replace")
            elif atyp == 4:  # IPv6
                addr_bytes = await reader.read(16)
                target_host = socket.inet_ntop(socket.AF_INET6, addr_bytes)

            port_bytes = await reader.read(2)
            target_port = struct.unpack(">H", port_bytes)[0]

            is_onion = target_host.lower().endswith(".onion")
            logger.info("TorGateway: SOCKS5 CONNECT to %s:%d (onion=%s)", target_host, target_port, is_onion)

            # Reply SUCCESS (0x00) with bound address 127.0.0.1:80
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            await writer.drain()

            # 3. Read client payload (HTTP request or C2 message)
            payload = await asyncio.wait_for(reader.read(8192), timeout=5.0)
            payload_str = payload[:200].decode("utf-8", errors="replace")

            # Synthesize standard HTTP 200 OK reply or C2 reply
            reply_body = b'{"status":"ok","onion_sink":"malvim","tor":true}\n'
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Server: TorHiddenService/0.4.7\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(reply_body)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + reply_body
            )
            writer.write(response)
            await writer.drain()

            # Record interception
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            rel_sec = round(time.time() - self.start_time, 2)
            flow_id = str(uuid.uuid4())[:8]

            interception = TorInterception(
                id=flow_id,
                target_host=target_host,
                target_port=target_port,
                client_ip=client_ip,
                client_port=client_port,
                is_onion=is_onion,
                payload_preview=payload_str,
                bytes_transferred=len(payload) + len(response),
                timestamp_iso=now_iso,
                relative_sec=rel_sec,
            )
            self.intercepted_flows.append(interception)

            # Emit structured telemetry
            if self.on_event:
                sink_entry = NetworkSinkEntry(
                    id=flow_id,
                    timestamp=now_iso,
                    relative_sec=rel_sec,
                    type="tor" if is_onion else "socks5",
                    request=f"CONNECT {target_host}:{target_port}",
                    response="200 OK (Tor Hidden Service Sink)",
                    bytes=len(payload) + len(response),
                    status="sinked",
                )

                guest_event = GuestEvent(
                    session_id=self.session_id,
                    timestamp_ns=time.time_ns(),
                    relative_sec=rel_sec,
                    category="network",
                    action="tor_connection" if is_onion else "socks5_proxy",
                    actor=ActorInfo(exe="tor_client"),
                    target=EventTarget(
                        type="proxy",
                        addr=target_host,
                        port=target_port,
                        protocol="SOCKS5",
                        details={
                            "target_host": target_host,
                            "target_port": target_port,
                            "is_onion": is_onion,
                            "payload_preview": payload_str,
                        },
                    ),
                    tags=["T1090.003", "tor-traffic", "darknet-c2"] if is_onion else ["T1090", "socks5"],
                    severity="malicious" if is_onion else "suspicious",
                    source="fake_tor",
                )
                self.on_event(guest_event, sink_entry)

        except Exception as exc:
            logger.debug("Tor gateway client handling error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        """Start SOCKS5 Tor listener and return port."""
        self.server = await asyncio.start_server(self._handle_socks5_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("TorGateway listening on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        """Stop Tor listener."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

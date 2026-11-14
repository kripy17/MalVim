"""MalVim PCAP Packet & Conversation Replay Engine (Master Phase 13).

Provides pure-Python PCAP parsing and conversation playback, allowing offline or
historical network captures to be dynamically replayed into the sandbox network
sink to simulate active adversary C2 infrastructure with accurate timing.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..analysis.pcap import parse_pcap_file
from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.network.pcap_replay")


@dataclass
class ConversationExchange:
    """A client-server exchange in a recorded network conversation."""

    request_prefix: bytes
    response_payload: bytes
    delay_ms: int = 0
    proto: str = "tcp"
    extra: dict[str, Any] = field(default_factory=dict)


class PcapReplayer:
    """Asynchronous server that matches client streams against recorded conversations."""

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
        self.exchanges: list[ConversationExchange] = []
        self.replayed_count = 0

    def add_exchange(self, req_prefix: bytes, resp_payload: bytes, delay_ms: int = 0) -> None:
        """Register a canned request->response exchange."""
        self.exchanges.append(ConversationExchange(
            request_prefix=req_prefix,
            response_payload=resp_payload,
            delay_ms=delay_ms,
        ))

    def load_from_pcap(self, pcap_path: Path) -> int:
        """Extract HTTP/TCP streams from a PCAP file and load them as exchanges."""
        if not pcap_path.exists():
            return 0
        try:
            summary = parse_pcap_file(pcap_path)
            loaded = 0
            for flow in summary.flows:
                # If flow has request and response data, synthesize exchange
                req_b = flow.request_summary.encode("utf-8", errors="replace")
                resp_b = flow.response_summary.encode("utf-8", errors="replace")
                if req_b and resp_b:
                    self.add_exchange(req_b[:32], resp_b, delay_ms=flow.duration_ms)
                    loaded += 1
            logger.info("Loaded %d exchanges from PCAP %s", loaded, pcap_path.name)
            return loaded
        except Exception as err:
            logger.warning("Failed loading PCAP exchanges: %s", err)
            return 0

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        try:
            client_data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            if not client_data:
                return

            matched = False
            for ex in self.exchanges:
                if ex.request_prefix in client_data or client_data.startswith(ex.request_prefix):
                    if ex.delay_ms > 0:
                        await asyncio.sleep(ex.delay_ms / 1000.0)
                    writer.write(ex.response_payload)
                    await writer.drain()
                    self.replayed_count += 1
                    matched = True
                    break

            if not matched:
                # Default generic banner/response
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await writer.drain()

        except Exception as exc:
            logger.debug("PCAP replay client error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        """Start async replay listener and return listening port."""
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("PcapReplayer server listening on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        """Stop replay server."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

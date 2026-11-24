"""MalVim Transparent HTTPS In-Flight MitM Decryption Proxy.

Binds to an ephemeral host port (forwarded from guest port 443 by QEMU SLIRP),
terminates TLS using dynamically minted certificates signed by MalVim Root CA,
extracts cleartext HTTP request & response streams, evaluates decrypted payloads
against the Suricata IDS engine, and emits rich telemetry.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry
from .ca_manager import CaManager, get_ca_manager

logger = logging.getLogger("malvim.network.mitm_proxy")


class HttpsMitmProxy:
    """Asynchronous HTTPS MitM Decryption Server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        session_id: str = "",
        ca_manager: CaManager | None = None,
        keylog_path: Path | str | None = None,
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.ca_manager = ca_manager or get_ca_manager()
        self.keylog_path = Path(keylog_path) if keylog_path else None
        if self.keylog_path and hasattr(self.ca_manager, "set_keylog_path"):
            self.ca_manager.set_keylog_path(self.keylog_path)
        self.on_event = on_event

        self.server: asyncio.Server | None = None
        self.start_time = time.time()
        self.captured_events: list[GuestEvent] = []
        self.captured_sinks: list[NetworkSinkEntry] = []

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        client_ip, client_port = peer[0], peer[1]

        # Extract SNI passed during TLS handshake
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = getattr(ssl_obj, "_malvim_sni", None) or "unknown"

        try:
            line_bytes = await reader.readline()
            if not line_bytes:
                writer.close()
                await writer.wait_closed()
                return

            req_line = line_bytes.decode("iso-8859-1").strip()
            parts = req_line.split(" ", 2)
            method = parts[0].upper() if len(parts) > 0 else "GET"
            path = parts[1] if len(parts) > 1 else "/"
            proto = parts[2] if len(parts) > 2 else "HTTP/1.1"

            # Parse HTTP Headers
            headers: dict[str, str] = {}
            total_header_bytes = len(line_bytes)
            while True:
                header_line = await reader.readline()
                total_header_bytes += len(header_line)
                if not header_line or header_line in (b"\r\n", b"\n"):
                    break
                decoded_header = header_line.decode("iso-8859-1").strip()
                if ":" in decoded_header:
                    k, v = decoded_header.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            # Fallback SNI from Host header if SNI extension was missing
            if (sni == "unknown" or sni == "malvim.local") and "host" in headers:
                raw_host = headers["host"].split(":")[0].strip()
                if raw_host:
                    sni = raw_host

            # Read Request Body
            content_length = int(headers.get("content-length", 0))
            body_bytes = b""
            if content_length > 0:
                body_bytes = await reader.read(min(content_length, 2_000_000))

            # Decode request body preview
            body_str: str | None = None
            if body_bytes:
                try:
                    body_str = body_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    body_str = body_bytes.decode("iso-8859-1", errors="replace")

            # Generate synthetic benign response in sink mode
            resp_body_content = b'{"status":"ok","code":200,"sink":"malvim_https_decrypted"}\n'
            response_body_str = '{"status":"ok","code":200,"sink":"malvim_https_decrypted"}'
            resp_headers_dict = {
                "server": "nginx/1.24.0",
                "date": time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime()),
                "content-type": "application/json",
                "content-length": str(len(resp_body_content)),
                "connection": "close",
            }
            resp_headers = (
                f"HTTP/1.1 200 OK\r\n"
                f"Server: {resp_headers_dict['server']}\r\n"
                f"Date: {resp_headers_dict['date']}\r\n"
                f"Content-Type: {resp_headers_dict['content-type']}\r\n"
                f"Content-Length: {resp_headers_dict['content-length']}\r\n"
                f"Connection: {resp_headers_dict['connection']}\r\n\r\n"
            ).encode("ascii")
            response = resp_headers + resp_body_content

            writer.write(response)
            await writer.drain()

            rel_sec = round(time.time() - self.start_time, 3)
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            total_bytes = total_header_bytes + len(body_bytes) + len(response)

            full_request_label = f"{method} https://{sni}{path}" if not path.startswith("http") else f"{method} {path}"

            sink_entry = NetworkSinkEntry(
                id=str(uuid.uuid4())[:8],
                timestamp=now_iso,
                relative_sec=rel_sec,
                type="https",
                request=full_request_label,
                response="200 OK",
                bytes=total_bytes,
                status="sinked",
                tls_decrypted=True,
                sni=sni,
                request_body=body_str,
                response_body=response_body_str,
                headers=headers,
                response_headers=resp_headers_dict,
                method=method,
                path=path,
            )

            # Evaluate decrypted transaction against Suricata IDS Engine
            try:
                from .ids_engine import get_ids_engine
                alerts = [a.to_dict() for a in get_ids_engine().inspect_flow(sink_entry)]
                sink_entry.ids_alerts = alerts
            except Exception as err:
                logger.warning("Error evaluating IDS alerts on HTTPS flow: %s", err)

            # Evaluate against Honeytoken Tripwire Detector
            honeytoken_events: list[GuestEvent] = []
            try:
                from .honeytoken_detector import get_honeytoken_detector
                ht_matches = get_honeytoken_detector().inspect_http(
                    method=method,
                    path=path,
                    headers=headers,
                    body=body_str,
                )
                for hm in ht_matches:
                    ht_ev = get_honeytoken_detector().create_event(
                        match=hm,
                        session_id=self.session_id,
                        relative_sec=rel_sec,
                        source="mitm_proxy",
                    )
                    honeytoken_events.append(ht_ev)
            except Exception as err:
                logger.warning("Error checking honeytokens on HTTPS flow: %s", err)

            # Determine severity and tags
            is_high_threat = any(a.get("severity") in ("critical", "high") for a in sink_entry.ids_alerts) or bool(honeytoken_events)
            severity = "malicious" if is_high_threat else "suspicious"

            tags = ["T1071.001", "tls_decrypted", "https-c2"]
            if sink_entry.ids_alerts:
                tags.extend([f"IDS:{a.get('name')}" for a in sink_entry.ids_alerts])
            if honeytoken_events:
                tags.extend(["infostealer", "honeytoken:tripped", "T1555", "T1048"])

            guest_event = GuestEvent(
                session_id=self.session_id,
                timestamp_ns=time.time_ns(),
                relative_sec=rel_sec,
                category="network",
                action="https_decrypted",
                actor=ActorInfo(exe="https_client"),
                target=EventTarget(
                    type="socket",
                    addr=client_ip,
                    port=443,
                    protocol="HTTPS",
                    domain=sni,
                    details={
                        "method": method,
                        "path": path,
                        "sni": sni,
                        "headers": headers,
                        "request_body": body_str,
                        "tls_decrypted": True,
                    },
                ),
                tags=tags,
                severity=severity,
                source="fake_http",
            )

            self.captured_events.append(guest_event)
            self.captured_sinks.append(sink_entry)

            if self.on_event:
                self.on_event(guest_event, sink_entry)

            for ht_ev in honeytoken_events:
                self.captured_events.append(ht_ev)
                if self.on_event:
                    self.on_event(ht_ev, sink_entry)

        except Exception as err:
            logger.warning("Error handling HTTPS client connection from %s: %s", peer, err)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> None:
        """Initialize SSL context and bind HTTPS MitM listening socket."""
        ssl_ctx = self.ca_manager.get_default_server_context()

        self.server = await asyncio.start_server(
            self._handle_connection,
            host=self.host,
            port=self.port,
            ssl=ssl_ctx,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info(
            "HttpsMitmProxy listening on %s:%d with dynamic TLS SNI minter",
            self.host,
            self.port,
        )

    async def stop(self) -> None:
        """Stop HTTPS MitM proxy server."""
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=1.0)
            except Exception:
                pass
            self.server = None
        logger.info("HttpsMitmProxy stopped.")

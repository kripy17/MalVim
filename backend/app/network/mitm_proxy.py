"""MalVim Transparent HTTPS In-Flight MitM Decryption Proxy.

Binds to an ephemeral host port (forwarded from guest port 443 by QEMU SLIRP),
terminates TLS using dynamically minted certificates signed by MalVim Root CA,
extracts cleartext HTTP request & response streams, evaluates decrypted payloads
against the Suricata IDS engine, and emits rich telemetry.
"""

from __future__ import annotations

import asyncio
import html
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

            # Check scriptable C2 responder
            c2_match = None
            try:
                from .c2_responder import get_c2_responder
                c2_match = get_c2_responder(self.session_id).match(
                    protocol="https",
                    method=method,
                    path=path,
                    headers=headers,
                    body=body_bytes,
                    client_ip=client_ip,
                    start_time=self.start_time,
                )
            except Exception as resp_err:
                logger.debug("HTTPS C2 responder match error: %s", resp_err)

            c2_fp = None
            try:
                from .c2_fingerprint import fingerprint_c2_request
                c2_fp = fingerprint_c2_request(method=method, path=path, headers=headers, body=body_bytes)
            except Exception as fp_err:
                logger.debug("HTTPS C2 fingerprint check error: %s", fp_err)

            user_agent_l = headers.get("user-agent", "").lower()
            accept_l = headers.get("accept", "").lower()
            path_l = path.split("?", 1)[0].lower()
            wants_html = method in ("GET", "HEAD") and (
                "text/html" in accept_l
                or path_l.endswith((".html", ".htm", ".php", ".asp", ".aspx"))
                or "mozilla/" in user_agent_l
            )
            is_generic_mock = bool(
                c2_match
                and c2_match[0] == 200
                and c2_match[2].strip().startswith(b'{"status":"ok"')
            )

            status_line = "HTTP/1.1 200 OK\r\n"
            response_label = "200 OK"
            if c2_match and not is_generic_mock:
                status_code, resp_hdrs, resp_body_content, delay_ms = c2_match
                if delay_ms > 0:
                    await asyncio.sleep(delay_ms / 1000.0)
                status_line = f"HTTP/1.1 {status_code} OK\r\n" if status_code == 200 else f"HTTP/1.1 {status_code} Response\r\n"
                response_label = f"{status_code} OK" if status_code == 200 else f"{status_code} Response"
                resp_headers_dict = {str(k).lower(): str(v) for k, v in resp_hdrs.items()}
                resp_headers_dict.setdefault("server", "nginx/1.24.0")
                resp_headers_dict.setdefault("date", time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime()))
                resp_headers_dict["content-length"] = str(len(resp_body_content))
                resp_headers_dict["connection"] = "close"
                response_body_str = resp_body_content.decode("utf-8", errors="replace")
            elif wants_html:
                safe_sni = html.escape(sni)
                safe_path = html.escape(path)
                resp_body_content = (
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    "<title>OpenWare HTTPS MITM Sink</title></head>"
                    "<body style=\"font-family:monospace;background:#0b1322;color:#e2e8f0;padding:24px;\">"
                    "<h1>OpenWare Synthetic HTTPS MITM Sink</h1>"
                    "<p>Status: <strong>200 OK (TLS Decrypted)</strong> &middot; Sink: <code>malvim_https_decrypted</code></p>"
                    f"<p>Issuer: <code>MalVim Root CA</code> &middot; SNI: <code>{safe_sni}</code> &middot; Path: <code>{safe_path}</code></p>"
                    "</body></html>\n"
                ).encode("utf-8")
                response_body_str = resp_body_content.decode("utf-8")
                resp_headers_dict = {
                    "server": "nginx/1.24.0",
                    "date": time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime()),
                    "content-type": "text/html; charset=utf-8",
                    "content-length": str(len(resp_body_content)),
                    "connection": "close",
                }
            else:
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
                status_line
                + "".join(f"{k.title()}: {v}\r\n" for k, v in resp_headers_dict.items())
                + "\r\n"
            ).encode("ascii", errors="replace")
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
                response=f"200 OK ({c2_fp.framework})" if c2_fp else response_label,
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
            is_high_threat = (
                any(a.get("severity") in ("critical", "high") for a in sink_entry.ids_alerts)
                or bool(honeytoken_events)
                or bool(c2_fp)
            )
            severity = "malicious" if is_high_threat else "suspicious"

            tags = ["T1071.001", "tls_decrypted", "https-c2"]
            if c2_fp:
                tags.extend([c2_fp.technique_id, f"c2:{c2_fp.framework.lower().replace(' ', '_')}"])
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

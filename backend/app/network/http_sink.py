"""MalVim Synthetic HTTP / HTTPS Sink.

Asynchronous rootless HTTP/HTTPS listener responding to guest requests with
benign 200 OK payloads, handling dynamic TLS handshakes, and emitting
structured telemetry.
"""

from __future__ import annotations

import asyncio
import html
import logging
import os
import shutil
import ssl
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.network.http_sink")

SUSPICIOUS_PATHS = (
    ".php",
    ".exe",
    ".sh",
    ".bin",
    ".elf",
    "/gate",
    "/c2",
    "/beacon",
    "/connect",
    "/panel",
    "/admin",
    "/login",
    "/api/v1/bot",
)

SUSPICIOUS_AGENTS = (
    "curl",
    "wget",
    "python",
    "powershell",
    "certutil",
    "bitsadmin",
    "winhttp",
    "go-http-client",
)


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> bool:
    """Generate a self-signed RSA key/certificate pair using openssl CLI."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        logger.warning("openssl not found; cannot generate self-signed certificate")
        return False

    cmd = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "365",
        "-subj",
        "/CN=malvim-synthetic-sink/O=MalVim/C=US",
    ]
    try:
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return True
    except Exception as err:
        logger.error("Failed to generate self-signed cert: %s", err)
        return False


def create_sink_ssl_context(cert_dir: Path | None = None) -> ssl.SSLContext | None:
    """Create an SSL context loaded with a synthetic self-signed certificate."""
    target_dir = cert_dir or (Path(tempfile.gettempdir()) / "malvim_certs")
    cert_path = target_dir / "sink_cert.pem"
    key_path = target_dir / "sink_key.pem"

    if not (cert_path.exists() and key_path.exists()):
        if not generate_self_signed_cert(cert_path, key_path):
            return None

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        return ctx
    except Exception as err:
        logger.error("Failed to load SSL context: %s", err)
        return None


class HttpSink:
    """Asynchronous synthetic HTTP / HTTPS listener."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        is_ssl: bool = False,
        ssl_cert_dir: Path | None = None,
        session_id: str = "",
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.is_ssl = is_ssl
        self.ssl_cert_dir = ssl_cert_dir
        self.session_id = session_id
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.start_time = time.time()
        self.captured_events: list[GuestEvent] = []
        self.captured_sinks: list[NetworkSinkEntry] = []
        self._active_writers: set[asyncio.StreamWriter] = set()

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        client_ip, client_port = peer[0], peer[1]
        self._active_writers.add(writer)

        try:
            # Keep connection alive across sequential requests on QEMU SLIRP persistent guestfwd pipes
            while True:
                line_bytes = await reader.readline()
                if not line_bytes:
                    break

                req_line = line_bytes.decode("iso-8859-1").strip()
                if not req_line:
                    continue
                parts = req_line.split(" ", 2)
                method = parts[0].upper() if len(parts) > 0 else "UNKNOWN"
                path = parts[1] if len(parts) > 1 else "/"
                proto = parts[2] if len(parts) > 2 else "HTTP/1.1"

                # Parse headers
                headers: dict[str, str] = {}
                total_header_bytes = len(line_bytes)
                while True:
                    header_line = await reader.readline()
                    total_header_bytes += len(header_line)
                    if not header_line or header_line in (b"\r\n", b"\n"):
                        break
                    decoded_header = header_line.decode("iso-8859-1").strip()
                    if ":" in decoded_header:
                        key, val = decoded_header.split(":", 1)
                        headers[key.strip().lower()] = val.strip()

                # Read body if specified
                content_length = int(headers.get("content-length", 0))
                body_bytes = b""
                if content_length > 0:
                    body_bytes = await reader.readexactly(min(content_length, 65536))

                # Check scriptable C2 responder
                c2_match = None
                proto_name = "https" if self.is_ssl else "http"
                try:
                    from .c2_responder import get_c2_responder
                    c2_match = get_c2_responder(self.session_id).match(
                        protocol=proto_name,
                        method=method,
                        path=path,
                        headers=headers,
                        body=body_bytes,
                        client_ip=client_ip,
                        start_time=self.start_time,
                    )
                except Exception as resp_err:
                    logger.debug("C2 responder match error: %s", resp_err)

                # Check C2 Framework Fingerprints
                c2_fp = None
                try:
                    from .c2_fingerprint import fingerprint_c2_request
                    c2_fp = fingerprint_c2_request(method=method, path=path, headers=headers, body=body_bytes)
                except Exception as fp_err:
                    logger.debug("C2 fingerprint check error: %s", fp_err)

                # Handle CONNECT proxy tunneling or HTTP response
                user_agent_l = headers.get("user-agent", "").lower()
                accept_l = headers.get("accept", "").lower()
                path_l = path.split("?", 1)[0].lower()
                wants_html = (
                    "text/html" in accept_l
                    or path_l.endswith((".html", ".htm", ".php", ".asp", ".aspx"))
                    or "mozilla/" in user_agent_l
                )
                is_generic_mock = bool(
                    c2_match
                    and c2_match[0] == 200
                    and c2_match[2].strip().startswith(b'{"status":"ok","sink":"malvim"')
                )

                resp_headers_dict: dict[str, str] = {}
                if method == "CONNECT":
                    body_content = b""
                    response = b"HTTP/1.1 200 Connection Established\r\n\r\n"
                    writer.write(response)
                    await writer.drain()
                elif c2_match and not (wants_html and is_generic_mock):
                    status_code, resp_hdrs, body_content, delay_ms = c2_match
                    resp_headers_dict = dict(resp_hdrs)
                    if delay_ms > 0:
                        await asyncio.sleep(delay_ms / 1000.0)
                    status_line = f"HTTP/1.1 {status_code} OK\r\n" if status_code == 200 else f"HTTP/1.1 {status_code} Response\r\n"
                    resp_hdrs_str = "".join(f"{k}: {v}\r\n" for k, v in resp_hdrs.items())
                    if "content-length" not in [k.lower() for k in resp_hdrs]:
                        resp_hdrs_str += f"Content-Length: {len(body_content)}\r\n"
                    resp_hdrs_str += "Connection: keep-alive\r\n\r\n"
                    response = (status_line + resp_hdrs_str).encode("ascii", errors="replace") + body_content
                    writer.write(response)
                    await writer.drain()
                else:
                    if wants_html:
                        safe_path = html.escape(path)
                        body_content = (
                            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                            "<title>OpenWare Synthetic HTTP Sink</title></head>"
                            "<body style=\"font-family:monospace;background:#0b1322;color:#e2e8f0;padding:24px;\">"
                            "<h1>OpenWare Synthetic HTTP Sink</h1>"
                            "<p>Status: <strong>ok</strong> (200 OK) · Engine: <code>malvim</code></p>"
                            f"<p>Intercepted URL Path: <code>{safe_path}</code></p>"
                            "</body></html>\n"
                        ).encode("utf-8")
                        content_type = "text/html; charset=utf-8"
                    else:
                        body_content = b'{"status":"ok","sink":"malvim","code":200}\n'
                        content_type = "application/json"

                    resp_headers_dict = {
                        "server": "nginx/1.22.0",
                        "content-type": content_type,
                        "content-length": str(len(body_content)),
                        "connection": "keep-alive",
                    }
                    resp_headers = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Server: {resp_headers_dict['server']}\r\n"
                        f"Content-Type: {resp_headers_dict['content-type']}\r\n"
                        f"Content-Length: {resp_headers_dict['content-length']}\r\n"
                        f"Connection: {resp_headers_dict['connection']}\r\n\r\n"
                    ).encode("ascii")
                    response = resp_headers + body_content
                    writer.write(response)
                    await writer.drain()

                # Inspect request heuristics
                user_agent = headers.get("user-agent", "")
                is_suspicious_agent = any(a in user_agent.lower() for a in SUSPICIOUS_AGENTS)
                is_suspicious_path = any(p in path.lower() for p in SUSPICIOUS_PATHS)

                # Check honeytokens
                honeytoken_events: list[GuestEvent] = []
                try:
                    from .honeytoken_detector import get_honeytoken_detector
                    ht_matches = get_honeytoken_detector().inspect_http(
                        method=method,
                        path=path,
                        headers=headers,
                        body=body_bytes,
                    )
                    rel_sec_calc = round(time.time() - self.start_time, 3)
                    for hm in ht_matches:
                        ht_ev = get_honeytoken_detector().create_event(
                            match=hm,
                            session_id=self.session_id,
                            relative_sec=rel_sec_calc,
                            source="fake_http",
                        )
                        honeytoken_events.append(ht_ev)
                except Exception as err:
                    logger.warning("Error checking honeytokens on HTTP flow: %s", err)

                is_suspicious = is_suspicious_agent or is_suspicious_path or bool(honeytoken_events)
                if c2_fp:
                    severity = "malicious"
                    tags = [c2_fp.technique_id, f"c2:{c2_fp.framework.lower().replace(' ', '_')}"]
                    tags.extend([f"indicator:{ind}" for ind in c2_fp.matched_indicators[:2]])
                elif honeytoken_events:
                    severity = "malicious"
                    tags = ["T1071.001", "infostealer", "honeytoken:tripped", "T1555", "T1048"]
                elif is_suspicious:
                    severity = "suspicious"
                    tags = ["T1071.001", "c2-http"]
                else:
                    severity = "info"
                    tags = ["http-traffic"]

                if c2_match:
                    tags.append("c2-responder:matched")

                rel_sec = round(time.time() - self.start_time, 3)
                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                traffic_type = "https" if self.is_ssl else "http"

                resp_status_text = "200 OK"
                if c2_fp:
                    resp_status_text = f"200 OK ({c2_fp.framework})"
                elif c2_match and c2_match[0] != 200:
                    resp_status_text = f"{c2_match[0]} Custom C2 Response"

                request_body_str = body_bytes.decode("utf-8", errors="replace") if body_bytes else None
                response_body_str = body_content.decode("utf-8", errors="replace") if body_content else None

                sink_entry = NetworkSinkEntry(
                    id=str(uuid.uuid4())[:8],
                    timestamp=now_iso,
                    relative_sec=rel_sec,
                    type=traffic_type,
                    request=f"{method} {path}",
                    response=resp_status_text,
                    bytes=total_header_bytes + len(body_bytes) + len(response),
                    status="sinked",
                    headers=headers,
                    response_headers=resp_headers_dict,
                    request_body=request_body_str,
                    response_body=response_body_str,
                    method=method,
                    path=path,
                )

                target_details = {
                    "method": method,
                    "path": path,
                    "protocol": proto,
                    "user_agent": user_agent,
                    "headers": headers,
                    "body_preview": body_bytes[:100].decode("utf-8", errors="replace"),
                }
                if c2_fp:
                    target_details["c2_fingerprint"] = c2_fp.to_dict()
                if c2_match:
                    target_details["c2_rule_matched"] = {
                        "status_code": c2_match[0],
                        "headers": c2_match[1],
                    }

                guest_event = GuestEvent(
                    session_id=self.session_id,
                    timestamp_ns=time.time_ns(),
                    relative_sec=rel_sec,
                    category="network",
                    action="c2_traffic" if c2_fp else "http_request",
                    actor=ActorInfo(exe="http_client"),
                    target=EventTarget(
                        type="socket",
                        addr=client_ip,
                        port=self.port,
                        protocol="TCP",
                        details=target_details,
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

                if method == "CONNECT":
                    break

        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as err:
            logger.warning("Error handling HTTP client connection from %s: %s", peer, err)
        finally:
            self._active_writers.discard(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> None:
        """Start listening for HTTP/HTTPS connections."""
        ssl_ctx = None
        if self.is_ssl:
            ssl_ctx = create_sink_ssl_context(self.ssl_cert_dir)
            if not ssl_ctx:
                logger.warning("Failed to create SSL context; falling back to unencrypted HTTP")

        self.server = await asyncio.start_server(
            self._handle_connection,
            host=self.host,
            port=self.port,
            ssl=ssl_ctx,
        )
        logger.info(
            "HttpSink listening on %s:%d (ssl=%s)", self.host, self.port, bool(ssl_ctx)
        )

    async def stop(self) -> None:
        """Close active connections and stop listening."""
        for writer in list(self._active_writers):
            try:
                writer.close()
            except Exception:
                pass
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=1.0)
            except Exception:
                pass
            self.server = None
        logger.info("HttpSink stopped.")

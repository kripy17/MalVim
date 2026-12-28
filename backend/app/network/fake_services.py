"""MalVim Fake Services Daemon (Milestone v1.9 / Master Phase 13).

Rootless, asynchronous pure-Python protocol sinks for:
- SMTP (ports 25, 587): Captures stealer emails, exfiltrated credentials, and attachments.
- IRC (port 6667): Botnet handler parsing NICK, USER, JOIN, and PRIVMSG commands.
- FTP (port 21): Captures stealer credentials and STOR uploaded payload files.
- SMB / Raw TCP (port 445): Intercepts NTLMSSP authentication negotiation (T1187).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import re
import struct
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..analysis.email_parser import parse_email_bytes
from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.network.fake_services")


@dataclass
class CapturedCredential:
    """Credential captured by a simulated protocol sink."""

    protocol: str  # SMTP, FTP, SMB, HTTP
    username: str
    password: str
    client_ip: str
    timestamp_iso: str
    target_host: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CapturedFile:
    """File exfiltrated or uploaded through a simulated protocol sink."""

    filename: str
    defanged_name: str
    protocol: str
    size_bytes: int
    md5: str
    sha256: str
    client_ip: str
    timestamp_iso: str
    file_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SmtpSinkServer:
    """Async ESMTP sink capturing outbound emails, credentials, and attachments."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        session_id: str = "",
        artifacts_dir: Path | None = None,
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.artifacts_dir = artifacts_dir or Path(f"/tmp/malvim_artifacts_{session_id or 'default'}")
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.captured_credentials: list[CapturedCredential] = []
        self.captured_files: list[CapturedFile] = []
        self.captured_messages: list[dict[str, Any]] = []

    async def start(self) -> int:
        """Start async SMTP server and return bound listening port."""
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Fake SMTP Sink bound on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        """Close listening socket and stop accepting connections."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_addr = writer.get_extra_info("peername")
        client_ip = client_addr[0] if client_addr else "127.0.0.1"

        try:
            writer.write(b"220 malvim-smtp-sink ESMTP Service Ready\r\n")
            await writer.drain()

            mail_from = ""
            rcpt_to: list[str] = []
            authenticated_user = ""

            while True:
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not line_bytes:
                    break

                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                cmd_upper = line.upper()

                if cmd_upper.startswith("EHLO") or cmd_upper.startswith("HELO"):
                    writer.write(b"250-malvim-smtp-sink Hello\r\n250-AUTH LOGIN PLAIN\r\n250-8BITMIME\r\n250 OK\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("AUTH PLAIN"):
                    parts = line.split(maxsplit=2)
                    raw_auth = ""
                    if len(parts) >= 3:
                        raw_auth = parts[2]
                    else:
                        line_next = await asyncio.wait_for(reader.readline(), timeout=15.0)
                        raw_auth = line_next.decode("utf-8", errors="replace").strip()

                    try:
                        decoded = base64.b64decode(raw_auth).split(b"\x00")
                        # Format is [authzid, authcid, passwd] or [\x00, user, pwd]
                        user = decoded[1].decode("utf-8", errors="replace") if len(decoded) > 1 else ""
                        pwd = decoded[2].decode("utf-8", errors="replace") if len(decoded) > 2 else ""
                        if user or pwd:
                            authenticated_user = user
                            cred = CapturedCredential(
                                protocol="SMTP",
                                username=user,
                                password=pwd,
                                client_ip=client_ip,
                                timestamp_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            )
                            self.captured_credentials.append(cred)
                    except Exception as e:
                        logger.debug("Failed decoding AUTH PLAIN: %s", e)

                    writer.write(b"235 2.7.0 Authentication successful\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("AUTH LOGIN"):
                    writer.write(b"334 VXNlcm5hbWU6\r\n")  # Base64 for 'Username:'
                    await writer.drain()
                    u_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
                    user = base64.b64decode(u_line.strip()).decode("utf-8", errors="replace")

                    writer.write(b"334 UGFzc3dvcmQ6\r\n")  # Base64 for 'Password:'
                    await writer.drain()
                    p_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
                    pwd = base64.b64decode(p_line.strip()).decode("utf-8", errors="replace")

                    authenticated_user = user
                    cred = CapturedCredential(
                        protocol="SMTP",
                        username=user,
                        password=pwd,
                        client_ip=client_ip,
                        timestamp_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    )
                    self.captured_credentials.append(cred)

                    writer.write(b"235 2.7.0 Authentication successful\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("MAIL FROM:"):
                    m = re.search(r"<([^>]+)>", line)
                    mail_from = m.group(1) if m else line.split(":", 1)[1].strip()
                    writer.write(b"250 2.1.0 Sender OK\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("RCPT TO:"):
                    m = re.search(r"<([^>]+)>", line)
                    recipient = m.group(1) if m else line.split(":", 1)[1].strip()
                    rcpt_to.append(recipient)
                    writer.write(b"250 2.1.5 Recipient OK\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("DATA"):
                    writer.write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                    await writer.drain()

                    body_lines: list[bytes] = []
                    while True:
                        b_line = await asyncio.wait_for(reader.readline(), timeout=30.0)
                        if not b_line:
                            break
                        if b_line.strip() == b".":
                            break
                        body_lines.append(b_line)

                    full_mail_bytes = b"".join(body_lines)
                    writer.write(b"250 2.0.0 OK: message queued\r\n")
                    await writer.drain()

                    # Parse captured email with forensic email_parser
                    parsed_email = parse_email_bytes(full_mail_bytes, filename="smtp_exfil.eml")
                    msg_info = {
                        "from": mail_from or parsed_email.from_address,
                        "to": rcpt_to or parsed_email.to_addresses,
                        "subject": parsed_email.subject,
                        "authenticated_user": authenticated_user,
                        "size_bytes": len(full_mail_bytes),
                        "attachment_count": len(parsed_email.attachments),
                        "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    self.captured_messages.append(msg_info)

                    # Save defanged attachments
                    for att in parsed_email.attachments:
                        safe_filename = f"{att.get('defanged_name', 'attachment.malware')}"
                        out_path = self.artifacts_dir / safe_filename
                        # Extract attachment raw bytes if available in raw email
                        payload_data = full_mail_bytes
                        out_path.write_bytes(payload_data[:att.get("size_bytes", 1024)])
                        try:
                            out_path.chmod(0o644)
                        except Exception:
                            pass

                        cap_file = CapturedFile(
                            filename=att.get("filename", "attachment.bin"),
                            defanged_name=safe_filename,
                            protocol="SMTP",
                            size_bytes=att.get("size_bytes", 0),
                            md5=att.get("md5", ""),
                            sha256=att.get("sha256", ""),
                            client_ip=client_ip,
                            timestamp_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            file_path=str(out_path),
                        )
                        self.captured_files.append(cap_file)

                    # Emit telemetry events
                    if self.on_event:
                        event = GuestEvent(
                            session_id=self.session_id,
                            timestamp_ns=time.time_ns(),
                            relative_sec=0.0,
                            category="network",
                            action="smtp_exfiltration",
                            actor=ActorInfo(pid=0, exe="in-guest-agent", cmdline=f"SMTP -> {rcpt_to}"),
                            target=EventTarget(
                                type="socket",
                                addr=f"{client_ip}:{self.port}",
                                protocol="TCP",
                                details=msg_info,
                            ),
                            tags=["T1048.003", "T1071.003", "network:smtp_exfil"],
                            severity="malicious",
                            source="smtp_sink",
                        )
                        sink_entry = NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            type="smtp",
                            request=f"MAIL FROM:{mail_from} -> RCPT TO:{', '.join(rcpt_to)}",
                            response="250 2.0.0 OK",
                            bytes=len(full_mail_bytes),
                            status="sinked",
                        )
                        self.on_event(event, sink_entry)

                elif cmd_upper.startswith("RSET") or cmd_upper.startswith("NOOP"):
                    mail_from = ""
                    rcpt_to = []
                    writer.write(b"250 2.0.0 OK\r\n")
                    await writer.drain()

                elif cmd_upper.startswith("QUIT"):
                    writer.write(b"221 2.0.0 Bye\r\n")
                    await writer.drain()
                    break

                else:
                    writer.write(b"500 5.5.1 Command unrecognized\r\n")
                    await writer.drain()

        except Exception as exc:
            logger.debug("SMTP client interaction ended: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class IrcSinkServer:
    """Async IRC sink capturing botnet commands, DDoS tasking, and channel coordination."""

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
        self.captured_messages: list[dict[str, Any]] = []

    async def start(self) -> int:
        """Start async IRC server and return bound listening port."""
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Fake IRC Sink bound on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_addr = writer.get_extra_info("peername")
        client_ip = client_addr[0] if client_addr else "127.0.0.1"
        nick = "unknown_bot"

        try:
            while True:
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not line_bytes:
                    break

                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                parts = line.split()
                cmd = parts[0].upper() if parts else ""

                if cmd == "NICK" and len(parts) > 1:
                    nick = parts[1]

                elif cmd == "USER":
                    # Respond with standard RFC 2812 welcome burst
                    welcome = (
                        f":malvim.irc 001 {nick} :Welcome to the MalVim Botnet Sink {nick}\r\n"
                        f":malvim.irc 002 {nick} :Your host is malvim.irc, running version 1.0\r\n"
                        f":malvim.irc 004 {nick} malvim.irc 1.0 o o\r\n"
                        f":malvim.irc 376 {nick} :End of /MOTD command.\r\n"
                    )
                    writer.write(welcome.encode("utf-8"))
                    await writer.drain()

                elif cmd == "JOIN" and len(parts) > 1:
                    channel = parts[1]
                    join_resp = (
                        f":{nick}!bot@192.168.100.2 JOIN :{channel}\r\n"
                        f":malvim.irc 332 {nick} {channel} :MalVim Simulated C2 Channel\r\n"
                        f":malvim.irc 353 {nick} = {channel} :{nick} @C2_Master\r\n"
                        f":malvim.irc 366 {nick} {channel} :End of /NAMES list.\r\n"
                    )
                    writer.write(join_resp.encode("utf-8"))
                    await writer.drain()

                elif cmd == "PRIVMSG" and len(parts) > 2:
                    target = parts[1]
                    msg_body = line.split(":", 1)[1] if ":" in line else " ".join(parts[2:])
                    record = {
                        "command": "PRIVMSG",
                        "nick": nick,
                        "target": target,
                        "message": msg_body,
                        "client_ip": client_ip,
                        "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    self.captured_messages.append(record)

                    if self.on_event:
                        event = GuestEvent(
                            session_id=self.session_id,
                            timestamp_ns=time.time_ns(),
                            relative_sec=0.0,
                            category="network",
                            action="irc_botnet_command",
                            actor=ActorInfo(pid=0, exe="irc_bot", cmdline=f"PRIVMSG {target} :{msg_body[:100]}"),
                            target=EventTarget(
                                type="socket",
                                addr=f"{client_ip}:{self.port}",
                                protocol="TCP",
                                details=record,
                            ),
                            tags=["T1071.001", "T1059", "network:irc_c2"],
                            severity="malicious",
                            source="irc_sink",
                        )
                        sink_entry = NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            type="irc",
                            request=f"PRIVMSG {target} :{msg_body}",
                            response="ACK",
                            bytes=len(line),
                            status="sinked",
                        )
                        self.on_event(event, sink_entry)

                elif cmd == "PING":
                    token = parts[1] if len(parts) > 1 else "malvim.irc"
                    pong = f":malvim.irc PONG malvim.irc :{token}\r\n"
                    writer.write(pong.encode("utf-8"))
                    await writer.drain()

                elif cmd == "QUIT":
                    break

        except Exception as exc:
            logger.debug("IRC client interaction ended: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class FtpSinkServer:
    """Async FTP sink capturing stealer credentials and uploaded STOR files."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        session_id: str = "",
        artifacts_dir: Path | None = None,
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.artifacts_dir = artifacts_dir or Path(f"/tmp/malvim_artifacts_{session_id or 'default'}")
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.captured_credentials: list[CapturedCredential] = []
        self.captured_files: list[CapturedFile] = []

    async def start(self) -> int:
        """Start async FTP server and return bound listening port."""
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Fake FTP Sink bound on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_addr = writer.get_extra_info("peername")
        client_ip = client_addr[0] if client_addr else "127.0.0.1"

        pasv_server: asyncio.Server | None = None
        pasv_port = 0
        username = ""

        try:
            writer.write(b"220 MalVim Synthetic FTP Sink Service Ready\r\n")
            await writer.drain()

            while True:
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not line_bytes:
                    break

                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                parts = line.split(maxsplit=1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""

                if cmd == "USER":
                    username = arg
                    writer.write(b"331 User name okay, need password.\r\n")
                    await writer.drain()

                elif cmd == "PASS":
                    password = arg
                    cred = CapturedCredential(
                        protocol="FTP",
                        username=username,
                        password=password,
                        client_ip=client_ip,
                        timestamp_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    )
                    self.captured_credentials.append(cred)
                    writer.write(b"230 User logged in, proceed.\r\n")
                    await writer.drain()

                    if self.on_event:
                        event = GuestEvent(
                            session_id=self.session_id,
                            timestamp_ns=time.time_ns(),
                            relative_sec=0.0,
                            category="network",
                            action="ftp_credential_exfil",
                            actor=ActorInfo(pid=0, exe="ftp_stealer", cmdline=f"FTP USER {username}"),
                            target=EventTarget(
                                type="socket",
                                addr=f"{client_ip}:{self.port}",
                                protocol="TCP",
                                details=cred.to_dict(),
                            ),
                            tags=["T1552", "network:ftp_cred"],
                            severity="malicious",
                            source="ftp_sink",
                        )
                        sink_entry = NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            type="ftp",
                            request=f"USER {username} / PASS ***",
                            response="230 User logged in",
                            bytes=len(line),
                            status="sinked",
                        )
                        self.on_event(event, sink_entry)

                elif cmd == "SYST":
                    writer.write(b"215 UNIX Type: L8\r\n")
                    await writer.drain()

                elif cmd == "PWD":
                    writer.write(b'257 "/" is current directory.\r\n')
                    await writer.drain()

                elif cmd == "TYPE":
                    writer.write(b"200 Type set to I.\r\n")
                    await writer.drain()

                elif cmd == "PASV":
                    if pasv_server:
                        pasv_server.close()
                    pasv_server = await asyncio.start_server(lambda r, w: None, self.host, 0)
                    pasv_port = pasv_server.sockets[0].getsockname()[1]
                    p1 = pasv_port // 256
                    p2 = pasv_port % 256
                    pasv_resp = f"227 Entering Passive Mode (127,0,0,1,{p1},{p2}).\r\n"
                    writer.write(pasv_resp.encode("utf-8"))
                    await writer.drain()

                elif cmd == "STOR":
                    filename = os.path.basename(arg) or "uploaded_payload.bin"
                    writer.write(b"150 Opening BINARY mode data connection for file transfer.\r\n")
                    await writer.drain()

                    uploaded_data = bytearray()
                    if pasv_server:
                        try:
                            # Accept data connection on pasv socket
                            data_reader, data_writer = await asyncio.wait_for(
                                self._accept_pasv_connection(pasv_server), timeout=10.0
                            )
                            while True:
                                chunk = await data_reader.read(65536)
                                if not chunk:
                                    break
                                uploaded_data.extend(chunk)
                            data_writer.close()
                            await data_writer.wait_closed()
                        except Exception as e:
                            logger.debug("Error during FTP STOR data transfer: %s", e)
                        finally:
                            pasv_server.close()
                            pasv_server = None

                    defanged_name = f"{filename}.malware"
                    out_path = self.artifacts_dir / defanged_name
                    out_path.write_bytes(bytes(uploaded_data))
                    try:
                        out_path.chmod(0o644)
                    except Exception:
                        pass

                    cap_file = CapturedFile(
                        filename=filename,
                        defanged_name=defanged_name,
                        protocol="FTP",
                        size_bytes=len(uploaded_data),
                        md5=hashlib.md5(uploaded_data, usedforsecurity=False).hexdigest(),
                        sha256=hashlib.sha256(uploaded_data).hexdigest(),
                        client_ip=client_ip,
                        timestamp_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        file_path=str(out_path),
                    )
                    self.captured_files.append(cap_file)

                    writer.write(b"226 Transfer complete.\r\n")
                    await writer.drain()

                    if self.on_event:
                        event = GuestEvent(
                            session_id=self.session_id,
                            timestamp_ns=time.time_ns(),
                            relative_sec=0.0,
                            category="network",
                            action="ftp_file_upload",
                            actor=ActorInfo(pid=0, exe="ftp_client", cmdline=f"STOR {filename}"),
                            target=EventTarget(
                                type="file",
                                path=str(out_path),
                                details=cap_file.to_dict(),
                            ),
                            tags=["T1048.003", "network:ftp_upload"],
                            severity="malicious",
                            source="ftp_sink",
                        )
                        sink_entry = NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            type="ftp",
                            request=f"STOR {filename}",
                            response="226 Transfer complete",
                            bytes=len(uploaded_data),
                            status="sinked",
                        )
                        self.on_event(event, sink_entry)

                elif cmd == "RETR":
                    writer.write(b"150 Opening data connection.\r\n")
                    await writer.drain()
                    if pasv_server:
                        try:
                            _, data_writer = await self._accept_pasv_connection(pasv_server)
                            data_writer.write(b"Benign test download from MalVim FTP Sink\r\n")
                            await data_writer.drain()
                            data_writer.close()
                            await data_writer.wait_closed()
                        except Exception:
                            pass
                        finally:
                            pasv_server.close()
                            pasv_server = None
                    writer.write(b"226 Transfer complete.\r\n")
                    await writer.drain()

                elif cmd == "QUIT":
                    writer.write(b"221 Goodbye.\r\n")
                    await writer.drain()
                    break

                else:
                    writer.write(b"502 Command not implemented.\r\n")
                    await writer.drain()

        except Exception as exc:
            logger.debug("FTP client interaction ended: %s", exc)
        finally:
            if pasv_server:
                pasv_server.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _accept_pasv_connection(
        self, server: asyncio.Server
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        fut: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
            asyncio.get_running_loop().create_future()
        )

        def cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            if not fut.done():
                fut.set_result((reader, writer))

        server.close()
        # Re-listen on same socket with callback
        # In asyncio, we can capture the first connection via a waiter queue
        sock = server.sockets[0]
        port = sock.getsockname()[1]
        new_server = await asyncio.start_server(cb, self.host, port)
        try:
            return await fut
        finally:
            new_server.close()


class SmbSinkServer:
    """Async SMB / Raw TCP listener intercepting NTLMSSP authentication negotiation (T1187)."""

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
        self.captured_ntlm: list[dict[str, Any]] = []

    async def start(self) -> int:
        """Start async SMB server and return bound listening port."""
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Fake SMB Sink bound on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_addr = writer.get_extra_info("peername")
        client_ip = client_addr[0] if client_addr else "127.0.0.1"

        try:
            while True:
                # Read NetBIOS Session Service Header (4 bytes)
                hdr = await asyncio.wait_for(reader.read(4), timeout=15.0)
                if not hdr or len(hdr) < 4:
                    break

                length = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
                if length == 0 or length > 65536:
                    break

                payload = await asyncio.wait_for(reader.read(length), timeout=15.0)
                if not payload:
                    break

                # 1. Inspect for NTLMSSP Negotiation or Authentication
                if b"NTLMSSP\x00" in payload:
                    ntlm_idx = payload.find(b"NTLMSSP\x00")
                    ntlm_blob = payload[ntlm_idx:]
                    msg_type = struct.unpack_from("<I", ntlm_blob, 8)[0] if len(ntlm_blob) >= 12 else 0

                    record = {
                        "client_ip": client_ip,
                        "ntlm_msg_type": msg_type,
                        "raw_hex": ntlm_blob[:64].hex(),
                        "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    self.captured_ntlm.append(record)

                    if self.on_event:
                        event = GuestEvent(
                            session_id=self.session_id,
                            timestamp_ns=time.time_ns(),
                            relative_sec=0.0,
                            category="network",
                            action="smb_ntlm_capture",
                            actor=ActorInfo(pid=0, exe="system_smb", cmdline="NTLMSSP Auth Request"),
                            target=EventTarget(
                                type="socket",
                                addr=f"{client_ip}:{self.port}",
                                protocol="TCP",
                                details=record,
                            ),
                            tags=["T1187", "network:smb_forced_auth"],
                            severity="suspicious",
                            source="smb_sink",
                        )
                        sink_entry = NetworkSinkEntry(
                            id=str(uuid.uuid4())[:8],
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            type="smb",
                            request=f"SMB NTLMSSP MsgType={msg_type}",
                            response="STATUS_SUCCESS",
                            bytes=len(payload),
                            status="sinked",
                        )
                        self.on_event(event, sink_entry)

                # 2. Check SMB2 Header (\xfeSMB) Negotiate Protocol
                if payload.startswith(b"\xfeSMB"):
                    # Synthesize minimal SMB2 Negotiate Response
                    # Header (64 bytes) + Negotiate Response body
                    smb2_resp_hdr = bytearray(64)
                    smb2_resp_hdr[0:4] = b"\xfeSMB"
                    struct.pack_into("<H", smb2_resp_hdr, 4, 64)  # StructureSize
                    struct.pack_into("<I", smb2_resp_hdr, 8, 0)   # Status STATUS_SUCCESS
                    struct.pack_into("<H", smb2_resp_hdr, 12, 0)  # Command Negotiate
                    struct.pack_into("<I", smb2_resp_hdr, 16, 1)  # Flags: Server to Client (1)

                    # Body: StructureSize (65 bytes), SecurityMode (1), DialectRevision (0x0202)
                    smb2_body = bytearray(65)
                    struct.pack_into("<H", smb2_body, 0, 65)
                    struct.pack_into("<H", smb2_body, 2, 1)      # Signing enabled
                    struct.pack_into("<H", smb2_body, 4, 0x0202)  # SMB 2.0.2

                    resp_pkt = bytes(smb2_resp_hdr + smb2_body)
                    netbios_hdr = struct.pack(">I", len(resp_pkt))
                    writer.write(netbios_hdr + resp_pkt)
                    await writer.drain()
                else:
                    # Generic ACK or close
                    break

        except Exception as exc:
            logger.debug("SMB client interaction ended: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class RawC2SinkServer:
    """Catch-all async TCP sink capturing raw non-HTTP/SMTP/IRC/FTP/SMB C2 traffic & reverse shells."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        session_id: str = "",
        artifacts_dir: Path | None = None,
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.artifacts_dir = artifacts_dir or Path(f"/tmp/malvim_artifacts_{session_id or 'default'}")
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.captured_connections: list[dict[str, Any]] = []
        self._active_writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> int:
        """Start catch-all TCP C2 listener and return bound host loopback port."""
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.port = self.server.sockets[0].getsockname()[1]
        logger.info("Raw C2 Catch-All Sink bound on %s:%d", self.host, self.port)
        return self.port

    async def stop(self) -> None:
        """Close listening socket and any active client writers cleanly."""
        for writer in list(self._active_writers):
            try:
                writer.close()
            except Exception:
                pass
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=2.0)
            except Exception:
                pass
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_addr = writer.get_extra_info("peername")
        client_ip = client_addr[0] if client_addr else "127.0.0.1"
        self._active_writers.add(writer)
        logger.info("RawC2SinkServer accepted client=%s port=%d", client_ip, self.port)

        try:
            # Keep the stream open across QEMU SLIRP's persistent guestfwd pre-connect
            # so boot-time setup emits no spurious 0B events and real C2 bursts trigger immediately.
            while True:
                raw_bytes = await reader.read(8192)
                if not raw_bytes:
                    break

                ascii_preview = "".join(
                    chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "."
                    for b in raw_bytes[:512]
                ).strip()
                hex_preview = raw_bytes[:128].hex()
                logger.info(
                    "RawC2SinkServer captured %dB from client=%s port=%d preview=%r",
                    len(raw_bytes),
                    client_ip,
                    self.port,
                    raw_bytes[:64],
                )

                record = {
                    "client_ip": client_ip,
                    "port": self.port,
                    "size_bytes": len(raw_bytes),
                    "ascii_preview": ascii_preview,
                    "hex_preview": hex_preview,
                    "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
                self.captured_connections.append(record)

                if self.on_event:
                    event = GuestEvent(
                        session_id=self.session_id or "default",
                        timestamp_ns=time.time_ns(),
                        category="network",
                        action="connect",
                        actor=ActorInfo(pid=0, exe=f"raw_c2:{client_ip}"),
                        target=EventTarget(
                            type="network",
                            path=f"tcp://{client_ip}:{self.port}",
                            addr=f"{client_ip}:{self.port}",
                            port=self.port,
                            protocol="tcp",
                            details=record,
                        ),
                        tags=["network:c2_raw", "C2", "T1071.001"],
                        severity="malicious",
                        source="raw_c2_sink",
                    )
                    sink_entry = NetworkSinkEntry(
                        id=f"rawc2_{str(uuid.uuid4())[:8]}",
                        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        type="raw_tcp",
                        method="TCP",
                        path="192.168.100.2:4444",
                        request=ascii_preview or f"RAW_TCP_DATA ({len(raw_bytes)}B)",
                        request_body=ascii_preview,
                        response="ACK|OK",
                        response_body="ACK|OK",
                        bytes=len(raw_bytes),
                        status="intercepted",
                        threat_score=85,
                        ioc_type="raw_c2_tcp",
                        process_name="guest_c2",
                    )
                    self.on_event(event, sink_entry)

                writer.write(b"ACK|OK\n")
                await writer.drain()
        except Exception as exc:
            logger.warning("Raw C2 sink client error: %s", exc)
        finally:
            self._active_writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class FakeServicesManager:
    """Orchestrates ephemeral pure-Python protocol sinks for a sandbox detonation session."""

    def __init__(
        self,
        session_id: str,
        artifacts_dir: Path | None = None,
        on_event: Callable[[GuestEvent, NetworkSinkEntry], None] | None = None,
        smtp_port: int = 0,
        irc_port: int = 0,
        ftp_port: int = 0,
        smb_port: int = 0,
        raw_c2_port: int = 0,
    ) -> None:
        self.session_id = session_id
        self.artifacts_dir = artifacts_dir or Path(f"/tmp/malvim_artifacts_{session_id}")
        self.on_event = on_event

        self.smtp_sink: SmtpSinkServer | None = None
        self.irc_sink: IrcSinkServer | None = None
        self.ftp_sink: FtpSinkServer | None = None
        self.smb_sink: SmbSinkServer | None = None
        self.raw_c2_sink: RawC2SinkServer | None = None

        self.smtp_port = smtp_port
        self.irc_port = irc_port
        self.ftp_port = ftp_port
        self.smb_port = smb_port
        self.raw_c2_port = raw_c2_port

    async def start_all(self, host: str = "127.0.0.1") -> dict[str, int]:
        """Start all simulated protocol listeners and return their allocated ports."""
        self.smtp_sink = SmtpSinkServer(
            host=host,
            port=self.smtp_port,
            session_id=self.session_id,
            artifacts_dir=self.artifacts_dir,
            on_event=self.on_event,
        )
        self.smtp_port = await self.smtp_sink.start()

        self.irc_sink = IrcSinkServer(
            host=host,
            port=self.irc_port,
            session_id=self.session_id,
            on_event=self.on_event,
        )
        self.irc_port = await self.irc_sink.start()

        self.ftp_sink = FtpSinkServer(
            host=host,
            port=self.ftp_port,
            session_id=self.session_id,
            artifacts_dir=self.artifacts_dir,
            on_event=self.on_event,
        )
        self.ftp_port = await self.ftp_sink.start()

        self.smb_sink = SmbSinkServer(
            host=host,
            port=self.smb_port,
            session_id=self.session_id,
            on_event=self.on_event,
        )
        self.smb_port = await self.smb_sink.start()

        self.raw_c2_sink = RawC2SinkServer(
            host=host,
            port=self.raw_c2_port,
            session_id=self.session_id,
            artifacts_dir=self.artifacts_dir,
            on_event=self.on_event,
        )
        self.raw_c2_port = await self.raw_c2_sink.start()

        return {
            "smtp": self.smtp_port,
            "irc": self.irc_port,
            "ftp": self.ftp_port,
            "smb": self.smb_port,
            "raw_c2": self.raw_c2_port,
        }

    async def stop_all(self) -> None:
        """Stop all simulated protocol listeners."""
        tasks = []
        if self.smtp_sink:
            tasks.append(self.smtp_sink.stop())
        if self.irc_sink:
            tasks.append(self.irc_sink.stop())
        if self.ftp_sink:
            tasks.append(self.ftp_sink.stop())
        if self.smb_sink:
            tasks.append(self.smb_sink.stop())
        if self.raw_c2_sink:
            tasks.append(self.raw_c2_sink.stop())

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def get_summary(self) -> dict[str, Any]:
        """Return consolidated statistics of captured telemetry."""
        return {
            "smtp_messages": len(self.smtp_sink.captured_messages) if self.smtp_sink else 0,
            "irc_messages": len(self.irc_sink.captured_messages) if self.irc_sink else 0,
            "raw_c2_connections": len(self.raw_c2_sink.captured_connections) if self.raw_c2_sink else 0,
            "captured_credentials": (
                (self.smtp_sink.captured_credentials if self.smtp_sink else [])
                + (self.ftp_sink.captured_credentials if self.ftp_sink else [])
            ),
            "captured_files": (
                (self.smtp_sink.captured_files if self.smtp_sink else [])
                + (self.ftp_sink.captured_files if self.ftp_sink else [])
            ),
            "captured_ntlm": self.smb_sink.captured_ntlm if self.smb_sink else [],
            "ports": {
                "smtp": self.smtp_port,
                "irc": self.irc_port,
                "ftp": self.ftp_port,
                "smb": self.smb_port,
                "raw_c2": self.raw_c2_port,
            },
        }

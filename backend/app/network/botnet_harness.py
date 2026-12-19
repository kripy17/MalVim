"""OpenWare IoT Botnet Simulation & Honeypot Harness.

Provides dedicated simulated honeypot sinks and protocol state machines for IoT botnets:
1. Telnet Brute-Force Trap (Ports 23/2323) with Mirai top 25 default credential dictionary.
2. Stage-2 downloader interception (wget, tftp, curl, chmod) and payload URL carving.
3. Mirai CNC binary protocol check-in and attack tasking decoder (UDP/SYN/ACK/HTTP floods).
4. Gafgyt / Bashlite IRC command-and-control listener.
5. Mozi P2P DHT protocol sink.
"""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import struct
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("malvim.network.botnet_harness")

# Top 25 authoritative Mirai / Gafgyt default embedded credentials
MIRAI_DEFAULT_CREDENTIALS: list[tuple[str, str]] = [
    ("root", "xc3511"),
    ("admin", "admin"),
    ("root", "vizxv"),
    ("root", "root"),
    ("default", "oxhlwSG8"),
    ("support", "support"),
    ("user", "user"),
    ("admin", "1234"),
    ("mother", "fucker"),
    ("root", "123456"),
    ("guest", "guest"),
    ("root", "pass"),
    ("admin", "password"),
    ("root", "1111"),
    ("root", "admin"),
    ("root", "666666"),
    ("root", "password"),
    ("root", "1234"),
    ("root", "klv123"),
    ("root", "service"),
    ("service", "service"),
    ("supervisor", "supervisor"),
    ("telnet", "telnet"),
    ("tech", "tech"),
    ("guest", "12345"),
]

KNOWN_MIRAI_CREDS_SET = {(u.lower(), p.lower()) for u, p in MIRAI_DEFAULT_CREDENTIALS}


@dataclass
class TelnetLoginAttempt:
    """An intercepted Telnet brute-force login attempt."""

    timestamp: float
    source_ip: str
    source_port: int
    username: str
    password: str
    is_known_mirai_cred: bool
    stage2_commands: list[str] = field(default_factory=list)

    @property
    def client_ip(self) -> str:
        return self.source_ip

    @property
    def client_port(self) -> int:
        return self.source_port

    @property
    def password_masked(self) -> str:
        if len(self.password) <= 3:
            return "***"
        return self.password[:3] + "***"

    @property
    def login_success(self) -> bool:
        return True

    @property
    def commands(self) -> list[str]:
        return self.stage2_commands

    @property
    def stage2_urls(self) -> list[str]:
        urls: list[str] = []
        for cmd in self.stage2_commands:
            urls.extend(re.findall(r"(?:https?|ftp|tftp)://[^\s\"';|&]+", cmd))
            # TFTP CLI format: tftp -g -r <remote> <host>
            tftp_match = re.search(r"tftp\b.*?-[a-zA-Z]*r\s+([^\s;]+)\s+([0-9a-zA-Z\.\-]+)", cmd)
            if tftp_match:
                r_file, r_host = tftp_match.group(1), tftp_match.group(2)
                urls.append(f"tftp://{r_host}/{r_file}")
        return urls

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["client_ip"] = self.client_ip
        d["client_port"] = self.client_port
        d["password_masked"] = self.password_masked
        d["login_success"] = self.login_success
        d["commands"] = self.commands
        d["stage2_urls"] = self.stage2_urls
        return d


@dataclass
class MiraiAttackTask:
    """A decoded Mirai command-and-control distributed DDoS attack directive."""

    timestamp: float
    attack_type_id: int
    attack_name: str  # "UDP_FLOOD", "SYN_FLOOD", "ACK_FLOOD", "HTTP_FLOOD", "VSE_FLOOD", "GRE_FLOOD"
    target_ip: str
    target_port: int
    duration_sec: int
    flags: dict[str, Any] = field(default_factory=dict)

    @property
    def attack_type(self) -> str:
        return self.attack_name.lower()

    @property
    def extra_flags(self) -> dict[str, Any]:
        return self.flags

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["attack_type"] = self.attack_type
        d["extra_flags"] = self.extra_flags
        return d


@dataclass
class BotnetTelemetryReport:
    """Consolidated telemetry and IOC extraction from IoT botnet traps."""

    session_id: str
    botnet_family: str  # "Mirai", "Gafgyt", "Mozi", "Generic IoT Botnet"
    telnet_attempts: list[TelnetLoginAttempt] = field(default_factory=list)
    mirai_tasks: list[MiraiAttackTask] = field(default_factory=list)
    stage2_urls: list[str] = field(default_factory=list)
    captured_passwords: list[str] = field(default_factory=list)
    attack_targets: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    irc_commands: list[dict[str, Any]] = field(default_factory=list)
    dht_pings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_logins(self) -> int:
        return len(self.telnet_attempts)

    @property
    def total_attacks(self) -> int:
        return len(self.mirai_tasks)

    @property
    def stage2_downloads(self) -> list[str]:
        return self.stage2_urls

    @property
    def mirai_attacks(self) -> list[MiraiAttackTask]:
        return self.mirai_tasks

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "botnet_family": self.botnet_family,
            "telnet_attempts": [t.to_dict() for t in self.telnet_attempts],
            "mirai_tasks": [m.to_dict() for m in self.mirai_tasks],
            "mirai_attacks": [m.to_dict() for m in self.mirai_tasks],
            "stage2_urls": self.stage2_urls,
            "stage2_downloads": self.stage2_urls,
            "captured_passwords": self.captured_passwords,
            "attack_targets": self.attack_targets,
            "summary": self.summary,
            "irc_commands": self.irc_commands,
            "dht_pings": self.dht_pings,
            "total_logins": self.total_logins,
            "total_attacks": self.total_attacks,
        }


class TelnetTrapServer:
    """Simulated BusyBox Telnet honeypot capturing brute-force logins and stage-2 downloaders."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 0,
        session_id: str = "iot_session",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.login_attempts: list[TelnetLoginAttempt] = []
        self.stage2_urls: list[str] = []

    @property
    def attempts(self) -> list[TelnetLoginAttempt]:
        return self.login_attempts

    async def start(self) -> int:
        """Start async Telnet listener on host and port."""
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self.server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]
        logger.info("TelnetTrapServer listening on %s:%d (session %s)", self.host, self.port, self.session_id)
        return self.port

    async def stop(self) -> None:
        """Stop Telnet listener cleanly."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        source_ip, source_port = peer[0], peer[1]

        try:
            # 1. Send BusyBox telnet banner & login prompt
            banner = b"\r\nBusyBox v1.20.2 (2014-04-12 11:23:45 UTC) built-in shell (ash)\r\nEnter 'help' for a list of built-in commands.\r\n\r\n(none) login: "
            writer.write(banner)
            await writer.drain()

            # Read username
            raw_user = await asyncio.wait_for(reader.readline(), timeout=5.0)
            username = raw_user.decode("utf-8", errors="replace").strip()

            # Send password prompt
            writer.write(b"Password: ")
            await writer.drain()

            # Read password
            raw_pass = await asyncio.wait_for(reader.readline(), timeout=5.0)
            password = raw_pass.decode("utf-8", errors="replace").strip()

            is_known = (username.lower(), password.lower()) in KNOWN_MIRAI_CREDS_SET
            attempt = TelnetLoginAttempt(
                timestamp=time.time(),
                source_ip=source_ip,
                source_port=source_port,
                username=username,
                password=password,
                is_known_mirai_cred=is_known,
                stage2_commands=[],
            )
            self.login_attempts.append(attempt)

            logger.info("Telnet brute-force intercepted: %s:%s (Mirai known: %s)", username, password, is_known)
            if self.on_event:
                self.on_event({
                    "category": "botnet",
                    "action": "telnet_login",
                    "username": username,
                    "password": password,
                    "is_known_mirai": is_known,
                })

            # Send fake root shell prompt
            writer.write(b"\r\nroot@(none):~# ")
            await writer.drain()

            # Read downstream dropper commands (timeout 5s)
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line:
                    break
                cmd_str = line.decode("utf-8", errors="replace").strip()
                if not cmd_str:
                    continue

                attempt.stage2_commands.append(cmd_str)

                # Extract URLs from command (e.g., wget http://.../bins.sh)
                for url in re.findall(r"(?:https?|ftp|tftp)://[^\s\"';|&]+", cmd_str):
                    if url not in self.stage2_urls:
                        self.stage2_urls.append(url)
                        logger.info("Carved IoT Stage-2 downloader URL: %s", url)
                        if self.on_event:
                            self.on_event({
                                "category": "botnet",
                                "action": "telnet_stage2_url",
                                "url": url,
                                "command": cmd_str,
                                "username": username,
                            })

                # Simulated response
                if "wget" in cmd_str or "curl" in cmd_str:
                    writer.write(b"Connecting to download host... 100% |*******************************| done\r\nroot@(none):~# ")
                else:
                    writer.write(b"\r\nroot@(none):~# ")
                await writer.drain()

        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            logger.debug("Telnet client handler exception: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


MIRAI_ATTACK_TYPES: dict[int, str] = {
    0: "UDP_FLOOD",
    1: "SYN_FLOOD",
    2: "ACK_FLOOD",
    3: "HTTP_FLOOD",
    4: "VSE_FLOOD",
    5: "GRE_FLOOD",
    6: "DNS_WATER_TORTURE",
}


def decode_mirai_attack_packet(data: bytes) -> MiraiAttackTask | None:
    """Decode binary Mirai attack directive packet into structured MiraiAttackTask."""
    if len(data) < 11:
        return None

    try:
        # Byte 0-1: Duration (seconds)
        duration = struct.unpack(">H", data[0:2])[0]
        # Byte 2: Attack Type
        attack_id = data[2]
        attack_name = MIRAI_ATTACK_TYPES.get(attack_id, f"ATTACK_TYPE_{attack_id}")
        # Byte 3: Number of targets
        target_count = data[3]
        if target_count < 1:
            return None

        # Byte 4-7: Target IPv4
        target_ip = socket.inet_ntoa(data[4:8])
        # Byte 8: Netmask
        netmask = data[8]
        # Byte 9-10: Target Port
        target_port = struct.unpack(">H", data[9:11])[0]

        flags: dict[str, Any] = {"netmask": netmask}
        # Parse optional flags if payload has extra options
        if len(data) > 11:
            flags["extra_flags_length"] = len(data) - 11

        return MiraiAttackTask(
            timestamp=time.time(),
            attack_type_id=attack_id,
            attack_name=attack_name,
            target_ip=target_ip,
            target_port=target_port,
            duration_sec=duration,
            flags=flags,
        )
    except Exception as exc:
        logger.debug("Failed decoding Mirai attack packet: %s", exc)
        return None


def encode_mirai_attack_packet(
    duration_sec: int = 300,
    attack_type_id: int = 0,
    target_ip: str = "198.51.100.44",
    target_port: int = 53,
    netmask: int = 32,
) -> bytes:
    """Build a standard binary Mirai attack directive packet for testing."""
    ip_bytes = socket.inet_aton(target_ip)
    buf = struct.pack(
        ">HBB4sBH",
        duration_sec,
        attack_type_id,
        1,  # 1 target
        ip_bytes,
        netmask,
        target_port,
    )
    return buf


class MiraiCncServer:
    """Simulated Mirai Command & Control server handling check-ins and attack tasks."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 0,
        session_id: str = "iot_session",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.attack_tasks: list[MiraiAttackTask] = []
        self.bot_checkins: list[dict[str, Any]] = []

    @property
    def attacks(self) -> list[MiraiAttackTask]:
        return self.attack_tasks

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self.server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]
        logger.info("MiraiCncServer listening on %s:%d (session %s)", self.host, self.port, self.session_id)
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        source_ip, source_port = peer[0], peer[1]

        try:
            # Read Mirai challenge / handshake (usually 4 bytes \x00\x00\x00\x01 or architecture tag)
            handshake = await asyncio.wait_for(reader.read(4), timeout=5.0)
            if handshake:
                checkin = {
                    "timestamp": time.time(),
                    "source_ip": source_ip,
                    "source_port": source_port,
                    "handshake_hex": handshake.hex(),
                }
                self.bot_checkins.append(checkin)
                logger.info("Mirai bot check-in received from %s:%d: %s", source_ip, source_port, handshake.hex())
                if self.on_event:
                    self.on_event({
                        "category": "botnet",
                        "action": "mirai_checkin",
                        "handshake_hex": handshake.hex(),
                        "source_ip": source_ip,
                        "source_port": source_port,
                    })

                # Acknowledge check-in
                writer.write(b"\x00")
                await writer.drain()

            # Read any attack task or test commands sent by client/operator
            raw_cmd = await asyncio.wait_for(reader.read(256), timeout=5.0)
            if raw_cmd:
                task = decode_mirai_attack_packet(raw_cmd)
                if task:
                    self.attack_tasks.append(task)
                    logger.info("Decoded Mirai attack task: %s -> %s:%d", task.attack_name, task.target_ip, task.target_port)
                    if self.on_event:
                        self.on_event({
                            "category": "botnet",
                            "action": "mirai_attack_task",
                            "attack": task.attack_name,
                            "target": f"{task.target_ip}:{task.target_port}",
                            "duration": task.duration_sec,
                        })

        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            logger.debug("Mirai CNC client handler error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class GafgytIrcServer:
    """Simulated Gafgyt / Bashlite IRC server capturing flood commands."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 0,
        session_id: str = "iot_session",
    ) -> None:
        self.host = host
        self.port = port
        self.session_id = session_id
        self.server: asyncio.Server | None = None
        self.commands: list[str] = []

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self.server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # Gafgyt IRC handshake
            writer.write(b":irc.honeypot.net 001 bot :Welcome to Gafgyt C2\r\n")
            await writer.drain()

            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line:
                    break
                cmd = line.decode("utf-8", errors="replace").strip()
                self.commands.append(cmd)
                if cmd.startswith("PING"):
                    writer.write(b":irc.honeypot.net PONG :irc.honeypot.net\r\n")
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()


class MoziDhtServer:
    """Simulated Mozi P2P DHT node listener capturing decentralized peer discovery."""

    def __init__(self, host: str = "0.0.0.0", port: int = 0) -> None:
        self.host = host
        self.port = port
        self.transport: asyncio.DatagramTransport | None = None
        self.captured_dht_packets: list[bytes] = []

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.captured_dht_packets.append(data)
        logger.info("Mozi DHT packet received from %s (%d bytes)", addr, len(data))

    def error_received(self, exc: Exception) -> None:
        pass

    def connection_lost(self, exc: Exception | None) -> None:
        pass


class BotnetHarnessManager:
    """Master manager coordinating IoT honeypot servers and aggregating botnet intelligence."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        session_id: str = "iot_session",
        telnet_port: int = 0,
        mirai_port: int = 0,
        irc_port: int = 0,
        dht_port: int = 0,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.host = host
        self.session_id = session_id
        self.on_event = on_event
        self.telnet_trap = TelnetTrapServer(host=host, port=telnet_port, session_id=session_id, on_event=on_event)
        self.mirai_cnc = MiraiCncServer(host=host, port=mirai_port, session_id=session_id, on_event=on_event)
        self.gafgyt_irc = GafgytIrcServer(host=host, port=irc_port, session_id=session_id)
        self.ports: dict[str, int] = {}

    def get_telemetry_report(self) -> BotnetTelemetryReport:
        """Alias for get_report."""
        return self.get_report()

    async def start_all(self) -> dict[str, int]:
        """Start all IoT honeypot services and return port bindings."""
        t_port = await self.telnet_trap.start()
        m_port = await self.mirai_cnc.start()
        g_port = await self.gafgyt_irc.start()

        self.ports = {
            "telnet": t_port,
            "mirai_cnc": m_port,
            "gafgyt_irc": g_port,
        }
        return self.ports

    async def stop_all(self) -> None:
        """Stop all IoT honeypot services cleanly."""
        await asyncio.gather(
            self.telnet_trap.stop(),
            self.mirai_cnc.stop(),
            self.gafgyt_irc.stop(),
            return_exceptions=True,
        )

    def get_report(self) -> BotnetTelemetryReport:
        """Consolidate all captured credentials, attack tasks, and stage-2 URLs into a report."""
        telnet_attempts = list(self.telnet_trap.login_attempts)
        mirai_tasks = list(self.mirai_cnc.attack_tasks)
        stage2_urls = list(self.telnet_trap.stage2_urls)
        for t in telnet_attempts:
            for u in getattr(t, "stage2_urls", []):
                if u not in stage2_urls:
                    stage2_urls.append(u)

        # Detect botnet family
        botnet_family = "Generic IoT Botnet"
        if any(getattr(t, "is_known_mirai_cred", False) for t in telnet_attempts) or mirai_tasks:
            botnet_family = "Mirai"
        elif self.gafgyt_irc.commands:
            botnet_family = "Gafgyt"

        passwords = list({getattr(t, "password", "") for t in telnet_attempts if getattr(t, "password", "")})
        targets = list({f"{m.target_ip}:{m.target_port}" for m in mirai_tasks})

        summary = {
            "total_telnet_attempts": len(telnet_attempts),
            "known_mirai_attempts": sum(1 for t in telnet_attempts if getattr(t, "is_known_mirai_cred", False)),
            "total_attack_tasks": len(mirai_tasks),
            "total_stage2_urls": len(stage2_urls),
            "botnet_family": botnet_family,
            "ports": self.ports,
        }

        return BotnetTelemetryReport(
            session_id=self.session_id,
            botnet_family=botnet_family,
            telnet_attempts=telnet_attempts,
            mirai_tasks=mirai_tasks,
            stage2_urls=stage2_urls,
            captured_passwords=passwords,
            attack_targets=targets,
            summary=summary,
        )

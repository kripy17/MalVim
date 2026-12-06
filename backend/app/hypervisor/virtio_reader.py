"""Host-Side VirtIO Serial Socket Reader & Telemetry Demuxer.

Listens on session agent socket (/tmp/malvim/sessions/{id}/agent.sock).
Parses line-delimited JSON events out-of-band without guest network dependencies.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from pathlib import Path
from typing import Any

from ..telemetry.models import EventTarget, GuestEvent

logger = logging.getLogger("malvim.hypervisor.virtio_reader")

_INFRA_AGENT_MARKERS = (
    "guest.agent",
    "/usr/local/bin/agent.py",
    "agent_launcher.sh",
    "agent_shell.sh",
    "/usr/libexec/xorg",
    "/usr/lib/xorg/xorg",
    "/usr/bin/xorg",
    "/usr/bin/xinit",
    "/usr/bin/openbox",
    "/usr/bin/xterm",
)

_INFRA_RUNTIME_PATH_PREFIXES = (
    "/tmp/.x0-lock",
    "/tmp/.x1-lock",
    "/tmp/.x11-unix",
    "/tmp/.ice-unix",
    "/tmp/.font-unix",
    "/tmp/.xauthority",
    "/tmp/xorg_boot.log",
    "/tmp/browser.log",
    "/tmp/xdg_cache",
    "/tmp/.malvim_trace_",
    "/tmp/chromium_profile",
    "/tmp/systemd-private-",
    "/tmp/snap-private-tmp",
)

_SECURITY_CRITICAL_ACTIONS = {
    "honeytoken_exfiltration",
    "ransomware_canary_tripped",
    "sleep_bomb_detected",
    "detonate",
    "injected",
}

_SECURITY_CRITICAL_TAGS = {
    "sample_root",
    "payload:dropped",
    "dropped_payload",
    "honeytoken:tripped",
    "ransomware",
    "script:deobfuscated",
}


def _is_internal_sandbox_infra_event(event: GuestEvent) -> bool:
    """Return True if an event reflects benign sandbox/desktop infrastructure rather than payload activity."""
    if event.action in _SECURITY_CRITICAL_ACTIONS or event.severity.lower() == "malicious":
        return False
    if any(t in _SECURITY_CRITICAL_TAGS for t in event.tags):
        return False

    exe = (event.actor.exe or "").lower()
    cmd = (event.actor.cmdline or "").lower()
    path = ((event.target.path or "") if event.target else "").lower()

    if any(path.startswith(pref) for pref in _INFRA_RUNTIME_PATH_PREFIXES):
        return True
    if any(marker in exe or marker in cmd for marker in _INFRA_AGENT_MARKERS):
        return True
    return False


def enrich_event_heuristics(event: GuestEvent) -> GuestEvent:
    """Apply rule-based MITRE ATT&CK tagging and risk scoring."""
    if _is_internal_sandbox_infra_event(event):
        return event

    exe = event.actor.exe.lower()
    cmd = event.actor.cmdline.lower()
    path = (event.target.path or "").lower() if event.target else ""

    # Rule 1: Execution from volatile directories (Linux & Windows)
    if any(loc in exe or loc in path for loc in ("/tmp/", "/dev/shm/", "/var/tmp/", "appdata\\local\\temp", "\\temp\\", "/temp/")):
        if "T1059" not in event.tags:
            event.tags.append("T1059")
        if "defense-evasion" not in event.tags:
            event.tags.append("defense-evasion")
        if event.severity != "malicious":
            event.severity = "suspicious"

    # Rule 2: Hidden dotfiles
    if any(seg.startswith(".") for seg in Path(path).parts if seg not in (".", "..")):
        if "T1564.001" not in event.tags:
            event.tags.append("T1564.001")
        if event.severity != "malicious":
            event.severity = "suspicious"

    # Rule 3: Permission modifications
    if event.action in ("chmod", "fchmod", "fchmodat") or "chmod +x" in cmd:
        if "T1222.002" not in event.tags:
            event.tags.append("T1222.002")
        if event.severity != "malicious":
            event.severity = "suspicious"

    # Rule 4: Suspicious process tools (Linux & Windows)
    if any(tool in exe for tool in ("curl", "wget", "nc", "ncat", "bash", "sh", "powershell", "rundll32", "wscript", "cscript", "mshta", "certutil")):
        if any(ip in cmd for ip in ("http://", "https://", "stratum+tcp://", "-enc", "-encodedcommand", "downloadstring", "dllregistersvr")):
            if "T1105" not in event.tags:
                event.tags.append("T1105")
            event.severity = "malicious"

    # Rule 5: Process Injection (Sysmon 8 / 10 / generic injection)
    if event.category == "process" and event.action in ("inject", "createremotethread"):
        if "T1055" not in event.tags:
            event.tags.append("T1055")
        if "process-injection" not in event.tags:
            event.tags.append("process-injection")
        event.severity = "malicious"

    # Rule 6: Registry Persistence
    if event.category == "registry":
        target_path = (event.target.path or "").lower() if event.target else ""
        if any(k in target_path for k in ("\\run", "\\runonce", "winlogon", "services", "startup", "currentversion\\policies")):
            if "T1547.001" not in event.tags:
                event.tags.append("T1547.001")
            if "persistence" not in event.tags:
                event.tags.append("persistence")
            if event.severity != "malicious":
                event.severity = "suspicious"

    # Rule 7: Memory Carve (pe-sieve / carved artifacts)
    if event.category == "memory" and event.action in ("carve", "dump"):
        if "T1055" not in event.tags:
            event.tags.append("T1055")
        if "memory-carve" not in event.tags:
            event.tags.append("memory-carve")
        event.severity = "malicious"

    # Rule 8: Recovery Inhibition & Ransomware Canary Trips
    if any(p in cmd for p in ("vssadmin delete shadows", "wmic shadowcopy delete", "wbadmin delete catalog", "bootstatuspolicy ignoreallfailures")):
        if "T1490" not in event.tags:
            event.tags.append("T1490")
        if "ransomware" not in event.tags:
            event.tags.append("ransomware")
        event.severity = "malicious"

    if event.action == "ransomware_canary_tripped":
        if "T1486" not in event.tags:
            event.tags.append("T1486")
        if "ransomware" not in event.tags:
            event.tags.append("ransomware")
        event.severity = "malicious"

    if event.action == "honeytoken_exfiltration":
        if "T1555" not in event.tags:
            event.tags.append("T1555")
        if "T1048" not in event.tags:
            event.tags.append("T1048")
        if "infostealer" not in event.tags:
            event.tags.append("infostealer")
        event.severity = "malicious"

    # Rule 9: Script Deobfuscation & Multi-Layer Unwrapping ("Peel View")
    if event.actor.cmdline:
        try:
            from ..analysis.deobfuscator import recursive_deobfuscate_cmd
            layers = recursive_deobfuscate_cmd(event.actor.cmdline)
            if len(layers) > 1:
                if not event.target:
                    event.target = EventTarget(type="process")
                if not event.target.details:
                    event.target.details = {}
                event.target.details["deobfuscated_layers"] = layers
                if "script:deobfuscated" not in event.tags:
                    event.tags.append("script:deobfuscated")
                if "T1027" not in event.tags:
                    event.tags.append("T1027")
                if "T1059" not in event.tags:
                    event.tags.append("T1059")
                event.severity = "malicious"
        except Exception as deobf_err:
            logger.debug("Script deobfuscation error for pid %s: %s", event.actor.pid, deobf_err)

    # Rule 10: Precision Sleep-Bomb Detection (T1497.003)
    sleep_duration: int | None = None
    if event.action == "sleep_bomb_detected":
        if event.target and event.target.details and "duration_sec" in event.target.details:
            try:
                sleep_duration = int(event.target.details["duration_sec"])
            except (ValueError, TypeError):
                sleep_duration = 60
        else:
            sleep_duration = 60
    elif event.actor.cmdline:
        cmd_raw = event.actor.cmdline.strip()
        m_sleep = re.search(r"\bsleep\s+([0-9]+)", cmd_raw, re.IGNORECASE)
        m_timeout = re.search(r"\btimeout(?:\.exe)?\s+(?:/t\s+)?([0-9]+)", cmd_raw, re.IGNORECASE)
        m_ps_sleep = re.search(r"\bStart-Sleep\s+(?:-(?:s|Seconds)\s+)?([0-9]+)", cmd_raw, re.IGNORECASE)
        m_ping = re.search(r"\bping(?:\.exe)?\s+(?:-[nw]\s+)?([0-9]+)\s+127\.0\.0\.1", cmd_raw, re.IGNORECASE)
        m_win_sleep = re.search(r"\bSleep\s*\(\s*([0-9]+)\s*\)", cmd_raw)
        m_win_wait = re.search(r"\bWaitForSingleObject\s*\([^,]+,\s*([0-9]+)\s*\)", cmd_raw)

        if m_sleep:
            sleep_duration = int(m_sleep.group(1))
        elif m_timeout:
            sleep_duration = int(m_timeout.group(1))
        elif m_ps_sleep:
            sleep_duration = int(m_ps_sleep.group(1))
        elif m_ping:
            sleep_duration = int(m_ping.group(1))
        elif m_win_sleep:
            sleep_duration = int(m_win_sleep.group(1)) // 1000
        elif m_win_wait:
            sleep_duration = int(m_win_wait.group(1)) // 1000

    if sleep_duration and sleep_duration > 30:
        event.category = "alert"
        event.action = "sleep_bomb_detected"
        if event.severity != "malicious":
            event.severity = "suspicious"
        if not event.target:
            event.target = EventTarget(type="process")
        if not event.target.details:
            event.target.details = {}
        event.target.details["duration_sec"] = sleep_duration
        for tag in ("T1497.003", "time-based-evasion", "defense-evasion"):
            if tag not in event.tags:
                event.tags.append(tag)

    # Rule 11: Sandbox & Debugger Anti-Analysis Probes (T1497.001 / T1622)
    cmd_lower = (event.actor.cmdline or "").lower()
    reg_path_lower = (event.target.path if event.target and event.target.path else "").lower()
    if any(k in reg_path_lower for k in ("vmware", "virtualbox", "vbox", "qemu", "red hat", "virtio", "xen", "system\\bios")):
        for tag in ("T1497.001", "T1497", "defense-evasion", "anti-analysis"):
            if tag not in event.tags:
                event.tags.append(tag)
        if event.severity == "clean":
            event.severity = "suspicious"

    if any(k in cmd_lower for k in ("ptrace_traceme", "isdebuggerpresent", "checkremotedebuggerpresent", "processdebugport")):
        for tag in ("T1622", "anti-analysis", "defense-evasion"):
            if tag not in event.tags:
                event.tags.append(tag)
        if event.severity == "clean":
            event.severity = "suspicious"

    return event


class VirtioReader:
    """Asynchronous background worker streaming events from QEMU VirtIO serial socket."""

    def __init__(
        self,
        session_id: str,
        socket_path: Path,
        events_queue: asyncio.Queue[GuestEvent],
        events_history: list[GuestEvent] | None = None,
        sample_payload: dict[str, Any] | None = None,
        max_connect_attempts: int = 25,
        retry_delay_sec: float = 0.4,
        on_event: Any = None,
        tcp_port: int | None = None,
    ) -> None:
        self.session_id = session_id
        self.socket_path = socket_path
        self.events_queue = events_queue
        self.events_history = events_history if events_history is not None else []
        self.sample_payload = sample_payload
        self.max_connect_attempts = max_connect_attempts
        self.retry_delay_sec = retry_delay_sec
        self.on_event = on_event
        self.tcp_port = tcp_port

        self._seq = 0
        self._start_time_ns = time.time_ns()
        self._running = False
        self._payload_sent = False
        self._payload_acknowledged = False
        self._last_dispatch_ts = -10.0
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._tcp_server: asyncio.Server | None = None
        self._active_writers: list[asyncio.StreamWriter] = []

        # Metrics
        self.events_received = 0
        self.bytes_read = 0
        self.malformed_lines_count = 0
        self._pending_commands: dict[str, asyncio.Future[dict[str, Any]]] = {}

    async def execute_command(
        self,
        action: str,
        payload: dict[str, Any],
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Dispatch a correlated RPC command over VirtIO serial and await structured output."""
        if self._writer is None and not self._active_writers:
            raise ConnectionError("VirtIO serial control channel is not connected")

        cmd_id = str(payload.get("cmd_id") or uuid.uuid4().hex[:12])
        rpc_payload = dict(payload)
        rpc_payload["action"] = action
        rpc_payload["cmd_id"] = cmd_id

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_commands[cmd_id] = fut
        try:
            sent = await self.send_command(rpc_payload)
            if not sent:
                raise ConnectionError("Failed writing command to VirtIO serial socket")
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_commands.pop(cmd_id, None)

    async def send_command(self, payload: dict[str, Any]) -> bool:
        """Write newline-delimited JSON command over VirtIO serial socket or active TCP connection."""
        writers = []
        if self._writer is not None:
            writers.append(self._writer)
        for w in self._active_writers:
            if w not in writers:
                writers.append(w)

        if not writers:
            logger.warning("VirtIO channel not connected; cannot send command to %s", self.session_id)
            return False
        try:
            import json
            line = json.dumps(payload) + "\n"
            data = line.encode("utf-8")
            sent_any = False
            for w in writers:
                try:
                    w.write(data)
                    await w.drain()
                    sent_any = True
                except Exception:
                    pass
            if sent_any:
                logger.info("Sent VirtIO command to %s: %s", self.session_id, payload.get("action"))
                return True
            return False
        except Exception as err:
            logger.warning("Failed to send command to %s: %s", self.session_id, err)
            return False

    async def connect(self) -> bool:
        """Attempt to connect to QEMU's UNIX domain socket with retry loop."""
        for attempt in range(1, self.max_connect_attempts + 1):
            if not self._running:
                return False

            if self.socket_path.exists():
                try:
                    self._reader, self._writer = await asyncio.open_unix_connection(
                        str(self.socket_path.resolve())
                    )
                    logger.info("Connected to VirtIO socket for session %s (attempt %d)", self.session_id, attempt)
                    return True
                except (ConnectionRefusedError, FileNotFoundError, OSError) as err:
                    logger.debug("Socket connection retry %d: %s", attempt, err)

            await asyncio.sleep(self.retry_delay_sec)

        logger.warning("VirtIO socket connection timed out for session %s at %s", self.session_id, self.socket_path)
        return False

    async def send_sample_payload(self) -> bool:
        """Push sample detonation payload to guest agent over virtio serial or TCP."""
        if not self.sample_payload:
            return False
        success = await self.send_command(self.sample_payload)
        if success:
            self._payload_sent = True
            logger.info("Pushed sample detonation payload to guest agent for session %s", self.session_id)
        return success

    async def _process_line(self, line_bytes: bytes, writer: asyncio.StreamWriter | None = None) -> None:
        """Parse and route a single NDJSON line received from VirtIO serial or TCP."""
        self.bytes_read += len(line_bytes)
        line = line_bytes.decode("utf-8", errors="replace").strip()
        if not line:
            return

        self._seq += 1
        event = GuestEvent.from_json_line(
            line=line,
            session_id=self.session_id,
            default_seq=self._seq,
            start_time_ns=self._start_time_ns,
        )

        now_ns = time.time_ns()
        elapsed_sec = max(0.0, (now_ns - self._start_time_ns) / 1_000_000_000.0)
        event.relative_sec = round(elapsed_sec, 2)

        # Mark payload acknowledged IMMEDIATELY on ack / dropped / sample_root before any dispatch retry
        if event.action == "ack" or any(
            tag in event.tags for tag in ("payload:ack", "payload:dropped", "sample_root", "sample:detonated")
        ):
            self._payload_acknowledged = True

        # Push sample when agent signals ready or on >=1.5s retry cadence until ACK arrives
        if not self._payload_acknowledged and self.sample_payload:
            now_mono = time.monotonic()
            if event.action == "ready" or (now_mono - self._last_dispatch_ts) >= 1.5:
                self._last_dispatch_ts = now_mono
                await self.send_sample_payload()

        if event.action == "malformed_telemetry":
            self.malformed_lines_count += 1
        else:
            event = enrich_event_heuristics(event)

        # Resolve correlated bidirectional RPC command future if waiting
        if event.action == "command_output" and event.target and event.target.details:
            cmd_id = str(event.target.details.get("cmd_id") or "")
            if cmd_id and cmd_id in self._pending_commands:
                fut = self._pending_commands.pop(cmd_id)
                if not fut.done():
                    fut.set_result({
                        "cmd_id": cmd_id,
                        "command": str(event.target.details.get("command") or ""),
                        "exit_code": int(event.target.details.get("exit_code", 0)),
                        "stdout": str(event.target.details.get("stdout") or ""),
                        "stderr": str(event.target.details.get("stderr") or ""),
                    })

        self.events_received += 1
        self.events_history.append(event)
        await self.events_queue.put(event)

        if self.on_event:
            try:
                self.on_event(event)
            except Exception as cb_err:
                logger.warning("Error in on_event callback for session %s: %s", self.session_id, cb_err)

    async def _handle_tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Handle incoming TCP telemetry stream from guestfwd (Windows fallback)."""
        logger.info("Guest TCP agent connected to session %s", self.session_id)
        self._active_writers.append(writer)
        if self.sample_payload and not self._payload_acknowledged:
            try:
                await self.send_sample_payload()
            except Exception as err:
                logger.debug("Failed sending initial sample payload over TCP: %s", err)
        try:
            while self._running:
                line_bytes = await reader.readline()
                if not line_bytes:
                    break
                await self._process_line(line_bytes, writer)
        except asyncio.CancelledError:
            pass
        except Exception as err:
            logger.debug("Guest TCP client error in session %s: %s", self.session_id, err)
        finally:
            if writer in self._active_writers:
                self._active_writers.remove(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info("Guest TCP agent disconnected from session %s", self.session_id)

    async def _payload_dispatcher(self) -> None:
        """Periodically push sample detonation payload until acknowledged or channel closes."""
        if not self.sample_payload:
            return
        await asyncio.sleep(1.0)
        for _ in range(25):  # Retry every 1s for up to 25s while VM boots
            if not self._running or self._payload_acknowledged:
                break
            if self._writer is not None or self._active_writers:
                try:
                    await self.send_sample_payload()
                except Exception as err:
                    logger.debug("Payload dispatcher attempt error: %s", err)
            await asyncio.sleep(1.0)

    async def _read_unix_socket(self) -> None:
        """Read loop for QEMU UNIX domain virtio serial socket."""
        connected = await self.connect()
        if not connected or self._reader is None:
            logger.debug("VirtIO unix socket not connected for session %s", self.session_id)
            return
        if self.sample_payload and not self._payload_acknowledged:
            try:
                await self.send_sample_payload()
            except Exception as err:
                logger.debug("Failed sending initial sample payload over UNIX socket: %s", err)
        try:
            while self._running:
                line_bytes = await self._reader.readline()
                if not line_bytes:
                    logger.info("VirtIO unix socket reached EOF for session %s", self.session_id)
                    break
                await self._process_line(line_bytes, self._writer)
        except asyncio.CancelledError:
            pass
        except Exception as err:
            logger.error("Error in VirtioReader unix socket loop for session %s: %s", self.session_id, err)

    async def start(self) -> None:
        """Start TCP server (if configured) before QEMU launches."""
        if self.tcp_port and not self._tcp_server:
            try:
                self._tcp_server = await asyncio.start_server(
                    self._handle_tcp_client,
                    "127.0.0.1",
                    self.tcp_port,
                )
                logger.info("Started guest TCP agent server on 127.0.0.1:%d for session %s", self.tcp_port, self.session_id)
            except Exception as err:
                logger.warning("Failed to start guest TCP server on 127.0.0.1:%d: %s", self.tcp_port, err)

    async def run(self) -> None:
        """Continuous reading loop parsing NDJSON from VirtIO socket and/or TCP server."""
        self._running = True

        if self.tcp_port and not self._tcp_server:
            await self.start()

        unix_task = asyncio.create_task(self._read_unix_socket())
        dispatcher_task = asyncio.create_task(self._payload_dispatcher())

        try:
            while self._running:
                await asyncio.sleep(0.5)
                # If unix socket task ended and there is no TCP server, exit
                if unix_task.done() and not self.tcp_port:
                    break
        except asyncio.CancelledError:
            logger.debug("VirtioReader task cancelled for session %s", self.session_id)
        finally:
            if not dispatcher_task.done():
                dispatcher_task.cancel()
                try:
                    await dispatcher_task
                except (asyncio.CancelledError, Exception):
                    pass
            if not unix_task.done():
                unix_task.cancel()
                try:
                    await unix_task
                except (asyncio.CancelledError, Exception):
                    pass
            await self.close()

    async def close(self) -> None:
        """Close connection cleanly."""
        self._running = False
        for fut in list(self._pending_commands.values()):
            if not fut.done():
                fut.cancel()
        self._pending_commands.clear()
        if self._tcp_server:
            try:
                self._tcp_server.close()
                await self._tcp_server.wait_closed()
            except Exception:
                pass
            self._tcp_server = None
        for w in list(self._active_writers):
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass
        self._active_writers.clear()
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
            self._reader = None

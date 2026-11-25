#!/usr/bin/env python3
"""MalVim Windows In-Guest Sensor, Multi-Format Dispatcher & Telemetry Agent.

Zero-dependency Python 3 daemon designed to run on Windows 10/11.
Communicates out-of-band with MalVim host over VirtIO serial (\\\\.\\COM1 or socket),
dispatches multi-format samples (.exe, .dll, .ps1, .vbs, .bat, .cmd, .docm),
subscribes to Microsoft-Windows-Sysmon/Operational kernel event logs,
normalizes Sysmon XML to MalVim GuestEvent schema in real time,
and coordinates memory carving (pe-sieve64) and persistence auditing (autorunsc).
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import logging
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, TextIO

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("malvim.win_agent")

DEFAULT_COM_PORT = r"\\.\Global\malvim.agent"
CANDIDATE_PORTS = [
    r"\\.\Global\malvim.agent",
    r"\\.\malvim.agent",
    r"\\.\Global\org.qemu.guest_agent.0",
    r"\\.\COM1",
]
FALLBACK_TCP_TARGETS = [
    ("192.168.100.2", 8888),
    ("192.168.100.1", 8888),
]
DEFAULT_TARGET_DIR = Path(r"C:\MalVim")
DEFAULT_TOOLS_DIR = Path(r"C:\MalVim\tools")
DEFAULT_DUMPS_DIR = Path(r"C:\MalVim\dumps")


# ==============================================================================
# 1. Telemetry Data Models (Zero-Dependency In-Guest Mirror of MalVim Schema)
# ==============================================================================

@dataclass
class ActorInfo:
    """Executing process causing the telemetry event."""
    pid: int = 0
    ppid: int = 0
    exe: str = ""
    cmdline: str = ""
    uid: int = 0
    gid: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EventTarget:
    """Target object affected by event (file, socket, process, registry, dns)."""
    type: str = "system"
    path: str | None = None
    addr: str | None = None
    port: int | None = None
    protocol: str | None = None
    domain: str | None = None
    query_type: str | None = None
    rule: str | None = None
    description: str | None = None
    strings: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuestEvent:
    """Normalized telemetry event emitted to host over VirtIO serial."""
    category: str = "system"
    action: str = "unknown"
    actor: ActorInfo = field(default_factory=ActorInfo)
    target: EventTarget | None = None
    timestamp_ns: int = field(default_factory=time.time_ns)
    tags: list[str] = field(default_factory=list)
    severity: str = "info"  # info, clean, suspicious, malicious
    source: str = "sysmon"
    seq: int = 0

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": f"{self.category}:{self.action}",
            "category": self.category,
            "action": self.action,
            "timestamp_ns": self.timestamp_ns,
            "actor": self.actor.to_dict(),
            "target": self.target.to_dict() if self.target else None,
            "tags": list(self.tags),
            "severity": self.severity,
            "source": self.source,
            "seq": self.seq,
        }
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))


# ==============================================================================
# 2. Multi-Format Execution Dispatcher
# ==============================================================================

def build_dispatch_command(path: Path | str) -> list[str]:
    """Construct deterministic execution command array based on file format.

    Supports .exe, .dll, .ps1, .vbs, .js, .bat, .cmd, .docm, .xlsm, .scr.
    """
    p = Path(path)
    ext = p.suffix.lower()
    p_str = str(p)

    if ext == ".exe":
        return [p_str]
    elif ext == ".dll":
        # Launch rundll32 with standard export entrypoint
        return ["rundll32.exe", p_str, "DllRegisterServer"]
    elif ext == ".ps1":
        return [
            "powershell.exe",
            "-ExecutionPolicy",
            "Bypass",
            "-NoProfile",
            "-WindowStyle",
            "Normal",
            "-File",
            p_str,
        ]
    elif ext in (".vbs", ".js"):
        return ["wscript.exe", "//B", "//Nologo", p_str]
    elif ext in (".bat", ".cmd"):
        return ["cmd.exe", "/c", p_str]
    elif ext in (".docm", ".xlsm", ".doc", ".xls"):
        # Auto-launch with shell start
        return ["cmd.exe", "/c", "start", "", p_str]
    elif ext == ".scr":
        return [p_str, "/s"]
    else:
        # Fallback to shell execution
        return ["cmd.exe", "/c", p_str]


def dispatch_sample(path: Path | str, env: dict[str, str] | None = None) -> subprocess.Popen:
    """Execute sample via appropriate format harness and return process handle."""
    cmd = build_dispatch_command(path)
    logger.info("Dispatching sample: %s via command: %s", path, cmd)

    creationflags = 0
    if sys.platform == "win32":
        # CREATE_NEW_PROCESS_GROUP = 0x00000200, CREATE_NEW_CONSOLE = 0x00000010
        creationflags = 0x00000200 | 0x00000010

    proc = subprocess.Popen(
        cmd,
        env=env or os.environ.copy(),
        creationflags=creationflags,
    )

    # For .dll samples, also dispatch secondary invocation for ordinal #1
    p = Path(path)
    if p.suffix.lower() == ".dll":
        try:
            cmd2 = ["rundll32.exe", str(p), "#1"]
            subprocess.Popen(cmd2, env=env or os.environ.copy(), creationflags=creationflags)
            logger.info("Secondary DLL invocation launched: %s", cmd2)
        except Exception as err:
            logger.debug("Secondary DLL launch skipped: %s", err)

    return proc


# ==============================================================================
# 3. Sysmon XML Normalization & Event Parsing
# ==============================================================================

def strip_xml_namespaces(elem: ET.Element) -> ET.Element:
    """Strip XML namespace prefixes from elements in place."""
    for el in elem.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return elem


def parse_single_sysmon_event(event_elem: ET.Element) -> GuestEvent | None:
    """Normalize a single Sysmon <Event> element into a MalVim GuestEvent.

    Supports Event IDs:
      1:  Process Create (process:execve)
      3:  Network Connect (net:connect)
      8:  CreateRemoteThread (process:inject)
      10: ProcessAccess (process:inject)
      11: FileCreate (file:create)
      12: Registry Create/Delete Key (registry:write)
      13: Registry SetValue (registry:write)
      22: DNSEvent (net:dns)
    """
    strip_xml_namespaces(event_elem)

    eid_elem = event_elem.find("System/EventID")
    if eid_elem is None or not eid_elem.text:
        return None

    try:
        event_id = int(eid_elem.text.strip())
    except ValueError:
        return None

    # Parse EventData key-value map
    data_dict: dict[str, str] = {}
    for data_elem in event_elem.findall("EventData/Data"):
        name = data_elem.get("Name")
        if name:
            data_dict[name] = (data_elem.text or "").strip()

    # Event 1: Process Creation
    if event_id == 1:
        pid = int(data_dict.get("ProcessId", 0) or 0)
        ppid = int(data_dict.get("ParentProcessId", 0) or 0)
        image = data_dict.get("Image", "")
        cmdline = data_dict.get("CommandLine", "")
        hashes = data_dict.get("Hashes", "")
        parent_image = data_dict.get("ParentImage", "")
        parent_cmd = data_dict.get("ParentCommandLine", "")
        user = data_dict.get("User", "")

        actor = ActorInfo(pid=pid, ppid=ppid, exe=image, cmdline=cmdline)
        target = EventTarget(
            type="process",
            path=image,
            details={
                "hashes": hashes,
                "parent_image": parent_image,
                "parent_cmdline": parent_cmd,
                "user": user,
            },
        )
        return GuestEvent(
            category="process",
            action="execve",
            actor=actor,
            target=target,
            tags=["sysmon:1"],
            severity="info",
        )

    # Event 3: Network Connection
    elif event_id == 3:
        pid = int(data_dict.get("ProcessId", 0) or 0)
        image = data_dict.get("Image", "")
        protocol = data_dict.get("Protocol", "tcp").lower()
        dest_ip = data_dict.get("DestinationIp", "")
        dest_port = int(data_dict.get("DestinationPort", 0) or 0)
        dest_host = data_dict.get("DestinationHostname", "")
        src_ip = data_dict.get("SourceIp", "")
        src_port = int(data_dict.get("SourcePort", 0) or 0)

        actor = ActorInfo(pid=pid, exe=image)
        target = EventTarget(
            type="socket",
            addr=dest_ip,
            port=dest_port,
            protocol=protocol,
            domain=dest_host if dest_host else None,
            details={"source_ip": src_ip, "source_port": src_port},
        )
        return GuestEvent(
            category="net",
            action="connect",
            actor=actor,
            target=target,
            tags=["sysmon:3"],
            severity="info",
        )

    # Event 8: CreateRemoteThread (Process Injection)
    elif event_id == 8:
        src_pid = int(data_dict.get("SourceProcessId", 0) or 0)
        src_image = data_dict.get("SourceImage", "")
        tgt_pid = int(data_dict.get("TargetProcessId", 0) or 0)
        tgt_image = data_dict.get("TargetImage", "")
        start_addr = data_dict.get("StartAddress", "")
        start_mod = data_dict.get("StartModule", "")
        start_fn = data_dict.get("StartFunction", "")

        actor = ActorInfo(pid=src_pid, exe=src_image)
        target = EventTarget(
            type="process",
            details={
                "target_pid": tgt_pid,
                "target_image": tgt_image,
                "start_address": start_addr,
                "start_module": start_mod,
                "start_function": start_fn,
                "technique": "CreateRemoteThread",
            },
        )
        return GuestEvent(
            category="process",
            action="inject",
            actor=actor,
            target=target,
            tags=["sysmon:8", "T1055", "process-injection"],
            severity="malicious",
        )

    # Event 10: ProcessAccess (Memory Inspection / Injection Prelude)
    elif event_id == 10:
        src_pid = int(data_dict.get("SourceProcessId", 0) or 0)
        src_image = data_dict.get("SourceImage", "")
        tgt_pid = int(data_dict.get("TargetProcessId", 0) or 0)
        tgt_image = data_dict.get("TargetImage", "")
        granted_access = data_dict.get("GrantedAccess", "")
        call_trace = data_dict.get("CallTrace", "")

        actor = ActorInfo(pid=src_pid, exe=src_image)
        target = EventTarget(
            type="process",
            details={
                "target_pid": tgt_pid,
                "target_image": tgt_image,
                "granted_access": granted_access,
                "call_trace": call_trace,
            },
        )
        return GuestEvent(
            category="process",
            action="inject",
            actor=actor,
            target=target,
            tags=["sysmon:10", "T1055"],
            severity="suspicious",
        )

    # Event 11: File Create
    elif event_id == 11:
        pid = int(data_dict.get("ProcessId", 0) or 0)
        image = data_dict.get("Image", "")
        target_filename = data_dict.get("TargetFilename", "")

        actor = ActorInfo(pid=pid, exe=image)
        target = EventTarget(type="file", path=target_filename)
        return GuestEvent(
            category="file",
            action="create",
            actor=actor,
            target=target,
            tags=["sysmon:11"],
            severity="info",
        )

    # Event 12 & 13: Registry Create/Delete/SetValue
    elif event_id in (12, 13):
        pid = int(data_dict.get("ProcessId", 0) or 0)
        image = data_dict.get("Image", "")
        target_obj = data_dict.get("TargetObject", "")
        event_type = data_dict.get("EventType", "SetValue")
        details_val = data_dict.get("Details", "")

        # Check for persistence registry locations
        is_persistence = any(
            k in target_obj.lower()
            for k in (r"\run", r"\runonce", "winlogon", "services", "startup", r"currentversion\policies")
        )

        actor = ActorInfo(pid=pid, exe=image)
        target = EventTarget(
            type="registry",
            path=target_obj,
            details={"event_type": event_type, "value": details_val},
        )
        tags = [f"sysmon:{event_id}"]
        if is_persistence:
            tags.extend(["T1547.001", "persistence"])

        return GuestEvent(
            category="registry",
            action="write",
            actor=actor,
            target=target,
            tags=tags,
            severity="suspicious" if is_persistence else "info",
        )

    # Event 22: DNS Query
    elif event_id == 22:
        pid = int(data_dict.get("ProcessId", 0) or 0)
        image = data_dict.get("Image", "")
        query_name = data_dict.get("QueryName", "")
        query_status = data_dict.get("QueryStatus", "")
        query_results = data_dict.get("QueryResults", "")

        actor = ActorInfo(pid=pid, exe=image)
        target = EventTarget(
            type="dns",
            domain=query_name,
            details={"status": query_status, "results": query_results},
        )
        return GuestEvent(
            category="net",
            action="dns",
            actor=actor,
            target=target,
            tags=["sysmon:22"],
            severity="info",
        )

    return None


def parse_sysmon_xml(xml_str: str) -> GuestEvent | None:
    """Parse single <Event> or first element from Sysmon XML string."""
    stripped = xml_str.strip()
    if not stripped:
        return None

    try:
        # Wrap if fragment does not have single root
        if not (stripped.startswith("<Event") and stripped.endswith("</Event>")):
            root = ET.fromstring(f"<Events>{stripped}</Events>")
            first_event = root.find("Event") or root.find("{*}Event")
            if first_event is not None:
                return parse_single_sysmon_event(first_event)
            return None

        root = ET.fromstring(stripped)
        return parse_single_sysmon_event(root)
    except Exception as err:
        logger.debug("Failed parsing Sysmon XML event: %s", err)
        return None


def parse_sysmon_batch_xml(xml_batch: str) -> tuple[list[GuestEvent], int]:
    """Parse a stream of multiple <Event> elements from wevtutil output.

    Returns (list of normalized events, highest EventRecordID).
    """
    stripped = xml_batch.strip()
    if not stripped:
        return [], 0

    events: list[GuestEvent] = []
    max_record_id = 0

    # Wrap in root container to handle adjacent <Event> tags
    wrapped = f"<Events xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">{stripped}</Events>"
    try:
        root = ET.fromstring(wrapped)
        strip_xml_namespaces(root)

        for event_elem in root.findall("Event"):
            # Check EventRecordID
            rec_id_elem = event_elem.find("System/EventRecordID")
            if rec_id_elem is not None and rec_id_elem.text:
                try:
                    rid = int(rec_id_elem.text.strip())
                    if rid > max_record_id:
                        max_record_id = rid
                except ValueError:
                    pass

            ev = parse_single_sysmon_event(event_elem)
            if ev is not None:
                events.append(ev)
    except Exception as err:
        logger.debug("Error parsing Sysmon batch XML: %s", err)

    return events, max_record_id


# ==============================================================================
# 4. In-Memory Carving & Persistence Auditing
# ==============================================================================

def run_memory_scan(
    tools_dir: Path | str = DEFAULT_TOOLS_DIR,
    dump_dir: Path | str = DEFAULT_DUMPS_DIR,
) -> list[dict[str, Any]]:
    """Execute PE-sieve64 to scan for process hollowing, hooks, and carved PEs.

    Returns list of memory:carve telemetry event dicts.
    """
    t_path = Path(tools_dir)
    d_path = Path(dump_dir)
    pe_sieve = t_path / "pe-sieve64.exe"

    events: list[dict[str, Any]] = []
    d_path.mkdir(parents=True, exist_ok=True)

    if pe_sieve.exists():
        logger.info("Executing pe-sieve64 in-memory scan: %s /all /dir %s", pe_sieve, d_path)
        try:
            cmd = [str(pe_sieve), "/all", "/dir", str(d_path), "/quiet"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            logger.info("PE-sieve completed with returncode: %d", res.returncode)
        except Exception as err:
            logger.warning("PE-sieve execution failed or timed out: %s", err)

    # Scan dump_dir for any carved binaries or artifacts
    if d_path.exists():
        for file in d_path.rglob("*"):
            if file.is_file() and file.suffix.lower() in (".exe", ".dll", ".shc", ".tag"):
                size = file.stat().st_size
                b64_snippet = ""
                try:
                    raw = file.read_bytes()
                    b64_snippet = base64.b64encode(raw[:8192]).decode("ascii")
                except Exception:
                    pass

                finding_type = "shellcode" if file.suffix.lower() == ".shc" else "injected_pe"
                events.append({
                    "type": "memory:carve",
                    "category": "memory",
                    "action": "carve",
                    "actor": {"pid": 0, "exe": "pe-sieve64.exe"},
                    "target": {
                        "type": "memory",
                        "path": str(file),
                        "details": {
                            "scanner": "pe-sieve64",
                            "finding": finding_type,
                            "size": size,
                            "content_b64": b64_snippet,
                        },
                    },
                    "severity": "malicious",
                    "tags": ["T1055", "memory-carve", "pe-sieve"],
                })

    return events


def run_persistence_audit(
    tools_dir: Path | str = DEFAULT_TOOLS_DIR,
) -> list[dict[str, Any]]:
    """Execute Sysinternals autorunsc to audit registry and startup persistence.

    Returns list of registry:persistence telemetry event dicts.
    """
    t_path = Path(tools_dir)
    autorunsc = t_path / "autorunsc.exe"

    events: list[dict[str, Any]] = []
    if not autorunsc.exists():
        return events

    logger.info("Executing autorunsc persistence audit: %s -accepteula -a * -c", autorunsc)
    try:
        cmd = [str(autorunsc), "-accepteula", "-a", "*", "-c"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode == 0 and res.stdout:
            reader = csv.reader(io.StringIO(res.stdout))
            headers = next(reader, None)
            if headers:
                for row in reader:
                    if len(row) >= 8:
                        entry_loc = row[0] if len(row) > 0 else ""
                        entry_name = row[1] if len(row) > 1 else ""
                        category = row[3] if len(row) > 3 else ""
                        publisher = row[5] if len(row) > 5 else ""
                        image_path = row[6] if len(row) > 6 else ""
                        launch_str = row[7] if len(row) > 7 else ""
                        sha256 = row[12] if len(row) > 12 else ""

                        # Filter standard verified Microsoft entries
                        if "Microsoft Windows" in publisher or "Microsoft Corporation" in publisher:
                            continue

                        events.append({
                            "type": "registry:persistence",
                            "category": "registry",
                            "action": "persistence",
                            "actor": {"exe": image_path},
                            "target": {
                                "type": "registry",
                                "path": entry_loc,
                                "details": {
                                    "entry_name": entry_name,
                                    "launch_string": launch_str,
                                    "category": category,
                                    "sha256": sha256,
                                    "publisher": publisher,
                                },
                            },
                            "severity": "suspicious",
                            "tags": ["T1547", "persistence-audit", "autoruns"],
                        })
    except Exception as err:
        logger.warning("Autorunsc audit failed: %s", err)

    return events


# ==============================================================================
# 5. Out-of-Band VirtIO Serial Transport (Windows COM Port / Socket)
# ==============================================================================

def dismiss_blocking_dialogs() -> int:
    """Find and auto-dismiss modal dialogs (#32770) that block headless execution."""
    dismissed = 0
    if sys.platform != "win32":
        return dismissed
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        WM_COMMAND = 0x0111
        BN_CLICKED = 0
        IDOK = 1
        WM_CLOSE = 0x0010

        target_fragments = [
            "open file",
            "security warning",
            "network",
            "do you want to",
            "windows protected your pc",
            "smartscreen",
            "allow access",
            "run",
        ]

        def enum_cb(hwnd: int, lparam: int) -> bool:
            nonlocal dismissed
            if not user32.IsWindowVisible(hwnd):
                return True
            cls_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls_buf, 256)
            if cls_buf.value == "#32770":
                txt_buf = ctypes.create_unicode_buffer(512)
                user32.GetWindowTextW(hwnd, txt_buf, 512)
                title = txt_buf.value.lower()
                if any(frag in title for frag in target_fragments):
                    logger.info("Auto-dismissing modal dialog '%s' (HWND %s)", txt_buf.value, hwnd)
                    # Click OK or Close
                    user32.PostMessageW(hwnd, WM_COMMAND, (BN_CLICKED << 16) | IDOK, 0)
                    user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
                    dismissed += 1
            return True

        cb = WNDENUMPROC(enum_cb)
        user32.EnumWindows(cb, 0)
    except Exception as err:
        logger.debug("Error in dismiss_blocking_dialogs: %s", err)
    return dismissed


class VirtIOChannelWindows:
    """Out-of-band communication channel to host over serial port or socket."""

    def __init__(
        self,
        port: str | None = None,
        socket_path: str | None = None,
        use_stdout: bool = False,
    ):
        self.port = port
        self.socket_path = socket_path
        self.use_stdout = use_stdout
        self._file: TextIO | None = None
        self._read_file: TextIO | None = None
        self._sock: socket.socket | None = None
        self.active_path: str | None = None

    def connect(self) -> bool:
        if self.use_stdout:
            self._file = sys.stdout
            self._read_file = sys.stdin
            self.active_path = "stdout"
            return True

        if self.socket_path:
            try:
                if ":" in self.socket_path:
                    host, port_str = self.socket_path.split(":", 1)
                    self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self._sock.settimeout(2.0)
                    self._sock.connect((host, int(port_str)))
                    self._sock.settimeout(None)
                else:
                    self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self._sock.connect(self.socket_path)
                self._file = self._sock.makefile("w", buffering=1, encoding="utf-8")
                self._read_file = self._sock.makefile("r", buffering=1, encoding="utf-8")
                self.active_path = f"socket:{self.socket_path}"
                logger.info("Connected to host socket: %s", self.socket_path)
                return True
            except Exception as err:
                logger.warning("Failed to connect to socket %s: %s", self.socket_path, err)

        # Dynamic Candidate Serial Device Loop
        candidates = [self.port] if self.port else CANDIDATE_PORTS
        for dev_path in candidates:
            if not dev_path:
                continue
            try:
                f = open(dev_path, "r+", buffering=1, encoding="utf-8")
                self._file = f
                self._read_file = f
                self.active_path = dev_path
                logger.info("Opened VirtIO serial port: %s", dev_path)
                return True
            except Exception as err:
                logger.debug("Candidate device %s unavailable: %s", dev_path, err)

        # TCP Fallback targets (guestfwd: 192.168.100.2:8888 or 192.168.100.1:8888)
        for host, port in FALLBACK_TCP_TARGETS:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                s.connect((host, port))
                s.settimeout(None)
                self._sock = s
                self._file = s.makefile("w", buffering=1, encoding="utf-8")
                self._read_file = s.makefile("r", buffering=1, encoding="utf-8")
                self.active_path = f"tcp:{host}:{port}"
                logger.info("Connected to host via TCP fallback %s:%d", host, port)
                return True
            except Exception as err:
                logger.debug("TCP fallback %s:%d unavailable: %s", host, port, err)

        logger.warning("All VirtIO serial and TCP channels failed; falling back to stdout")
        self._file = sys.stdout
        self._read_file = sys.stdin
        self.active_path = "stdout"
        return True

    def emit(self, event: dict[str, Any] | GuestEvent) -> None:
        """Transmit newline-delimited JSON event out-of-band."""
        if not self._file:
            return
        try:
            if isinstance(event, GuestEvent):
                line = event.to_json()
            else:
                line = json.dumps(event, separators=(",", ":"))
            self._file.write(line + "\n")
            self._file.flush()
        except Exception as err:
            logger.debug("Failed emitting event: %s", err)

    def read_line(self, timeout: float = 0.0) -> str | None:
        """Read single incoming command line."""
        if not self._read_file:
            return None
        try:
            # Check if select is supported (sockets) or blocking read with fallback
            if self._sock:
                import select
                rlist, _, _ = select.select([self._sock], [], [], timeout)
                if rlist:
                    line = self._read_file.readline()
                    return line.strip() if line else None
            else:
                line = self._read_file.readline()
                return line.strip() if line else None
        except Exception:
            pass
        return None

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        self._file = None
        self._read_file = None


# ==============================================================================
# 6. Windows Guest Agent Daemon Orchestrator
# ==============================================================================

class WindowsAgent:
    """In-guest daemon managing detonation, Sysmon subscription, and host RPCs."""

    def __init__(
        self,
        channel: VirtIOChannelWindows,
        tools_dir: Path | str = DEFAULT_TOOLS_DIR,
        dumps_dir: Path | str = DEFAULT_DUMPS_DIR,
    ):
        self.channel = channel
        self.tools_dir = Path(tools_dir)
        self.dumps_dir = Path(dumps_dir)
        self.running = False
        self.last_record_id = 0
        self.active_processes: list[subprocess.Popen] = []

    def start(self) -> None:
        """Launch agent, execute handshake, and start Sysmon ingestion loop."""
        self.running = True
        self.channel.connect()

        # Send initial handshake
        handshake = {
            "status": "ready",
            "os": "windows",
            "hostname": socket.gethostname(),
            "agent_version": "1.0.0",
            "tools": {
                "sysmon": True,
                "pe_sieve": (self.tools_dir / "pe-sieve64.exe").exists(),
                "autorunsc": (self.tools_dir / "autorunsc.exe").exists(),
            },
        }
        self.channel.emit(handshake)
        logger.info("Windows Guest Agent started and ready.")

        # Start background Sysmon polling thread
        poller_thread = threading.Thread(target=self._sysmon_poller_loop, daemon=True, name="sysmon_poller")
        poller_thread.start()

        # Start anti-stall dialog closer loop
        dialog_thread = threading.Thread(target=self._dialog_watcher_loop, daemon=True, name="dialog_closer")
        dialog_thread.start()

        # Main command dispatch loop
        self._command_loop()

    def _dialog_watcher_loop(self) -> None:
        """Periodic background watcher dismissing blocking dialogs."""
        while self.running:
            try:
                dismiss_blocking_dialogs()
            except Exception:
                pass
            time.sleep(1.0)

    def _sysmon_poller_loop(self) -> None:
        """Poll Sysmon operational event log every 0.5s via wevtutil."""
        while self.running:
            try:
                query = f"*[System[(EventRecordID > {self.last_record_id})]]"
                res = subprocess.run(
                    [
                        "wevtutil",
                        "qe",
                        "Microsoft-Windows-Sysmon/Operational",
                        f"/q:{query}",
                        "/f:xml",
                        "/rd:false",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode == 0 and res.stdout.strip():
                    events, max_rid = parse_sysmon_batch_xml(res.stdout)
                    if max_rid > self.last_record_id:
                        self.last_record_id = max_rid
                    for ev in events:
                        self.channel.emit(ev)
            except Exception as err:
                logger.debug("Sysmon poller tick error: %s", err)

            time.sleep(0.5)

    def _command_loop(self) -> None:
        """Listen for incoming VirtIO commands from MalVim host."""
        while self.running:
            line = self.channel.read_line(timeout=1.0)
            if not line:
                time.sleep(0.2)
                continue

            try:
                cmd = json.loads(line)
                self.handle_command(cmd)
            except Exception as err:
                logger.warning("Error processing command '%s': %s", line[:100], err)

    def handle_command(self, cmd: dict[str, Any]) -> None:
        """Route host RPC commands."""
        action = cmd.get("action")
        logger.info("Received command: %s", action)

        if action == "detonate":
            name = cmd.get("name", "sample.exe")
            content_b64 = cmd.get("content_b64", "")
            default_temp = r"C:\Users\malvim\AppData\Local\Temp" if sys.platform == "win32" else tempfile.gettempdir()
            temp_dir = Path(os.environ.get("TEMP", default_temp))
            temp_dir.mkdir(parents=True, exist_ok=True)
            target_file = temp_dir / name

            if content_b64:
                raw_bytes = base64.b64decode(content_b64)
                target_file.write_bytes(raw_bytes)
                self.channel.emit({
                    "type": "file:create",
                    "category": "file",
                    "action": "create",
                    "actor": {"pid": os.getpid(), "exe": "win_agent.py"},
                    "target": {"type": "file", "path": str(target_file)},
                    "severity": "info",
                })

            proc = dispatch_sample(target_file)
            self.active_processes.append(proc)

            banner = (
                "\033[1;36m===================================================================\033[0m\n"
                f"\033[1;32m>>> [OPENWARE] DETONATING: {name} (PID: {proc.pid}) <<<\033[0m\n"
                "\033[1;33m>>> Windows Sysmon & Telemetry Active. Interactive command ready. <<<\033[0m\n"
                "\033[1;36m===================================================================\033[0m\n\n"
            )
            self.channel.emit({
                "type": "terminal:output",
                "category": "terminal",
                "action": "output",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": proc.pid, "exe": str(target_file)},
                "target": {"type": "stream", "path": str(target_file)},
                "details": {
                    "stdout": banner,
                    "stderr": "",
                    "exit_code": None,
                    "command": name,
                },
                "severity": "info",
                "source": "win_agent",
            })

            self.channel.emit({
                "type": "process:execve",
                "category": "process",
                "action": "execve",
                "actor": {
                    "pid": proc.pid,
                    "exe": str(target_file),
                    "cmdline": " ".join(build_dispatch_command(target_file)),
                },
                "target": {"type": "file", "path": str(target_file)},
                "severity": "info",
            })

        elif action == "kill":
            pid = int(cmd.get("pid", 0))
            if pid > 0:
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
                else:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except Exception:
                        pass
                self.channel.emit({
                    "type": "process:kill",
                    "category": "process",
                    "action": "kill",
                    "actor": {"pid": os.getpid(), "exe": "win_agent.py"},
                    "target": {"type": "process", "details": {"pid": pid}},
                    "severity": "info",
                })

        elif action == "suspend":
            pid = int(cmd.get("pid", 0))
            if pid > 4:
                if sys.platform == "win32":
                    subprocess.run(
                        ["powershell.exe", "-Command", f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class WinAPI {{ [DllImport(\"ntdll.dll\")] public static extern uint NtSuspendProcess(IntPtr h); }}'; [WinAPI]::NtSuspendProcess($p.Handle) }}"],
                        capture_output=True,
                    )
                else:
                    try:
                        os.kill(pid, signal.SIGSTOP)
                    except Exception:
                        pass
                self.channel.emit({
                    "type": "process:suspend",
                    "category": "process",
                    "action": "suspend",
                    "actor": {"pid": pid, "exe": "win_agent.py"},
                    "target": {"type": "process", "details": {"pid": pid, "status": "SUSPENDED"}},
                    "severity": "info",
                })

        elif action == "resume":
            pid = int(cmd.get("pid", 0))
            if pid > 4:
                if sys.platform == "win32":
                    subprocess.run(
                        ["powershell.exe", "-Command", f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class WinAPI {{ [DllImport(\"ntdll.dll\")] public static extern uint NtResumeProcess(IntPtr h); }}'; [WinAPI]::NtResumeProcess($p.Handle) }}"],
                        capture_output=True,
                    )
                else:
                    try:
                        os.kill(pid, signal.SIGCONT)
                    except Exception:
                        pass
                self.channel.emit({
                    "type": "process:resume",
                    "category": "process",
                    "action": "resume",
                    "actor": {"pid": pid, "exe": "win_agent.py"},
                    "target": {"type": "process", "details": {"pid": pid, "status": "RESUMED"}},
                    "severity": "info",
                })

        elif action == "kill_tree":
            pid = int(cmd.get("pid", 0))
            if pid > 4:
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)
                else:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except Exception:
                        pass
                self.channel.emit({
                    "type": "process:kill_tree",
                    "category": "process",
                    "action": "kill_tree",
                    "actor": {"pid": pid, "exe": "win_agent.py"},
                    "target": {"type": "process", "details": {"pid": pid, "status": "TREE_TERMINATED"}},
                    "severity": "warning",
                })

        elif action == "fast_forward":
            seconds = int(cmd.get("seconds", 60))
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/IM", "timeout.exe"], capture_output=True)
                subprocess.run(
                    ["powershell.exe", "-Command", "Get-Process -Name sleep -ErrorAction SilentlyContinue | Stop-Process -Force"],
                    capture_output=True,
                )
            self.channel.emit({
                "type": "system:fast_forward",
                "category": "system",
                "action": "fast_forward",
                "actor": {"pid": os.getpid(), "exe": "win_agent.py"},
                "target": {"type": "system", "details": {"offset_seconds": seconds}},
                "severity": "info",
            })

        elif action == "scan_memory":
            carve_events = run_memory_scan(tools_dir=self.tools_dir, dump_dir=self.dumps_dir)
            for ev in carve_events:
                self.channel.emit(ev)

        elif action == "drop_file":
            default_dest = r"C:\Users\malvim\AppData\Local\Temp\injected.bin" if sys.platform == "win32" else str(Path(tempfile.gettempdir()) / "injected.bin")
            dest_path = Path(cmd.get("path", default_dest))
            content_b64 = cmd.get("content_b64", "")
            auto_exec = bool(cmd.get("execute", False))
            if content_b64:
                raw_bytes = base64.b64decode(content_b64)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                dest_path.write_bytes(raw_bytes)
                self.channel.emit({
                    "type": "file:injected",
                    "category": "file",
                    "action": "create",
                    "actor": {"pid": os.getpid(), "exe": "win_agent.py"},
                    "target": {"type": "file", "path": str(dest_path)},
                    "severity": "info",
                })
                if auto_exec:
                    proc = dispatch_sample(dest_path)
                    self.active_processes.append(proc)

        elif action == "exec":
            cmd_id = str(cmd.get("cmd_id") or "")
            command_str = str(cmd.get("command") or "")
            bounded_timeout = min(max(float(cmd.get("timeout", 10.0) or 10.0), 0.5), 30.0)
            max_out = 64 * 1024
            if command_str.strip():
                shell_argv = (
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command_str]
                    if sys.platform == "win32"
                    else ["/bin/sh", "-c", command_str]
                )
                try:
                    res = subprocess.run(
                        shell_argv,
                        capture_output=True,
                        text=True,
                        timeout=bounded_timeout,
                    )
                    exit_code = int(res.returncode)
                    stdout = (res.stdout or "")[:max_out]
                    stderr = (res.stderr or "")[:max_out]
                except subprocess.TimeoutExpired as err:
                    exit_code = 124
                    stdout = (err.stdout.decode("utf-8", errors="replace") if isinstance(err.stdout, bytes) else (err.stdout or ""))[:max_out]
                    stderr = f"Command timed out after {bounded_timeout:.1f}s"
                except Exception as err:
                    exit_code = 1
                    stdout = ""
                    stderr = str(err)

                self.channel.emit({
                    "type": "system:command_output",
                    "category": "system",
                    "action": "command_output",
                    "actor": {
                        "pid": os.getpid(),
                        "exe": shell_argv[0],
                        "cmdline": command_str,
                    },
                    "target": {
                        "type": "system",
                        "details": {
                            "cmd_id": cmd_id,
                            "command": command_str,
                            "exit_code": exit_code,
                            "stdout": stdout,
                            "stderr": stderr,
                        },
                    },
                    "severity": "info",
                })

                self.channel.emit({
                    "type": "terminal:output",
                    "category": "terminal",
                    "action": "output",
                    "timestamp_ns": time.time_ns(),
                    "actor": {
                        "pid": os.getpid(),
                        "comm": "agent",
                        "exe": shell_argv[0],
                        "cmdline": command_str,
                    },
                    "target": {
                        "type": "stream",
                        "path": command_str,
                    },
                    "details": {
                        "cmd_id": cmd_id,
                        "command": command_str,
                        "exit_code": exit_code,
                        "stdout": stdout,
                        "stderr": stderr,
                    },
                    "severity": "info",
                    "source": "win_agent",
                })

        elif action == "terminate":
            logger.info("Executing final memory scan and persistence audit before shutdown...")
            for ev in run_memory_scan(tools_dir=self.tools_dir, dump_dir=self.dumps_dir):
                self.channel.emit(ev)
            for ev in run_persistence_audit(tools_dir=self.tools_dir):
                self.channel.emit(ev)
            self.channel.emit({
                "type": "system:terminated",
                "category": "system",
                "action": "terminated",
                "actor": {"pid": os.getpid(), "exe": "win_agent.py"},
                "severity": "info",
            })
            self.running = False


# ==============================================================================
# 7. CLI Entry Point
# ==============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(description="MalVim Windows In-Guest Agent")
    parser.add_argument("--port", default=DEFAULT_COM_PORT, help="VirtIO COM port (default: \\\\.\\COM1)")
    parser.add_argument("--socket", default=None, help="TCP host:port or UNIX socket fallback")
    parser.add_argument("--stdout", action="store_true", help="Log events to stdout (debug/test mode)")
    parser.add_argument("--tools-dir", default=str(DEFAULT_TOOLS_DIR), help="Path to SOC tools directory")
    parser.add_argument("--dumps-dir", default=str(DEFAULT_DUMPS_DIR), help="Path to memory dumps directory")
    args = parser.parse_args()

    channel = VirtIOChannelWindows(
        port=args.port,
        socket_path=args.socket,
        use_stdout=args.stdout,
    )
    agent = WindowsAgent(
        channel=channel,
        tools_dir=args.tools_dir,
        dumps_dir=args.dumps_dir,
    )
    try:
        agent.start()
    except KeyboardInterrupt:
        logger.info("Windows Agent terminating...")
        agent.running = False


if __name__ == "__main__":
    main()

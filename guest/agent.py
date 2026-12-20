#!/usr/bin/env python3
"""MalVim In-Guest Sensor & Execution Agent.

Zero-dependency Python 3 daemon running inside the guest VM.
Transmits process spawns, file writes, and execution telemetry
out-of-band over /dev/virtio-ports/malvim.agent directly to the host.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, TextIO

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("malvim.agent")

# Default paths
DEFAULT_VIRTIO_PORT = "/dev/virtio-ports/malvim.agent"
DEFAULT_SAMPLE_PATH = "/tmp/sample.elf"
WATCH_DIRS = [
    Path("/tmp"),
    Path("/dev/shm"),
    Path("/var/tmp"),
    Path("/root/Desktop"),
    Path("/root/Documents"),
    Path("/home/ubuntu/Desktop"),
    Path("/home/ubuntu/Documents"),
]

CANARY_FILES = {
    Path("/root/Desktop/payroll_2026.docx"),
    Path("/root/Documents/financials.xlsx"),
    Path("/home/ubuntu/Desktop/payroll_2026.docx"),
    Path("/home/ubuntu/Documents/financials.xlsx"),
}

RANSOMWARE_EXTS = (
    ".locked",
    ".enc",
    ".crypted",
    ".crypto",
    ".crypt",
    ".lockbit",
    ".ryuk",
    ".blackcat",
    ".wncry",
)

RECOVERY_INHIBIT_PATTERNS = (
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "wbadmin delete catalog",
    "bootstatuspolicy ignoreallfailures",
    "recoveryenabled no",
)

INFRA_VOLATILE_EXACT_NAMES = {
    ".X0-lock",
    ".X1-lock",
    "xorg_boot.log",
    "browser.log",
    ".Xauthority",
}

INFRA_VOLATILE_PREFIXES = (
    "/tmp/.malvim_trace_",
    "/tmp/.malvim_exec",
    "/tmp/.X11-unix",
    "/tmp/.ICE-unix",
    "/tmp/.font-unix",
    "/tmp/xdg_cache",
    "/tmp/chromium_profile",
    "/tmp/systemd-private-",
    "/tmp/snap-private-tmp",
)

INFRA_AGENT_BIN_TOKENS = (
    "/usr/local/bin/agent.py",
    "agent_launcher.sh",
    "agent_shell.sh",
    "/usr/bin/xorg",
    "/usr/libexec/xorg",
    "/usr/lib/xorg/xorg",
    "/usr/bin/xinit",
    "/usr/bin/openbox",
    "/usr/bin/xterm",
)


def _is_infra_volatile_path(path: Path | str) -> bool:
    """Return True if path belongs to internal X11/OpenWare/agent runtime files rather than sample drops."""
    p_str = str(path)
    p_name = Path(p_str).name
    if p_name in INFRA_VOLATILE_EXACT_NAMES:
        return True
    return p_str.startswith(INFRA_VOLATILE_PREFIXES)


def _is_infra_agent_process(exe: str, cmdline: str) -> bool:
    """Return True if process is internal sandbox instrumentation rather than detonated payload."""
    combined = f"{exe} {cmdline}".lower()
    return any(tok in combined for tok in INFRA_AGENT_BIN_TOKENS)


def calc_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0). Values >= 7.5 indicate encryption."""
    if not data:
        return 0.0
    import math
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    total = len(data)
    for c in counts:
        if c > 0:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 3)

# Netlink Connector constants
CN_IDX_PROC = 0x1
CN_VAL_PROC = 0x1
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_NONE = 0x00000000
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_UID = 0x00000004
PROC_EVENT_GID = 0x00000040
PROC_EVENT_EXIT = 0x80000000


class VirtIOChannel:
    """Out-of-band communication channel to host."""

    def __init__(self, port_path: str | None = None, socket_path: str | None = None, use_stdout: bool = False):
        self.port_path = port_path or os.environ.get("MALVIM_VIRTIO_PORT", DEFAULT_VIRTIO_PORT)
        self.socket_path = socket_path or os.environ.get("MALVIM_AGENT_SOCKET")
        self.use_stdout = use_stdout
        self._file: TextIO | None = None
        self._read_file: BinaryIO | None = None
        self._read_fd: int | None = None
        self._read_buf = bytearray()
        self._sock: socket.socket | None = None
        self._emit_lock = threading.Lock()

    def connect(self) -> bool:
        if self.use_stdout:
            self._file = sys.stdout
            return True

        if self.socket_path:
            try:
                self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self._sock.connect(self.socket_path)
                self._file = self._sock.makefile("w", buffering=1, encoding="utf-8")
                self._read_fd = self._sock.fileno()
                logger.info("Connected to host UNIX domain socket: %s", self.socket_path)
                return True
            except Exception as err:
                logger.warning("Failed to connect to socket %s: %s", self.socket_path, err)

        if Path(self.port_path).exists():
            try:
                fd = os.open(self.port_path, os.O_RDWR)
                fd_r = os.dup(fd)
                self._file = os.fdopen(fd, "w", buffering=1, encoding="utf-8")
                self._read_file = os.fdopen(fd_r, "rb", buffering=0)
                self._read_fd = fd_r
                logger.info("Opened VirtIO serial port: %s", self.port_path)
                return True
            except Exception as err:
                logger.warning("Failed to open %s: %s", self.port_path, err)

        # Fallback to stdout if in dev/container mode
        logger.warning("VirtIO channel unavailable; falling back to stdout.")
        self._file = sys.stdout
        return True

    def read_line(self, timeout: float = 0.0) -> str | None:
        """Non-blocking or timed read of a single line without Python TextIOWrapper buffer starvation."""
        import select

        def _pop_line() -> str | None:
            nl_idx = self._read_buf.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._read_buf[:nl_idx])
                del self._read_buf[: nl_idx + 1]
                return raw_line.decode("utf-8", errors="replace").strip()
            return None

        existing = _pop_line()
        if existing is not None:
            return existing

        fd = self._read_fd
        if fd is None:
            return None

        try:
            rlist, _, _ = select.select([fd], [], [], timeout)
            if rlist:
                chunk = self._sock.recv(4096) if self._sock is not None else os.read(fd, 4096)
                if chunk:
                    self._read_buf.extend(chunk)
                    return _pop_line()
        except Exception:
            pass
        return None

    def emit(self, event: dict[str, Any]) -> None:
        with self._emit_lock:
            if not self._file:
                return
            try:
                line = json.dumps(event, separators=(",", ":")) + "\n"
                self._file.write(line)
                self._file.flush()
            except (BrokenPipeError, OSError) as err:
                logger.debug("Channel pipe closed: %s", err)
                self._file = None
            except Exception as err:
                logger.error("Failed to emit event: %s", err)

    def close(self) -> None:
        if self._file and self._file != sys.stdout:
            try:
                self._file.close()
            except Exception:
                pass
        if self._read_file and self._read_file != self._file:
            try:
                self._read_file.close()
            except Exception:
                pass
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass


def get_proc_info(pid: int) -> dict[str, Any]:
    """Inspect /proc/<pid> to extract executable path, comm, command line, and ppid."""
    exe = ""
    cmdline = ""
    comm = ""
    ppid = 0
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
            comm = f.read().strip()
    except Exception:
        pass

    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except Exception:
        pass

    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
            cmdline = " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part)
    except Exception:
        pass

    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
            rparen = content.rfind(")")
            if rparen != -1:
                fields = content[rparen + 1:].split()
                if len(fields) >= 2:
                    ppid = int(fields[1])
    except Exception:
        pass

    if not exe and comm:
        exe = comm

    return {"exe": exe, "comm": comm, "cmdline": cmdline, "ppid": ppid}


def get_process_memory_map(pid: int) -> list[dict[str, Any]]:
    """Parse /proc/<pid>/maps and flag RWX and unbacked executable segments."""
    segments: list[dict[str, Any]] = []
    maps_path = Path(f"/proc/{pid}/maps")
    if not maps_path.exists():
        return segments

    try:
        with open(maps_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(maxsplit=5)
                if len(parts) < 5:
                    continue
                addr_range, perms, offset, dev, inode = parts[0], parts[1], parts[2], parts[3], parts[4]
                pathname = parts[5].strip() if len(parts) >= 6 else ""

                if "-" not in addr_range:
                    continue
                start_str, end_str = addr_range.split("-", 1)
                try:
                    start_int = int(start_str, 16)
                    end_int = int(end_str, 16)
                    size_kb = (end_int - start_int) // 1024
                except ValueError:
                    size_kb = 0

                is_rwx = bool("r" in perms and "w" in perms and "x" in perms)
                is_unbacked = bool("x" in perms and (not pathname or pathname.startswith("[") or "anon" in pathname.lower()))

                if is_rwx:
                    seg_type = "rwx_injected"
                elif "[heap]" in pathname:
                    seg_type = "heap"
                elif "[stack]" in pathname:
                    seg_type = "stack"
                elif "x" in perms:
                    seg_type = "code"
                elif "w" in perms:
                    seg_type = "data"
                else:
                    seg_type = "readonly"

                segments.append({
                    "start": f"0x{start_str.upper()}",
                    "end": f"0x{end_str.upper()}",
                    "perms": perms,
                    "size_kb": size_kb,
                    "pathname": pathname,
                    "type": seg_type,
                    "is_rwx": is_rwx,
                    "is_unbacked": is_unbacked,
                })
    except Exception as err:
        logger.debug("Error parsing /proc/%d/maps: %s", pid, err)

    return segments


_STRACE_PID_PREFIX_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(.*)$")
_STRACE_RESUMED_RE = re.compile(r"^<\.\.\.\s+(\w+)\s+resumed>(.*)$")
_STRACE_UNFINISHED_RE = re.compile(r"^(.*)<unfinished \.\.\.>$")
_STRACE_CLONE_RE = re.compile(r'^(?:clone|clone3|fork|vfork)\(.*\)\s*=\s*(\d+)(?:\s.*)?$')
_STRACE_EXECVE_RE = re.compile(r'^execve\("([^"]+)",\s*\[(.*?)\],\s*.*?\)\s*=\s*(-?\d+.*)$')
_STRACE_CONNECT_RE = re.compile(r'^connect\(\d+,\s*\{([^}]*)\},\s*\d+\)\s*=\s*(.+)$')
_STRACE_OPENAT_RE = re.compile(
    r'^(openat|open)\((?:[^,]+,\s*)?"([^"]+)",\s*([^,)]+)(?:,\s*[^)]+)?\)\s*=\s*(-?\d+.*)$'
)
_STRACE_RENAME_RE = re.compile(
    r'^(rename|renameat|renameat2)\((?:[^,"]+,\s*)?"((?:\\.|[^"\\])+)",\s*(?:[^,"]+,\s*)?"((?:\\.|[^"\\])+)"(?:,\s*[^)]+)?\)\s*=\s*(-?\d+.*)$'
)
_STRACE_UNLINK_RE = re.compile(r'^(unlink|unlinkat)\((?:[^,]+,\s*)?"([^"]+)"(?:,\s*[^)]+)?\)\s*=\s*(-?\d+.*)$')
_STRACE_CHMOD_RE = re.compile(r'^(chmod|fchmodat)\((?:[^,]+,\s*)?"([^"]+)",\s*([^,)]+)(?:,\s*[^)]+)?\)\s*=\s*(-?\d+.*)$')
_STRACE_MPROTECT_RE = re.compile(r'^mprotect\((0x[0-9a-fA-F]+|NULL),\s*(\d+),\s*([^)]+)\)\s*=\s*(-?\d+.*)$')
_STRACE_MEMFD_RE = re.compile(r'^memfd_create\("([^"]*)",\s*([^)]+)\)\s*=\s*(-?\d+.*)$')
_STRACE_PTRACE_RE = re.compile(r'^ptrace\(([^,)]+)(?:,\s*(\d+))?.*\)\s*=\s*(-?\d+.*)$')

_STRACE_IGNORED_OPEN_PREFIXES = (
    "/dev/null",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/pts/",
    "/dev/console",
    "/proc/",
    "/sys/",
    "/tmp/.malvim_trace",
)

_HONEY_DECOY_PATH_PATTERNS = (
    ".aws/credentials",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".kube/config",
    "passwords.kdbx",
    "vault.kdbx",
    "keepass.kdbx",
    "wallet.dat",
    "credentials.txt",
)


def _is_honey_vault_decoy_path(fpath: str) -> bool:
    """Return True if path matches a seeded Honey-Vault credential decoy."""
    norm = fpath.replace("\\", "/").lower()
    if "/chromium_profile/" in norm or "/.config/chromium/" in norm:
        return False
    if any(pat in norm for pat in _HONEY_DECOY_PATH_PATTERNS):
        return True
    if norm.endswith("/login data") and "/.config/google-chrome/" in norm:
        return True
    return False


def parse_strace_line(
    line: str,
    sample_pid: int = 0,
    sample_exe: str = "",
    pid_parents: dict[int, int] | None = None,
    pid_exes: dict[int, str] | None = None,
) -> dict[str, Any] | None:
    """Normalize a complete strace -f -qq output line into a MalVim GuestEvent dict."""
    raw = line.strip()
    if not raw or raw.startswith(("+++ ", "--- ")):
        return None
    if "<unfinished ...>" in raw:
        return None

    traced_pid = sample_pid
    body = raw
    m_pid = _STRACE_PID_PREFIX_RE.match(raw)
    if m_pid:
        traced_pid = int(m_pid.group(1) or m_pid.group(2))
        body = m_pid.group(3).strip()

    now_ns = time.time_ns()
    if pid_parents is not None and traced_pid in pid_parents:
        ppid = pid_parents[traced_pid]
    elif sample_pid and traced_pid != sample_pid:
        ppid = sample_pid
    else:
        ppid = os.getpid()

    actor_exe = (
        (pid_exes.get(traced_pid) if pid_exes is not None else None)
        or sample_exe
        or f"pid_{traced_pid}"
    )

    # 0. clone / clone3 / fork / vfork — maintain multi-level child -> parent lineage
    m_clone = _STRACE_CLONE_RE.match(body)
    if m_clone:
        child_pid = int(m_clone.group(1))
        if child_pid > 0:
            if pid_parents is not None:
                pid_parents[child_pid] = traced_pid
            if pid_exes is not None:
                pid_exes.setdefault(child_pid, actor_exe)
        return None

    # 1. execve(...) — captures fast <50ms child processes with full cmdline & updates per-PID exe
    m_exec = _STRACE_EXECVE_RE.match(body)
    if m_exec:
        exe_path = m_exec.group(1)
        args_blob = m_exec.group(2)
        if exe_path.endswith("/strace") or os.path.basename(exe_path) == "strace":
            return None
        if pid_exes is not None:
            pid_exes[traced_pid] = exe_path
        argv = re.findall(r'"((?:\\.|[^"\\])*)"', args_blob)
        cmdline = " ".join(argv) if argv else exe_path
        is_volatile = any(loc in exe_path or loc in cmdline for loc in ("/tmp/", "/dev/shm/", "/var/tmp/"))
        tags = ["process:execve", "syscall:strace"]
        if is_volatile:
            tags.append("staging:tmp")
        return {
            "category": "process",
            "action": "execve",
            "timestamp_ns": now_ns,
            "actor": {
                "pid": traced_pid,
                "ppid": ppid,
                "exe": exe_path,
                "cmdline": cmdline,
            },
            "target": {
                "type": "process",
                "path": exe_path,
                "details": {"syscall": "execve", "argv": argv},
            },
            "tags": tags,
            "severity": "suspicious" if is_volatile else "info",
            "source": "strace",
        }

    # 2. connect(...) — captures outbound C2 TCP/UDP socket attempts including blocked public IPs
    m_conn = _STRACE_CONNECT_RE.match(body)
    if m_conn:
        sock_struct = m_conn.group(1)
        ret_str = m_conn.group(2).strip()
        fam_m = re.search(r"sa_family=(AF_\w+)", sock_struct)
        sa_family = fam_m.group(1) if fam_m else ""
        if sa_family not in ("AF_INET", "AF_INET6"):
            return None
        port_m = re.search(r"sin6?_port=htons\((\d+)\)", sock_struct)
        ip_m = re.search(r'inet_addr\("([^"]+)"\)', sock_struct) or re.search(
            r'inet_pton\(AF_INET6,\s*"([^"]+)"', sock_struct
        )
        if not ip_m:
            return None
        dst_ip = ip_m.group(1)
        dst_port = int(port_m.group(1)) if port_m else 0
        is_loopback = dst_ip in ("127.0.0.1", "::1", "0.0.0.0")
        tags = ["network:connect", "syscall:strace"]
        if not is_loopback:
            tags.extend(["network:attempt", "C2", "T1071"])
        return {
            "type": "network:connect",
            "category": "network",
            "action": "connect",
            "timestamp_ns": now_ns,
            "actor": {
                "pid": traced_pid,
                "ppid": ppid,
                "exe": actor_exe,
            },
            "target": {
                "type": "network",
                "path": f"{dst_ip}:{dst_port}",
                "addr": dst_ip,
                "port": dst_port,
                "protocol": "tcp",
                "details": {
                    "syscall": "connect",
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "sa_family": sa_family,
                    "return": ret_str,
                },
            },
            "tags": tags,
            "severity": "info" if is_loopback else "suspicious",
            "source": "strace",
        }

    # 3. open / openat — captures file writes/creates anywhere on disk + Honey-Vault decoy reads
    m_open = _STRACE_OPENAT_RE.match(body)
    if m_open:
        syscall_name, fpath, flags = m_open.group(1), m_open.group(2), m_open.group(3)
        if fpath.startswith(_STRACE_IGNORED_OPEN_PREFIXES):
            return None
        is_write = any(w in flags for w in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
        is_decoy = _is_honey_vault_decoy_path(fpath)
        if not is_write and not is_decoy:
            return None
        act = ("create" if "O_CREAT" in flags else "write") if is_write else "read"
        is_hidden = os.path.basename(fpath).startswith(".")
        is_volatile = any(fpath.startswith(p) for p in ("/tmp/", "/dev/shm/", "/var/tmp/"))
        tags = [f"file:{act}", "syscall:strace"]
        if is_decoy:
            tags.extend(["honey_vault:decoy_read", "T1552.001"])
        if is_hidden and not is_decoy:
            tags.extend(["T1564.001", "defense-evasion"])
        if is_volatile:
            tags.append("staging:tmp")
        severity = "malicious" if is_decoy else ("suspicious" if (is_hidden or is_volatile) else "info")
        return {
            "category": "file",
            "action": act,
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {"type": "file", "path": fpath, "details": {"syscall": syscall_name, "flags": flags}},
            "tags": tags,
            "severity": severity,
            "source": "strace",
        }

    # 3b. rename / renameat / renameat2 — ransomware extension rename & staging telemetry
    m_ren = _STRACE_RENAME_RE.match(body)
    if m_ren:
        syscall_name, old_path, new_path = m_ren.group(1), m_ren.group(2), m_ren.group(3)
        if old_path.startswith("/tmp/.malvim_trace") or new_path.startswith("/tmp/.malvim_trace"):
            return None
        is_ransom_ext = new_path.lower().endswith(RANSOMWARE_EXTS)
        is_canary = Path(old_path) in CANARY_FILES or Path(old_path.replace("/home/ubuntu", "/root")) in CANARY_FILES
        is_hidden = os.path.basename(new_path).startswith(".")
        is_volatile = any(p.startswith(pref) for p in (old_path, new_path) for pref in ("/tmp/", "/dev/shm/", "/var/tmp/"))
        tags = ["file:rename", "syscall:strace"]
        severity = "info"
        if is_ransom_ext or is_canary:
            tags.extend(["ransomware", "T1486"])
            severity = "malicious"
        elif is_hidden:
            tags.extend(["T1564.001", "defense-evasion"])
            severity = "suspicious"
        elif is_volatile:
            tags.append("staging:tmp")
            severity = "suspicious"
        return {
            "category": "file",
            "action": "rename",
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {
                "type": "file",
                "path": new_path,
                "details": {"syscall": syscall_name, "old_path": old_path, "new_path": new_path},
            },
            "tags": tags,
            "severity": severity,
            "source": "strace",
        }

    # 4. unlink / unlinkat
    m_unl = _STRACE_UNLINK_RE.match(body)
    if m_unl:
        syscall_name, fpath = m_unl.group(1), m_unl.group(2)
        if fpath.startswith("/tmp/.malvim_trace"):
            return None
        return {
            "category": "file",
            "action": "delete",
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {"type": "file", "path": fpath, "details": {"syscall": syscall_name}},
            "tags": ["file:delete", "syscall:strace"],
            "severity": "suspicious" if os.path.basename(fpath).startswith(".") else "info",
            "source": "strace",
        }

    # 5. chmod / fchmodat
    m_chm = _STRACE_CHMOD_RE.match(body)
    if m_chm:
        syscall_name, fpath, mode_str = m_chm.group(1), m_chm.group(2), m_chm.group(3).strip()
        if fpath.startswith("/tmp/.malvim_trace"):
            return None
        return {
            "category": "file",
            "action": "chmod",
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {"type": "file", "path": fpath, "details": {"syscall": syscall_name, "mode": mode_str}},
            "tags": ["file:chmod", "T1222.002", "syscall:strace"],
            "severity": "suspicious",
            "source": "strace",
        }

    # 6. mprotect (RWX allocation)
    m_mp = _STRACE_MPROTECT_RE.match(body)
    if m_mp:
        addr, size_str, prot = m_mp.group(1), m_mp.group(2), m_mp.group(3)
        if "PROT_WRITE" in prot and "PROT_EXEC" in prot:
            return {
                "category": "memory",
                "action": "rwx_alloc",
                "timestamp_ns": now_ns,
                "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
                "target": {
                    "type": "memory",
                    "path": addr,
                    "details": {"syscall": "mprotect", "addr": addr, "size": int(size_str), "prot": prot},
                },
                "tags": ["memory:rwx", "T1055", "syscall:strace"],
                "severity": "malicious",
                "source": "strace",
            }
        return None

    # 7. memfd_create (fileless ELF memory execution)
    m_mfd = _STRACE_MEMFD_RE.match(body)
    if m_mfd:
        name = m_mfd.group(1)
        return {
            "category": "memory",
            "action": "memfd_create",
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {
                "type": "memory",
                "path": name or "anon_memfd",
                "details": {"syscall": "memfd_create"},
            },
            "tags": ["fileless", "T1620", "syscall:strace"],
            "severity": "malicious",
            "source": "strace",
        }

    # 8. ptrace (anti-debug / process injection)
    m_pt = _STRACE_PTRACE_RE.match(body)
    if m_pt:
        req = m_pt.group(1)
        return {
            "category": "process",
            "action": "ptrace",
            "timestamp_ns": now_ns,
            "actor": {"pid": traced_pid, "ppid": ppid, "exe": actor_exe},
            "target": {
                "type": "process",
                "details": {"syscall": "ptrace", "request": req, "target_pid": m_pt.group(2) or ""},
            },
            "tags": ["T1055.008", "anti-debug", "syscall:strace"],
            "severity": "malicious",
            "source": "strace",
        }

    return None


class StraceStreamParser:
    """Stateful line assembler rejoining strace <unfinished ...>/<resumed> multi-process lines and lineage."""

    def __init__(self, sample_pid: int = 0, sample_exe: str = "") -> None:
        self.sample_pid = sample_pid
        self.sample_exe = sample_exe
        self._pending: dict[int, str] = {}
        self.pid_parents: dict[int, int] = {}
        self.pid_exes: dict[int, str] = {}
        if sample_pid and sample_exe:
            self.pid_exes[sample_pid] = sample_exe

    def feed(self, line: str) -> dict[str, Any] | None:
        raw = line.strip()
        if not raw or raw.startswith(("+++ ", "--- ")):
            return None

        traced_pid = self.sample_pid
        body = raw
        m_pid = _STRACE_PID_PREFIX_RE.match(raw)
        if m_pid:
            traced_pid = int(m_pid.group(1) or m_pid.group(2))
            body = m_pid.group(3).strip()

        m_unf = _STRACE_UNFINISHED_RE.match(body)
        if m_unf:
            self._pending[traced_pid] = m_unf.group(1).rstrip()
            return None

        m_res = _STRACE_RESUMED_RE.match(body)
        if m_res:
            prefix = self._pending.pop(traced_pid, "")
            if not prefix:
                return None
            reassembled = f"{traced_pid}  {prefix}{m_res.group(2)}"
            return parse_strace_line(
                reassembled,
                sample_pid=self.sample_pid,
                sample_exe=self.sample_exe,
                pid_parents=self.pid_parents,
                pid_exes=self.pid_exes,
            )

        return parse_strace_line(
            raw,
            sample_pid=self.sample_pid,
            sample_exe=self.sample_exe,
            pid_parents=self.pid_parents,
            pid_exes=self.pid_exes,
        )


NETLINK_CONNECTOR = 11
NLMSG_DONE = 3
_FANOTIFY_HONEY_MARKERS = (
    ".aws/credentials",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    "login data",
    "passwords.kdbx",
    "vault.kdbx",
    "keepass.kdbx",
    "wallet.dat",
)


def _is_synthetic_browser_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    return (
        "/chromium_profile/" in norm
        or norm.startswith(("/tmp/chromium_profile", "/tmp/.chromium", "/tmp/web_detonation", "/tmp/chr_prof", "/dev/shm/chromium"))
    )


class ProcConnectorMonitor:
    """Real-time kernel Netlink Process Connector (CN_IDX_PROC) with TracerPid == 0."""

    def __init__(self, agent: "InGuestAgent") -> None:
        self.agent = agent
        self.active = False
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.pid_parents: dict[int, int] = {}
        self.pid_exes: dict[int, str] = {}

    @staticmethod
    def iter_netlink_messages(data: bytes) -> list[bytes]:
        """Extract cn_msg payload bodies from one or more Netlink packets."""
        bodies: list[bytes] = []
        offset = 0
        total = len(data)
        while offset + 36 <= total:
            nl_len, _nl_type, _nl_flags, _nl_seq, _nl_pid = struct.unpack_from("=IHHII", data, offset)
            if nl_len < 36 or offset + nl_len > total:
                break
            _idx, _val, _cseq, _cack, cn_len, _cflags = struct.unpack_from("=IIIIHH", data, offset + 16)
            body_start = offset + 36
            body_end = min(body_start + cn_len, offset + nl_len)
            if body_end > body_start:
                bodies.append(data[body_start:body_end])
            aligned = (nl_len + 3) & ~3
            offset += aligned if aligned > 0 else total
        return bodies

    def decode_proc_event(self, body: bytes, proc_info_fn=None) -> dict[str, Any] | None:
        """Decode a single kernel proc_event struct and update lineage caches."""
        if len(body) < 16:
            return None
        what, _cpu, _ts_ns = struct.unpack_from("=IIQ", body, 0)
        info_lookup = proc_info_fn or get_proc_info
        now_ns = time.time_ns()

        if what == PROC_EVENT_FORK and len(body) >= 32:
            parent_pid, _parent_tgid, child_pid, _child_tgid = struct.unpack_from("=IIII", body, 16)
            if child_pid > 0 and parent_pid > 0:
                self.pid_parents[child_pid] = parent_pid
                if parent_pid in self.agent.tracked_pids:
                    self.agent.tracked_pids.add(child_pid)
            return None

        if what == PROC_EVENT_EXEC and len(body) >= 24:
            proc_pid, _proc_tgid = struct.unpack_from("=II", body, 16)
            if proc_pid <= 1 or proc_pid == os.getpid():
                return None
            info = info_lookup(proc_pid)
            exe = str(info.get("exe") or "")
            cmdline = str(info.get("cmdline") or "")
            comm = str(info.get("comm") or "")
            if not exe and not cmdline:
                return None
            if comm.startswith(("kworker", "ksoftirqd", "rcu_", "migration", "cpuhp", "kthreadd", "idle_inject")):
                return None
            if _is_infra_agent_process(exe, cmdline):
                return None
            ppid = int(info.get("ppid") or 0) or self.pid_parents.get(proc_pid, 0)
            if len(self.pid_exes) > 4096:
                self.pid_exes.clear()
            self.pid_exes[proc_pid] = exe
            if len(self.agent._recent_pid_meta) > 1024:
                self.agent._recent_pid_meta.clear()
            self.agent._recent_pid_meta[proc_pid] = {"exe": exe, "cmdline": cmdline, "ppid": ppid}

            is_tracked = proc_pid in self.agent.tracked_pids or ppid in self.agent.tracked_pids
            if is_tracked:
                self.agent.tracked_pids.add(proc_pid)

            self.agent._kernel_seen_execs.add((proc_pid, exe))
            is_interactive_probe = (
                ppid == os.getpid()
                and not is_tracked
                and not self.agent.sample_path.exists()
            )
            volatile_hit = any(tok in exe or tok in cmdline for tok in ("/tmp/", "/dev/shm/", "/var/tmp/"))
            is_mal = (not is_interactive_probe) and (is_tracked or volatile_hit)
            tags = ["process:spawn", "kernel:proc_connector"]
            if volatile_hit:
                tags.append("staging:tmp")
            return {
                "category": "process",
                "action": "execve",
                "timestamp_ns": now_ns,
                "actor": {
                    "pid": proc_pid,
                    "ppid": ppid,
                    "exe": exe,
                    "cmdline": cmdline,
                },
                "target": {"type": "process", "path": exe},
                "tags": tags,
                "severity": "suspicious" if is_mal else "clean",
                "source": "kernel_proc_connector",
            }

        if what == PROC_EVENT_EXIT and len(body) >= 40:
            proc_pid, _proc_tgid, exit_code, exit_sig, parent_pid, _parent_tgid = struct.unpack_from("=IIIIII", body, 16)
            exe = self.pid_exes.pop(proc_pid, "")
            self.pid_parents.pop(proc_pid, None)
            if not exe or _is_infra_agent_process(exe, ""):
                return None
            return {
                "category": "process",
                "action": "exit",
                "timestamp_ns": now_ns,
                "actor": {"pid": proc_pid, "ppid": parent_pid, "exe": exe},
                "target": {
                    "type": "process",
                    "details": {"exit_code": exit_code, "exit_signal": exit_sig},
                },
                "tags": ["process:exit", "kernel:proc_connector"],
                "severity": "info",
                "source": "kernel_proc_connector",
            }

        return None

    def start(self) -> bool:
        """Bind AF_NETLINK NETLINK_CONNECTOR CN_IDX_PROC and listen asynchronously."""
        if self._thread and self._thread.is_alive():
            return self.active
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
            sock.bind((os.getpid(), CN_IDX_PROC))
            nl_hdr = struct.pack("=IHHII", 40, NLMSG_DONE, 0, 0, os.getpid())
            cn_hdr = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0)
            op = struct.pack("=I", PROC_CN_MCAST_LISTEN)
            sock.send(nl_hdr + cn_hdr + op)
            sock.settimeout(0.4)
            self._sock = sock
            self.active = True
        except Exception as err:
            logger.debug("ProcConnectorMonitor unavailable: %s", err)
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            self.active = False
            return False

        self._thread = threading.Thread(target=self._run, daemon=True, name="proc_connector")
        self._thread.start()
        return True

    def _run(self) -> None:
        ready_gate = getattr(self.agent, "_ready_emitted", None)
        if ready_gate is not None:
            ready_gate.wait(timeout=2.0)
        while self.agent.running and self._sock:
            try:
                data = self._sock.recv(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                continue
            for body in self.iter_netlink_messages(data):
                ev = self.decode_proc_event(body)
                if ev:
                    self.agent.channel.emit(ev)

    def stop(self) -> None:
        self.active = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None


class FanotifyMonitor:
    """Zero-dependency ctypes Linux fanotify sensor catching O_RDONLY decoy reads & canary writes."""

    FAN_CLASS_NOTIF = 0x0
    FAN_CLOEXEC = 0x1
    FAN_NONBLOCK = 0x2
    FAN_MARK_ADD = 0x1
    FAN_ACCESS = 0x1
    FAN_MODIFY = 0x2
    FAN_CLOSE_WRITE = 0x8
    FAN_OPEN = 0x20
    FAN_EVENT_ON_CHILD = 0x08000000
    AT_FDCWD = -100
    _STRUCT_FMT = "=IBBHQii"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)

    def __init__(self, agent: "InGuestAgent") -> None:
        self.agent = agent
        self.active = False
        self._fd: int = -1
        self._thread: threading.Thread | None = None
        self._libc = None

    def _init_libc(self):
        if self._libc is not None:
            return self._libc
        libc = ctypes.CDLL(None, use_errno=True)
        self._libc = libc
        return libc

    def _fanotify_init(self, flags: int, event_f_flags: int) -> int:
        libc = self._init_libc()
        if hasattr(libc, "fanotify_init"):
            libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
            libc.fanotify_init.restype = ctypes.c_int
            return int(libc.fanotify_init(flags, event_f_flags))
        if hasattr(libc, "syscall"):
            libc.syscall.restype = ctypes.c_long
            return int(libc.syscall(ctypes.c_long(300), ctypes.c_uint(flags), ctypes.c_uint(event_f_flags)))
        return -1

    def _fanotify_mark(self, fd: int, flags: int, mask: int, dirfd: int, path_bytes: bytes) -> int:
        libc = self._init_libc()
        if hasattr(libc, "fanotify_mark"):
            libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
            libc.fanotify_mark.restype = ctypes.c_int
            return int(libc.fanotify_mark(fd, flags, mask, dirfd, path_bytes))
        if hasattr(libc, "syscall"):
            libc.syscall.restype = ctypes.c_long
            return int(
                libc.syscall(
                    ctypes.c_long(301),
                    ctypes.c_int(fd),
                    ctypes.c_uint(flags),
                    ctypes.c_uint64(mask),
                    ctypes.c_int(dirfd),
                    ctypes.c_char_p(path_bytes),
                )
            )
        return -1

    def start(self) -> bool:
        """Initialize fanotify fd and mark Honey-Vault, canary, and volatile directories."""
        if self._thread and self._thread.is_alive():
            return self.active
        try:
            fd = self._fanotify_init(
                self.FAN_CLASS_NOTIF | self.FAN_NONBLOCK | self.FAN_CLOEXEC,
                os.O_RDONLY | getattr(os, "O_LARGEFILE", 0o100000),
            )
            if fd < 0:
                self.active = False
                return False

            decoy_dirs = [
                Path("/root/.aws"),
                Path("/root/.ssh"),
                Path("/root/Documents"),
                Path("/root/Desktop"),
                Path("/root/.config/google-chrome"),
                Path("/home/ubuntu/.aws"),
                Path("/home/ubuntu/.ssh"),
                Path("/home/ubuntu/Documents"),
                Path("/home/ubuntu/Desktop"),
                Path("/home/ubuntu/.config/google-chrome"),
            ]
            decoy_mask = (
                self.FAN_OPEN | self.FAN_ACCESS | self.FAN_MODIFY | self.FAN_CLOSE_WRITE | self.FAN_EVENT_ON_CHILD
            )
            volatile_mask = self.FAN_CLOSE_WRITE | self.FAN_MODIFY | self.FAN_EVENT_ON_CHILD

            marked = 0
            for d in decoy_dirs:
                if d.exists():
                    if self._fanotify_mark(fd, self.FAN_MARK_ADD, decoy_mask, self.AT_FDCWD, str(d).encode()) == 0:
                        marked += 1
            for d in (Path("/tmp"), Path("/dev/shm"), Path("/var/tmp")):
                if d.exists():
                    if self._fanotify_mark(fd, self.FAN_MARK_ADD, volatile_mask, self.AT_FDCWD, str(d).encode()) == 0:
                        marked += 1

            if marked == 0:
                os.close(fd)
                self.active = False
                return False

            self._fd = fd
            self.active = True
            self._thread = threading.Thread(target=self._run, daemon=True, name="fanotify_sensor")
            self._thread.start()
            return True
        except Exception as err:
            logger.debug("FanotifyMonitor unavailable: %s", err)
            if self._fd >= 0:
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = -1
            self.active = False
            return False

    def parse_fanotify_events(
        self,
        buf: bytes,
        fd_path_resolver=None,
        fd_closer=None,
        proc_info_fn=None,
    ) -> list[dict[str, Any]]:
        """Decode fanotify_event_metadata records while guaranteeing metadata.fd cleanup."""
        events: list[dict[str, Any]] = []
        offset = 0
        total = len(buf)
        resolver = fd_path_resolver or (lambda mfd: os.readlink(f"/proc/self/fd/{mfd}"))
        closer = fd_closer or os.close
        info_lookup = proc_info_fn or get_proc_info

        while offset + self._STRUCT_SIZE <= total:
            elen, _vers, _resv, mdlen, mask_v, mfd, pid = struct.unpack_from(self._STRUCT_FMT, buf, offset)
            fpath = ""
            try:
                if mfd >= 0:
                    try:
                        fpath = str(resolver(mfd) or "")
                    except Exception:
                        fpath = ""
            finally:
                if mfd >= 0:
                    try:
                        closer(mfd)
                    except OSError:
                        pass

            step = elen if elen >= self._STRUCT_SIZE else self._STRUCT_SIZE
            offset += step

            if fpath.endswith(" (deleted)"):
                fpath = fpath[:-10]
            if not fpath or pid <= 0 or pid == os.getpid():
                continue
            if _is_infra_volatile_path(fpath) or _is_synthetic_browser_path(fpath):
                continue

            info = info_lookup(pid)
            if not info.get("exe") and pid in self.agent._recent_pid_meta:
                cached = self.agent._recent_pid_meta[pid]
                info = {
                    "exe": cached.get("exe", ""),
                    "cmdline": cached.get("cmdline", ""),
                    "ppid": cached.get("ppid", 0),
                }
            exe = str(info.get("exe") or f"pid_{pid}")
            cmdline = str(info.get("cmdline") or "")
            ppid = int(info.get("ppid") or 0)
            if _is_infra_agent_process(exe, cmdline):
                continue

            norm_low = fpath.lower()
            is_write = bool(mask_v & (self.FAN_MODIFY | self.FAN_CLOSE_WRITE))
            is_decoy = any(marker in norm_low for marker in _FANOTIFY_HONEY_MARKERS)
            p_obj = Path(fpath)
            is_canary = p_obj in CANARY_FILES or any(k in p_obj.name.lower() for k in ("payroll_2026", "financials"))
            has_ransom_ext = p_obj.suffix.lower() in RANSOMWARE_EXTS
            now_ns = time.time_ns()

            if is_decoy:
                events.append({
                    "category": "file",
                    "action": "modify" if is_write else "open",
                    "timestamp_ns": now_ns,
                    "actor": {"pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline},
                    "target": {
                        "type": "file",
                        "path": fpath,
                        "details": {"mask": hex(mask_v), "sensor": "fanotify"},
                    },
                    "tags": ["file:fanotify", "honey_vault:breached"],
                    "severity": "malicious",
                    "source": "kernel_fanotify",
                })
            elif (is_write and is_canary) or has_ransom_ext:
                entropy = 0.0
                try:
                    if p_obj.exists():
                        entropy = calc_entropy(p_obj.read_bytes()[:65536])
                except Exception:
                    pass
                events.append({
                    "category": "alert",
                    "action": "ransomware_canary_tripped",
                    "timestamp_ns": now_ns,
                    "actor": {"pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline},
                    "target": {
                        "type": "file",
                        "path": fpath,
                        "details": {
                            "entropy": entropy,
                            "is_canary": is_canary,
                            "has_ransom_ext": has_ransom_ext,
                            "mask": hex(mask_v),
                        },
                    },
                    "tags": ["file:fanotify", "ransomware", "T1486", "data_encrypted"],
                    "severity": "malicious",
                    "source": "kernel_fanotify",
                })
            elif is_write:
                is_hidden = fpath.startswith(("/tmp/.", "/dev/shm/.", "/var/tmp/."))
                events.append({
                    "category": "file",
                    "action": "write",
                    "timestamp_ns": now_ns,
                    "actor": {"pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline},
                    "target": {
                        "type": "file",
                        "path": fpath,
                        "details": {"mask": hex(mask_v), "sensor": "fanotify"},
                    },
                    "tags": ["file:fanotify", "file:created"],
                    "severity": "suspicious" if is_hidden else "info",
                    "source": "kernel_fanotify",
                })

        return events

    def _run(self) -> None:
        while self.agent.running and self._fd >= 0:
            try:
                buf = os.read(self._fd, 8192)
                if not buf:
                    time.sleep(0.05)
                    continue
                for ev in self.parse_fanotify_events(buf):
                    self.agent.channel.emit(ev)
            except BlockingIOError:
                time.sleep(0.05)
            except OSError:
                break
            except Exception:
                time.sleep(0.05)

    def stop(self) -> None:
        self.active = False
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1


class UdpToTcpDnsRelay:
    """Forwards guest UDP DNS queries (port 5353) over TCP to QEMU SLIRP 192.168.100.2:5353."""

    def __init__(self, agent: "InGuestAgent", listen_port: int = 5353, upstream_host: str = "192.168.100.2", upstream_port: int = 5353) -> None:
        self.agent = agent
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.sock: socket.socket | None = None
        self.active = False
        self._thread: threading.Thread | None = None

    @staticmethod
    def _is_controlled_egress() -> bool:
        try:
            cmdline = Path("/proc/cmdline").read_text(encoding="utf-8", errors="ignore")
            if "malvim.net_mode=controlled_egress" in cmdline:
                return True
        except OSError:
            pass
        try:
            fw = Path("/sys/firmware/qemu_fw_cfg/by_name/opt/malvim.net_mode/raw").read_text(encoding="utf-8", errors="ignore").strip()
            if fw == "controlled_egress":
                return True
        except OSError:
            pass
        return False

    def _ensure_resolv_and_ca(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return
        resolv = Path("/etc/resolv.conf")
        try:
            cur = resolv.read_text(encoding="utf-8", errors="ignore") if resolv.exists() else ""
            has_ns = any(line.strip().startswith("nameserver ") for line in cur.splitlines())
            if not has_ns or "nameserver 127.0.0.53" in cur:
                resolv.write_text("nameserver 192.168.100.2\n", encoding="utf-8")
        except OSError:
            pass

        crt_src = Path("/usr/local/share/ca-certificates/malvim-ca.crt")
        pem_dst = Path("/etc/ssl/certs/malvim-ca.pem")
        try:
            if crt_src.exists() and (not pem_dst.exists() or pem_dst.read_bytes() != crt_src.read_bytes()):
                pem_dst.parent.mkdir(parents=True, exist_ok=True)
                pem_dst.write_bytes(crt_src.read_bytes())
        except OSError:
            pass

    def _install_iptables_redirect(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return
        ipt = shutil.which("iptables")
        if not ipt:
            return
        modprobe = shutil.which("modprobe")
        if modprobe:
            subprocess.run([modprobe, "xt_REDIRECT"], capture_output=True, timeout=2.0)
        try:
            # Remove stale direct UDP/TCP DNAT to 192.168.100.2:53 so relay & TCP 5353 sink receive all DNS traffic
            subprocess.run(
                [ipt, "-t", "nat", "-D", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", f"{self.upstream_host}:53"],
                capture_output=True,
                timeout=2.0,
            )
            subprocess.run(
                [ipt, "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", f"{self.upstream_host}:53"],
                capture_output=True,
                timeout=2.0,
            )
            check = subprocess.run([ipt, "-t", "nat", "-S", "OUTPUT"], capture_output=True, text=True, timeout=2.0)
            out_rules = check.stdout or ""
            if f"{self.upstream_host}:{self.upstream_port}" not in out_rules:
                subprocess.run(
                    [ipt, "-t", "nat", "-I", "OUTPUT", "1", "-p", "tcp", "--dport", "53", "!", "-d", "127.0.0.0/8", "-j", "DNAT", "--to-destination", f"{self.upstream_host}:{self.upstream_port}"],
                    capture_output=True,
                    timeout=2.0,
                )
            if f"--to-ports {self.listen_port}" in out_rules or f"127.0.0.1:{self.listen_port}" in out_rules:
                return
            res = subprocess.run(
                [ipt, "-t", "nat", "-I", "OUTPUT", "1", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(self.listen_port)],
                capture_output=True,
                timeout=2.0,
            )
            if res.returncode != 0:
                subprocess.run(["sysctl", "-w", "net.ipv4.conf.all.route_localnet=1"], capture_output=True, timeout=2.0)
                subprocess.run(
                    [ipt, "-t", "nat", "-I", "OUTPUT", "1", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", f"127.0.0.1:{self.listen_port}"],
                    capture_output=True,
                    timeout=2.0,
                )
        except Exception as err:
            logger.debug("UDP DNS iptables setup error: %s", err)

    def _forward_query(self, payload: bytes, client_addr: tuple[str, int]) -> None:
        sock_ref = self.sock
        if not sock_ref or len(payload) < 12:
            return
        try:
            with socket.create_connection((self.upstream_host, self.upstream_port), timeout=3.0) as tcp_sock:
                tcp_sock.sendall(struct.pack(">H", len(payload)) + payload)
                hdr = b""
                while len(hdr) < 2:
                    chunk = tcp_sock.recv(2 - len(hdr))
                    if not chunk:
                        return
                    hdr += chunk
                resp_len = struct.unpack(">H", hdr)[0]
                if resp_len == 0 or resp_len > 4096:
                    return
                resp = b""
                while len(resp) < resp_len:
                    chunk = tcp_sock.recv(resp_len - len(resp))
                    if not chunk:
                        break
                    resp += chunk
                if len(resp) == resp_len and self.sock:
                    self.sock.sendto(resp, client_addr)
        except Exception as err:
            logger.debug("UDP->TCP DNS relay query failed: %s", err)

    def start(self) -> None:
        if self._is_controlled_egress():
            return
        self._ensure_resolv_and_ca()
        if self.active:
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.listen_port))
            sock.settimeout(0.5)
            self.sock = sock
            self._install_iptables_redirect()
            self.active = True
            self._thread = threading.Thread(target=self._run, name="malvim-dns-relay", daemon=True)
            self._thread.start()
        except OSError as err:
            logger.debug("UdpToTcpDnsRelay unavailable: %s", err)
            if self.sock:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None

    def _run(self) -> None:
        while self.agent.running and self.sock:
            try:
                data, addr = self.sock.recvfrom(4096)
                if data:
                    t = threading.Thread(target=self._forward_query, args=(data, addr), daemon=True)
                    t.start()
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                time.sleep(0.05)

    def stop(self) -> None:
        self.active = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def _detect_elf_qemu_user(target_path: Path) -> tuple[str | None, dict[str, Any] | None]:
    """Inspect ELF e_machine/EI_DATA and return matching qemu-user emulator binary + metadata for foreign ELFs."""
    try:
        with open(target_path, "rb") as fh:
            hdr = fh.read(20)
    except OSError:
        return None, None

    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return None, None

    ei_class = hdr[4]
    ei_data = hdr[5]
    bitness = 64 if ei_class == 2 else 32
    endian = "big" if ei_data == 2 else "little"
    fmt = ">" if endian == "big" else "<"
    e_machine = struct.unpack_from(f"{fmt}H", hdr, 18)[0]

    host_machine = (os.uname().machine or "").lower()
    if e_machine == 0x28:
        return "qemu-arm", {"arch": "arm", "bitness": bitness, "endianness": endian, "emulator": "qemu-arm"}
    if e_machine == 0xB7:
        if host_machine in ("aarch64", "arm64"):
            return None, {"arch": "arm64", "bitness": 64, "endianness": endian, "emulator": None}
        return "qemu-aarch64", {"arch": "arm64", "bitness": 64, "endianness": endian, "emulator": "qemu-aarch64"}
    if e_machine == 0x08:
        emu = "qemu-mips" if endian == "big" else "qemu-mipsel"
        return emu, {"arch": "mips" if endian == "big" else "mipsel", "bitness": bitness, "endianness": endian, "emulator": emu}
    if e_machine == 0x03:
        return "qemu-i386", {"arch": "x86", "bitness": 32, "endianness": endian, "emulator": "qemu-i386"}
    if e_machine == 0x3E:
        return None, {"arch": "x86_64", "bitness": 64, "endianness": endian, "emulator": None}
    return None, None


def _list_available_qemu_user_emulators() -> dict[str, str]:
    """Return map of installed cross-architecture qemu-user binaries inside guest."""
    avail: dict[str, str] = {}
    for arch, binary in (
        ("arm", "qemu-arm"),
        ("arm64", "qemu-aarch64"),
        ("mips", "qemu-mips"),
        ("mipsel", "qemu-mipsel"),
        ("x86", "qemu-i386"),
    ):
        found = shutil.which(binary)
        if not found:
            cand = Path("/usr/bin") / binary
            if cand.exists() and os.access(cand, os.X_OK):
                found = str(cand)
        if found:
            avail[arch] = found
    return avail


def _is_gui_browser_target(target_path: Path, display_name: str) -> bool:
    """Return True if target launches a GUI browser / X11 app that should not be covered by a log xterm."""
    name_low = target_path.name.lower()
    disp_low = display_name.lower()
    if (
        name_low in ("url_launcher.sh", "url_target.sh")
        or "url_launcher" in disp_low
        or "url_target" in disp_low
    ):
        return True
    try:
        head = target_path.read_text(encoding="utf-8", errors="ignore")[:1500]
        if "DISPLAY=:0" in head or "chromium" in head or "OPENWARE_URL_DETONATION" in head:
            return True
    except OSError:
        pass
    return False


class InGuestAgent:
    """Main in-guest sensor and execution runner."""

    def __init__(
        self,
        channel: VirtIOChannel,
        sample_path: Path | None = None,
        auto_detonate: bool = True,
        trace_mode: str | None = None,
    ):
        self.channel = channel
        self.sample_path = sample_path or Path(os.environ.get("MALVIM_SAMPLE_PATH", DEFAULT_SAMPLE_PATH))
        self.auto_detonate = auto_detonate
        raw_mode = (trace_mode or os.environ.get("MALVIM_TRACE_MODE", "strace")).lower().strip()
        self.trace_mode = raw_mode if raw_mode in ("strace", "tracerless") else "strace"
        self.running = False
        self.known_files: dict[Path, float] = {}
        self.tracked_pids: set[int] = set()
        self._detonated_keys: set[tuple[str, str]] = set()
        self._strace_seen_execs: set[tuple[int, str]] = set()
        self._kernel_seen_execs: set[tuple[int, str]] = set()
        self._recent_pid_meta: dict[int, dict[str, Any]] = {}
        self._ready_emitted = threading.Event()
        self.proc_connector = ProcConnectorMonitor(self)
        self.fanotify = FanotifyMonitor(self)
        self.dns_relay = UdpToTcpDnsRelay(self)

    def _detect_transparent_nat(self) -> bool:
        """Check whether guest OUTPUT NAT redirection to 192.168.100.2 is active."""
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return False
        ipt = shutil.which("iptables")
        if not ipt:
            return False
        try:
            res = subprocess.run(
                [ipt, "-t", "nat", "-S", "OUTPUT"],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            return res.returncode == 0 and "192.168.100.2:4444" in (res.stdout or "")
        except Exception:
            return False

    def send_handshake(self) -> None:
        uname = os.uname()
        nat_active = self._detect_transparent_nat()
        sensors_state = {
            "proc_connector": bool(self.proc_connector.active),
            "fanotify": bool(self.fanotify.active),
        }
        qemu_emulators = _list_available_qemu_user_emulators()
        event = {
            "category": "system",
            "action": "ready",
            "timestamp_ns": time.time_ns(),
            "actor": {
                "pid": os.getpid(),
                "ppid": os.getppid(),
                "exe": sys.executable,
                "cmdline": " ".join(sys.argv),
            },
            "target": {
                "type": "system",
                "details": {
                    "runtime": "python3",
                    "transparent_nat": nat_active,
                    "trace_mode": self.trace_mode,
                    "proc_connector": sensors_state["proc_connector"],
                    "fanotify": sensors_state["fanotify"],
                    "sensors": sensors_state,
                    "qemu_user_emulators": qemu_emulators,
                    "sysname": uname.sysname,
                    "release": uname.release,
                    "version": uname.version,
                    "machine": uname.machine,
                },
            },
            "tags": ["agent:ready", "runtime:python3", "kernel:" + uname.release],
            "severity": "info",
            "source": "virtio_serial",
        }
        self.channel.emit(event)

        # Emit dedicated agent:status telemetry on real VirtIO/guest boots (skip --socket unit harness)
        if not self.channel.socket_path:
            self.channel.emit({
                "type": "agent:status",
                "category": "system",
                "action": "status",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {
                    "type": "system",
                    "details": {
                        "runtime": "python3",
                        "transparent_nat": nat_active,
                        "trace_mode": self.trace_mode,
                        "proc_connector": sensors_state["proc_connector"],
                        "fanotify": sensors_state["fanotify"],
                        "sensors": sensors_state,
                        "qemu_user_emulators": qemu_emulators,
                    },
                },
                "tags": ["agent:status", "transparent_nat:active" if nat_active else "transparent_nat:inactive"],
                "severity": "info",
                "source": "virtio_serial",
            })

    def _iter_watch_files(self) -> list[Path]:
        """Collect watched files up to depth 3 inside volatile/canary dirs without following infra trees."""
        found: list[Path] = []
        for root in WATCH_DIRS:
            try:
                if not root.exists():
                    continue
                stack: list[tuple[Path, int]] = [(root, 0)]
                while stack:
                    cur, depth = stack.pop()
                    try:
                        entries = list(cur.iterdir())
                    except Exception:
                        continue
                    for entry in entries:
                        if _is_infra_volatile_path(entry):
                            continue
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_file():
                                found.append(entry)
                            elif entry.is_dir() and depth < 2:
                                stack.append((entry, depth + 1))
                        except Exception:
                            continue
            except Exception:
                continue
        return found

    def seed_decoys(self) -> None:
        """Ensure Honey-Vault and Ransomware Canary decoys exist in guest user homes before execution."""
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return
        homes = [Path("/root")]
        ubuntu_home = Path("/home/ubuntu")
        if ubuntu_home.exists():
            homes.append(ubuntu_home)
        for home in homes:
            try:
                aws_cred = home / ".aws" / "credentials"
                if not aws_cred.exists():
                    aws_cred.parent.mkdir(parents=True, exist_ok=True)
                    aws_cred.write_text(
                        "[default]\n"
                        "aws_access_key_id = AKIAIOSFODNN7CANARY\n"
                        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY\n"
                        "region = us-east-1\n",
                        encoding="utf-8",
                    )
                    os.chmod(aws_cred, 0o600)
                docs = home / "Documents"
                docs.mkdir(parents=True, exist_ok=True)
                fin = docs / "financials.xlsx"
                if not fin.exists() and not list(docs.glob("financials.xlsx.*")):
                    fin.write_bytes(
                        b"PK\x03\x04Canary Corporate Financials 2026 - Confidential\n"
                        b"Q1 Revenue: $4,250,000\nPayroll Batch ID: FIN-2026-Q1\n"
                    )
                desk = home / "Desktop"
                desk.mkdir(parents=True, exist_ok=True)
                payroll = desk / "payroll_2026.docx"
                if not payroll.exists() and not list(desk.glob("payroll_2026.docx.*")):
                    payroll.write_bytes(
                        b"PK\x03\x04Confidential Executive Payroll 2026\nEmployee Count: 142\n"
                    )
            except Exception as err:
                logger.debug("Decoy seed skipped for %s: %s", home, err)

    def _snapshot_known_files(self) -> None:
        """Record initial mtime baseline so pre-existing cloaking/canary files do not fire on boot."""
        for entry in self._iter_watch_files():
            try:
                self.known_files[entry] = entry.stat().st_mtime
            except Exception:
                pass

    def scan_volatile_files(self) -> None:
        """Scan volatile staging & canary directories for new files, drops, or modifications."""
        import base64

        current_files: dict[Path, float] = {}
        for entry in self._iter_watch_files():
            try:
                mtime = entry.stat().st_mtime
                current_files[entry] = mtime
                is_new = entry not in self.known_files
                was_modified = entry in self.known_files and self.known_files[entry] != mtime

                if is_new or was_modified:
                    self.known_files[entry] = mtime
                    is_canary = entry in CANARY_FILES or any(k in entry.name.lower() for k in ("payroll_2026", "financials"))
                    has_ransom_ext = entry.suffix.lower() in RANSOMWARE_EXTS

                    # Entropy inspection for canaries or suspected encrypted files
                    entropy = 0.0
                    fsize = entry.stat().st_size
                    try:
                        if fsize > 0 and (is_canary or has_ransom_ext):
                            sample_chunk = entry.read_bytes()[:65536]
                            entropy = calc_entropy(sample_chunk)
                    except Exception:
                        pass

                    is_ransomware = has_ransom_ext or (is_canary and (entropy >= 7.5 or was_modified))

                    if is_ransomware:
                        self.channel.emit({
                            "category": "alert",
                            "action": "ransomware_canary_tripped",
                            "timestamp_ns": time.time_ns(),
                            "actor": {"pid": os.getpid(), "exe": "guest.agent"},
                            "target": {
                                "type": "file",
                                "path": str(entry),
                                "details": {
                                    "size": fsize,
                                    "entropy": entropy,
                                    "is_canary": is_canary,
                                    "has_ransom_ext": has_ransom_ext,
                                },
                            },
                            "tags": ["ransomware", "T1486", "data_encrypted", "T1490", "inhibit_system_recovery"],
                            "severity": "malicious",
                            "source": "virtio_serial",
                        })
                    else:
                        details: dict[str, Any] = {"size": fsize}
                        entry_str = str(entry)
                        if (
                            entry != self.sample_path
                            and fsize > 0
                            and fsize <= 262144
                            and entry_str.startswith(("/tmp/", "/dev/shm/", "/var/tmp/"))
                        ):
                            try:
                                details["content_b64"] = base64.b64encode(entry.read_bytes()).decode("ascii")
                            except Exception:
                                pass
                        self.channel.emit({
                            "category": "file",
                            "action": "write",
                            "timestamp_ns": time.time_ns(),
                            "actor": {"pid": os.getpid(), "exe": "guest.agent"},
                            "target": {
                                "type": "file",
                                "path": entry_str,
                                "details": details,
                            },
                            "tags": ["file:created"],
                            "severity": "suspicious" if entry_str.startswith(("/tmp/.", "/dev/shm/.", "/var/tmp/.")) else "info",
                            "source": "virtio_serial",
                        })
            except (FileNotFoundError, PermissionError):
                pass

        # Detect unlinked files
        for old_file in list(self.known_files.keys()):
            if _is_infra_volatile_path(old_file):
                self.known_files.pop(old_file, None)
                continue
            if old_file not in current_files and not old_file.exists():
                del self.known_files[old_file]
                is_canary = old_file in CANARY_FILES or any(k in old_file.name.lower() for k in ("payroll_2026", "financials"))
                if is_canary:
                    self.channel.emit({
                        "category": "alert",
                        "action": "ransomware_canary_tripped",
                        "timestamp_ns": time.time_ns(),
                        "actor": {"pid": os.getpid(), "exe": "guest.agent"},
                        "target": {"type": "file", "path": str(old_file), "details": {"reason": "canary_deleted"}},
                        "tags": ["ransomware", "T1486", "data_encrypted", "T1490", "inhibit_system_recovery"],
                        "severity": "malicious",
                        "source": "virtio_serial",
                    })
                else:
                    self.channel.emit({
                        "category": "file",
                        "action": "unlink",
                        "timestamp_ns": time.time_ns(),
                        "actor": {"pid": os.getpid(), "exe": "guest.agent"},
                        "target": {"type": "file", "path": str(old_file)},
                        "tags": ["file:deleted"],
                        "severity": "suspicious",
                        "source": "virtio_serial",
                    })

    def _stream_process_output(
        self,
        proc: subprocess.Popen,
        target_path: Path,
        tty_out: Any,
        command_name: str,
        exec_log: Any = None,
    ) -> None:
        """Stream sample stdout/stderr to tty_out, X11 mirror log, and VirtIO terminal:output."""
        try:
            if proc.stdout:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    text = line.decode("utf-8", errors="replace")
                    if tty_out:
                        try:
                            tty_out.write(text)
                            tty_out.flush()
                        except Exception:
                            pass
                    if exec_log:
                        try:
                            exec_log.write(text)
                            exec_log.flush()
                        except Exception:
                            pass
                    self.channel.emit({
                        "category": "terminal",
                        "action": "output",
                        "timestamp_ns": time.time_ns(),
                        "actor": {"pid": proc.pid, "exe": str(target_path)},
                        "target": {"type": "stream", "path": str(target_path)},
                        "details": {
                            "stdout": text,
                            "stderr": "",
                            "exit_code": None,
                            "command": command_name,
                        },
                        "severity": "info",
                        "source": "in_guest_runtime",
                    })
        except Exception as err:
            logger.debug("Error streaming process output: %s", err)
        finally:
            try:
                proc.poll()
                exit_code = proc.returncode if proc.returncode is not None else 0
            except Exception:
                exit_code = 0
            if exec_log:
                try:
                    exec_log.write(f"\n[+] Execution exited (code={exit_code})\n")
                    exec_log.flush()
                    exec_log.close()
                except Exception:
                    pass
            self.channel.emit({
                "category": "terminal",
                "action": "output",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": proc.pid, "exe": str(target_path)},
                "target": {"type": "stream", "path": str(target_path)},
                "details": {
                    "stdout": "",
                    "stderr": "",
                    "exit_code": exit_code,
                    "command": command_name,
                },
                "severity": "info",
                "source": "in_guest_runtime",
            })

    def _build_traced_command(
        self,
        target_path: Path,
        trace_mode: str | None = None,
    ) -> tuple[list[str], str, Path | None, bool]:
        """Build shell execution command wrapped with qemu-user (if foreign ELF) and strace unless tracerless."""
        sh_bin = "/bin/bash" if Path("/bin/bash").exists() else "/bin/sh"
        ext = target_path.suffix.lower()
        quoted_target = shlex.quote(str(target_path))
        if ext in (".sh", ".bash"):
            exec_part = f"{sh_bin} {quoted_target}"
        elif ext == ".py":
            exec_part = f"{sys.executable} {quoted_target}"
        else:
            qemu_bin_name, _arch_meta = _detect_elf_qemu_user(target_path)
            qemu_bin = shutil.which(qemu_bin_name) if qemu_bin_name else None
            if not qemu_bin and qemu_bin_name:
                cand_q = Path("/usr/bin") / qemu_bin_name
                if cand_q.exists() and os.access(cand_q, os.X_OK):
                    qemu_bin = str(cand_q)
            if qemu_bin:
                exec_part = f"{shlex.quote(qemu_bin)} {quoted_target}"
            else:
                exec_part = quoted_target

        resolved_mode = (trace_mode or self.trace_mode or "strace").lower().strip()
        trace_log: Path | None = None
        strace_bin = shutil.which("strace") if resolved_mode != "tracerless" else None

        if strace_bin and resolved_mode != "tracerless":
            trace_log = Path(f"/tmp/.malvim_trace_{time.time_ns()}.log")
            try:
                trace_log.unlink(missing_ok=True)
            except OSError:
                pass
            traced_exec = (
                f"{strace_bin} -f -qq -s 256 "
                "-e trace=execve,clone,clone3,fork,vfork,connect,open,openat,"
                "rename,renameat,renameat2,unlink,unlinkat,chmod,fchmodat,mprotect,ptrace,memfd_create "
                f"-o {shlex.quote(str(trace_log))} {exec_part}"
            )
            has_strace = True
        else:
            traced_exec = exec_part
            trace_log = None
            has_strace = False

        banner_finish = "\\n\\033[1;32m[+] [OPENWARE] Execution complete (Exit: $?). Dropping to interactive shell for analysis.\\033[0m\\n"
        if Path("/dev/tty0").exists():
            interactive_shell = f"exec {sh_bin} -i < /dev/tty0 > /dev/tty0 2>&1"
        elif Path("/dev/console").exists():
            interactive_shell = f"exec {sh_bin} -i < /dev/console > /dev/console 2>&1"
        else:
            interactive_shell = f"exec {sh_bin} -i"

        wrapped_script = f"{traced_exec}; RET=$?; echo -e \"{banner_finish}\"; {interactive_shell}"
        return [sh_bin, "-c", wrapped_script], exec_part, trace_log, has_strace

    def _launch_traced_target(
        self,
        target_path: Path,
        display_name: str,
        trace_mode: str | None = None,
    ) -> subprocess.Popen[bytes]:
        """Spawn target under strace or tracerless kernel telemetry, stream output, and emit sample_root."""
        resolved_mode = (trace_mode or self.trace_mode or "strace").lower().strip()
        cmd, exec_part, trace_log, has_strace = self._build_traced_command(target_path, trace_mode=resolved_mode)

        tty_out = None
        for dev in ("/dev/tty0", "/dev/console", "/dev/tty1"):
            try:
                tty_out = open(dev, "w")
                break
            except Exception:
                continue

        telemetry_desc = (
            "Kernel strace + live terminal telemetry active"
            if has_strace
            else "Tracerless kernel ProcConnector + fanotify active (TracerPid=0)"
        )
        banner = (
            "\033[1;36m===================================================================\033[0m\n"
            f"\033[1;32m>>> [OPENWARE] DETONATING: {display_name} <<<\033[0m\n"
            f"\033[1;33m>>> {telemetry_desc}. Interactive shell on exit. <<<\033[0m\n"
            "\033[1;36m===================================================================\033[0m\n\n"
        )
        if tty_out:
            try:
                tty_out.write("\033[2J\033[H" + banner)
                tty_out.flush()
            except Exception:
                pass

        exec_log = None
        try:
            exec_log = open("/tmp/.malvim_exec.log", "a", encoding="utf-8", errors="replace")
            exec_log.write(banner)
            exec_log.flush()
        except Exception:
            exec_log = None

        if not _is_gui_browser_target(target_path, display_name) and shutil.which("xterm"):
            def _open_x11_console() -> None:
                deadline = time.monotonic() + 10.0
                while self.running and time.monotonic() < deadline:
                    if Path("/tmp/.X11-unix/X0").exists():
                        time.sleep(0.7)
                        try:
                            subprocess.Popen(
                                [
                                    "xterm",
                                    "-title",
                                    f"Live Detonation: {display_name}",
                                    "-geometry",
                                    "116x32+24+24",
                                    "-e",
                                    "/bin/sh",
                                    "-c",
                                    "tail -n +1 -f /tmp/.malvim_exec.log",
                                ],
                                env={**os.environ, "DISPLAY": ":0", "HOME": "/root"},
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                start_new_session=True,
                            )
                        except Exception:
                            pass
                        return
                    time.sleep(0.2)

            threading.Thread(
                target=_open_x11_console,
                daemon=True,
                name="x11_exec_console",
            ).start()

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd="/tmp",
        )
        self.tracked_pids.add(proc.pid)
        self._strace_seen_execs.add((proc.pid, str(target_path)))
        logger.info("Detonated %s PID: %d (strace=%s)", display_name, proc.pid, has_strace)

        if has_strace and trace_log is not None:
            stop_ev = threading.Event()
            strace_thread = threading.Thread(
                target=self._tail_strace_log,
                args=(trace_log, proc, proc.pid, str(target_path), stop_ev),
                daemon=True,
                name="strace_tailer",
            )
            strace_thread.start()

        self.channel.emit({
            "category": "terminal",
            "action": "output",
            "timestamp_ns": time.time_ns(),
            "actor": {"pid": proc.pid, "exe": str(target_path)},
            "target": {"type": "stream", "path": str(target_path)},
            "details": {
                "stdout": banner,
                "stderr": "",
                "exit_code": None,
                "command": display_name,
            },
            "severity": "info",
            "source": "in_guest_runtime",
        })

        stream_thread = threading.Thread(
            target=self._stream_process_output,
            args=(proc, target_path, tty_out, display_name, exec_log),
            daemon=True,
            name="term_streamer",
        )
        stream_thread.start()

        _qemu_name, arch_meta = _detect_elf_qemu_user(target_path)
        tags = ["sample_root", "execution:entry"]
        target_payload: dict[str, Any] = {"type": "process", "path": str(target_path)}
        if arch_meta:
            target_payload["details"] = arch_meta
            if arch_meta.get("emulator"):
                tags.append(f"arch:{arch_meta['arch']}")
                tags.append("emulation:qemu_user")

        self.channel.emit({
            "category": "process",
            "action": "execve",
            "timestamp_ns": time.time_ns(),
            "actor": {
                "pid": proc.pid,
                "ppid": os.getpid(),
                "exe": str(target_path),
                "cmdline": exec_part,
            },
            "target": target_payload,
            "tags": tags,
            "severity": "malicious",
            "source": "virtio_serial",
        })
        return proc

    def detonate_sample(self) -> None:
        """Stage and detonate target sample under unified strace telemetry wrapper if present."""
        if not self.sample_path.exists():
            return

        logger.info("Found target sample at %s. Staging execution...", self.sample_path)
        try:
            os.chmod(self.sample_path, 0o755)
            self.channel.emit({
                "category": "file",
                "action": "chmod",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {"type": "file", "path": str(self.sample_path), "details": {"mode": "0755"}},
                "tags": ["T1222.002", "staging:chmod"],
                "severity": "suspicious",
                "source": "virtio_serial",
            })
            self._launch_traced_target(self.sample_path, self.sample_path.name)
        except Exception as err:
            logger.error("Failed to detonate sample: %s", err)
            self.channel.emit({
                "category": "system",
                "action": "detonate_error",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {"type": "file", "path": str(self.sample_path), "details": {"error": str(err)}},
                "tags": ["error:detonation"],
                "severity": "info",
                "source": "virtio_serial",
            })

    def _tail_strace_log(
        self,
        trace_log: Path,
        proc: subprocess.Popen[bytes],
        sample_pid: int,
        sample_exe: str,
        stop_event: threading.Event,
    ) -> None:
        """Stream and normalize real-time strace syscall lines without blocking the agent loop."""
        parser = StraceStreamParser(sample_pid=sample_pid, sample_exe=sample_exe)
        deadline = time.monotonic() + 3.0
        while not trace_log.exists():
            if not self.running or stop_event.is_set() or (proc.poll() is not None and time.monotonic() > deadline):
                return
            if time.monotonic() > deadline:
                return
            time.sleep(0.02)

        try:
            with open(trace_log, "r", encoding="utf-8", errors="replace") as tf:
                idle_after_exit = 0
                while self.running and not stop_event.is_set():
                    line = tf.readline()
                    if line:
                        idle_after_exit = 0
                        ev = parser.feed(line)
                        if ev:
                            if ev.get("action") == "execve":
                                key = (int(ev.get("actor", {}).get("pid", 0)), str(ev.get("actor", {}).get("exe", "")))
                                self._strace_seen_execs.add(key)
                            self.channel.emit(ev)
                    else:
                        if proc.poll() is not None:
                            idle_after_exit += 1
                            if idle_after_exit >= 5:
                                break
                        time.sleep(0.03)
        except Exception as err:
            logger.debug("Strace tailer finished with error: %s", err)

    def detonate_payload(
        self,
        name: str,
        content_b64: str,
        force: bool = False,
        target_path_override: Path | None = None,
        trace_mode: str | None = None,
    ) -> None:
        """Drop base64 sample payload to target path, acknowledge host dispatcher, and run."""
        import base64

        target_path = target_path_override if target_path_override is not None else (Path("/tmp") / name)
        try:
            raw_bytes = base64.b64decode(content_b64) if content_b64 else (target_path.read_bytes() if target_path.exists() else b"")
            digest = hashlib.sha256(raw_bytes).hexdigest()
            dedup_key = (str(target_path), digest)

            # Always send explicit ACK immediately so host _payload_dispatcher stops retrying
            if not force and dedup_key in self._detonated_keys:
                logger.info("Ignoring duplicate detonate command for %s (%s)", target_path, digest[:12])
                self.channel.emit({
                    "type": "sample:ack",
                    "category": "system",
                    "action": "ack",
                    "timestamp_ns": time.time_ns(),
                    "actor": {"pid": os.getpid(), "exe": sys.executable},
                    "target": {"type": "file", "path": str(target_path), "details": {"sha256": digest, "duplicate": True}},
                    "tags": ["payload:ack", "payload:dropped"],
                    "severity": "info",
                    "source": "virtio_serial",
                })
                return

            self._detonated_keys.add(dedup_key)

            if target_path_override is None or not target_path.exists():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_bytes(raw_bytes)
                os.chmod(target_path, 0o755)

            self.channel.emit({
                "category": "file",
                "action": "write",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {"type": "file", "path": str(target_path), "details": {"size": len(raw_bytes), "sha256": digest}},
                "tags": ["payload:dropped", "payload:ack"],
                "severity": "suspicious",
                "source": "virtio_serial",
            })
            self.channel.emit({
                "type": "sample:ack",
                "category": "system",
                "action": "ack",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {"type": "file", "path": str(target_path), "details": {"sha256": digest}},
                "tags": ["payload:ack"],
                "severity": "info",
                "source": "virtio_serial",
            })

            # Execute payload via shared telemetry wrapper
            self._launch_traced_target(target_path, name, trace_mode=trace_mode)
        except Exception as err:
            logger.error("Failed to detonate payload: %s", err)

    def kill_process(self, pid: int) -> None:
        """Execute SIGKILL on target PID and emit process:exit event."""
        logger.info("Executing in-flight SIGKILL on PID %d", pid)
        proc_info = get_proc_info(pid)
        try:
            os.kill(pid, signal.SIGKILL)
            time.sleep(0.05)
            self.channel.emit({
                "type": "process:exit",
                "category": "process",
                "action": "exit",
                "timestamp_ns": time.time_ns(),
                "actor": {
                    "pid": pid,
                    "ppid": proc_info.get("ppid", 0),
                    "exe": proc_info.get("exe", f"pid_{pid}"),
                    "cmdline": proc_info.get("cmdline", ""),
                },
                "target": {
                    "type": "process",
                    "details": {"signal": "SIGKILL", "status": "TERMINATED", "killed_by": "analyst"},
                },
                "tags": ["process:killed", "analyst:action"],
                "severity": "suspicious",
                "source": "virtio_serial",
            })
            logger.info("Successfully terminated PID %d", pid)
        except ProcessLookupError:
            logger.warning("PID %d already terminated", pid)
            self.channel.emit({
                "type": "process:exit",
                "category": "process",
                "action": "exit",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": pid, "exe": proc_info.get("exe", f"pid_{pid}")},
                "target": {"type": "process", "details": {"status": "TERMINATED"}},
                "tags": ["process:killed"],
                "severity": "info",
                "source": "virtio_serial",
            })
        except Exception as err:
            logger.error("Error executing SIGKILL on PID %d: %s", pid, err)

    def suspend_process(self, pid: int) -> None:
        """Execute SIGSTOP on target PID to freeze execution."""
        logger.info("Executing SIGSTOP on PID %d", pid)
        try:
            os.kill(pid, signal.SIGSTOP)
            self.channel.emit({
                "type": "process:suspend",
                "category": "process",
                "action": "suspend",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": pid},
                "target": {"type": "process", "details": {"signal": "SIGSTOP", "status": "SUSPENDED"}},
                "tags": ["process:suspended", "analyst:action"],
                "severity": "info",
                "source": "virtio_serial",
            })
            logger.info("Successfully suspended PID %d", pid)
        except Exception as err:
            logger.error("Error executing SIGSTOP on PID %d: %s", pid, err)

    def resume_process(self, pid: int) -> None:
        """Execute SIGCONT on target PID to resume execution."""
        logger.info("Executing SIGCONT on PID %d", pid)
        try:
            os.kill(pid, signal.SIGCONT)
            self.channel.emit({
                "type": "process:resume",
                "category": "process",
                "action": "resume",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": pid},
                "target": {"type": "process", "details": {"signal": "SIGCONT", "status": "RESUMED"}},
                "tags": ["process:resumed", "analyst:action"],
                "severity": "info",
                "source": "virtio_serial",
            })
            logger.info("Successfully resumed PID %d", pid)
        except Exception as err:
            logger.error("Error executing SIGCONT on PID %d: %s", pid, err)

    def kill_process_tree(self, root_pid: int) -> None:
        """Recursively terminate target PID and all its descendant child processes."""
        logger.info("Executing recursive kill_tree on PID %d", root_pid)
        try:
            pids_to_kill = [root_pid]
            try:
                for entry in os.listdir("/proc"):
                    if entry.isdigit():
                        p = int(entry)
                        try:
                            stat_content = Path(f"/proc/{p}/stat").read_text()
                            ppid = int(stat_content.split()[3])
                            if ppid in pids_to_kill and p not in pids_to_kill:
                                pids_to_kill.append(p)
                        except Exception:
                            continue
            except Exception:
                pass

            for p in reversed(pids_to_kill):
                try:
                    os.kill(p, signal.SIGKILL)
                except Exception:
                    pass

            self.channel.emit({
                "type": "process:kill_tree",
                "category": "process",
                "action": "kill_tree",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": root_pid},
                "target": {"type": "process", "details": {"killed_pids": pids_to_kill, "status": "TREE_TERMINATED"}},
                "tags": ["process:kill_tree", "analyst:action"],
                "severity": "warning",
                "source": "virtio_serial",
            })
            logger.info("Successfully killed process tree rooted at %d (total: %d)", root_pid, len(pids_to_kill))
        except Exception as err:
            logger.error("Error executing kill_tree on PID %d: %s", root_pid, err)

    def emit_memory_map(self, pid: int) -> None:
        """Emit parsed memory map segments and flag RWX regions over VirtIO channel."""
        logger.info("Extracting live memory map for PID %d", pid)
        proc_info = get_proc_info(pid)
        segments = get_process_memory_map(pid)
        rwx_count = sum(1 for s in segments if s.get("is_rwx"))
        unbacked_count = sum(1 for s in segments if s.get("is_unbacked"))

        tags = ["memory:map"]
        if rwx_count > 0:
            tags.extend(["memory:rwx_injection", "process-injection", "T1055"])
        if unbacked_count > 0:
            tags.append("memory:unbacked_code")

        self.channel.emit({
            "type": "process:memory_map",
            "category": "process",
            "action": "memory_map",
            "timestamp_ns": time.time_ns(),
            "actor": {"pid": pid, "exe": proc_info.get("exe", f"pid_{pid}")},
            "target": {
                "type": "process",
                "details": {
                    "pid": pid,
                    "segments": segments,
                    "rwx_count": rwx_count,
                    "unbacked_count": unbacked_count,
                },
            },
            "tags": tags,
            "severity": "malicious" if rwx_count > 0 else "info",
            "source": "virtio_serial",
        })

    def dump_memory(self, pid: int, start_addr: str | None = None, size_bytes: int = 1024) -> None:
        """Read memory mapped segment from /proc/<pid>/mem at start_addr and emit memory_dump event."""
        logger.info("Dumping memory for PID %d at %s (%d bytes)", pid, start_addr, size_bytes)
        proc_info = get_proc_info(pid)
        mem_path = Path(f"/proc/{pid}/mem")
        raw_bytes = b""
        read_error = ""

        segments = get_process_memory_map(pid)
        try:
            base_addr = int(start_addr, 16) if start_addr else 0x00400000
        except ValueError:
            base_addr = 0x00400000

        # Clamp read length to the containing mapped region so /proc/<pid>/mem read never crosses an unmapped page
        read_len = max(16, min(size_bytes, 65536))
        for seg in segments:
            try:
                s_int = int(seg["start"], 16)
                e_int = int(seg["end"], 16)
                if s_int <= base_addr < e_int:
                    read_len = max(16, min(read_len, e_int - base_addr))
                    break
            except Exception:
                continue

        if mem_path.exists():
            try:
                with open(mem_path, "rb", buffering=0) as f:
                    f.seek(base_addr)
                    raw_bytes = f.read(read_len)
            except Exception as e:
                read_error = str(e)
                logger.warning("Could not read /proc/%d/mem at 0x%x: %s", pid, base_addr, e)
        else:
            read_error = f"/proc/{pid}/mem not found"

        import base64
        self.channel.emit({
            "type": "process:memory_dump",
            "category": "memory",
            "action": "memory_dump",
            "timestamp_ns": time.time_ns(),
            "actor": {"pid": pid, "exe": proc_info.get("exe", f"pid_{pid}")},
            "target": {
                "type": "memory",
                "details": {
                    "pid": pid,
                    "start_addr": f"0x{base_addr:x}",
                    "requested_start_addr": start_addr or f"0x{base_addr:08X}",
                    "size_bytes": len(raw_bytes),
                    "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                    "source": "guest_proc_mem" if raw_bytes else "unavailable",
                    "error": read_error,
                },
            },
            "tags": ["memory:dump"],
            "severity": "info",
            "source": "virtio_serial",
        })

    def dump_strings(self, pid: int, min_len: int = 4, max_strings: int = 500) -> None:
        """Read memory mapped segments from /proc/<pid>/maps & /proc/<pid>/mem, extract printable strings."""
        logger.info("Extracting live memory strings for PID %d", pid)
        proc_info = get_proc_info(pid)
        extracted: list[str] = []
        seen: set[str] = set()

        maps_path = Path(f"/proc/{pid}/maps")
        mem_path = Path(f"/proc/{pid}/mem")

        if not maps_path.exists():
            logger.warning("Process %d maps not found", pid)
            self.channel.emit({
                "type": "process:strings",
                "category": "process",
                "action": "strings",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": pid, "exe": proc_info.get("exe", f"pid_{pid}")},
                "target": {"type": "memory", "strings": []},
                "tags": ["memory:strings"],
                "severity": "info",
                "source": "virtio_serial",
            })
            return

        import re
        ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}")

        try:
            with open(maps_path, "r", encoding="utf-8", errors="replace") as maps_file:
                maps_lines = maps_file.readlines()

            with open(mem_path, "rb", buffering=0) as mem_file:
                for line in maps_lines:
                    if len(extracted) >= max_strings:
                        break

                    parts = line.strip().split()
                    if len(parts) < 2:
                        continue

                    addr_range, perms = parts[0], parts[1]
                    if not perms.startswith("r"):
                        continue
                    if len(parts) >= 6 and (parts[5].startswith(("[vvar]", "[vdso]", "/dev/"))):
                        continue

                    try:
                        start_str, end_str = addr_range.split("-")
                        start_addr = int(start_str, 16)
                        end_addr = int(end_str, 16)
                        seg_size = end_addr - start_addr

                        read_size = min(seg_size, 512 * 1024)
                        mem_file.seek(start_addr)
                        chunk = mem_file.read(read_size)
                        if not chunk:
                            continue

                        for m in ascii_re.finditer(chunk):
                            val = m.group().decode("latin1", errors="replace").strip()
                            if len(val) >= min_len and val not in seen:
                                seen.add(val)
                                extracted.append(val)
                                if len(extracted) >= max_strings:
                                    break

                        if len(extracted) < max_strings:
                            for m in utf16_re.finditer(chunk):
                                try:
                                    val = m.group().decode("utf-16le", errors="replace").strip()
                                    if len(val) >= min_len and val not in seen:
                                        seen.add(val)
                                        extracted.append(val)
                                        if len(extracted) >= max_strings:
                                            break
                                except Exception:
                                    pass

                    except (OSError, ValueError):
                        continue

        except PermissionError:
            # Fallback for non-root test harness: extract strings from maps & cmdline
            try:
                for line in maps_lines:
                    for m in ascii_re.finditer(line.encode()):
                        val = m.group().decode("latin1", errors="replace").strip()
                        if len(val) >= min_len and val not in seen and not val.startswith(addr_range):
                            seen.add(val)
                            extracted.append(val)
                with open(f"/proc/{pid}/cmdline", "rb") as cf:
                    for m in ascii_re.finditer(cf.read()):
                        val = m.group().decode("latin1", errors="replace").strip()
                        if len(val) >= min_len and val not in seen:
                            seen.add(val)
                            extracted.append(val)
            except Exception:
                pass
        except Exception as err:
            logger.warning("Error reading memory for PID %d: %s", pid, err)

        logger.info("Extracted %d unique strings from PID %d", len(extracted), pid)
        self.channel.emit({
            "type": "process:strings",
            "category": "process",
            "action": "strings",
            "timestamp_ns": time.time_ns(),
            "actor": {
                "pid": pid,
                "ppid": proc_info.get("ppid", 0),
                "exe": proc_info.get("exe", f"pid_{pid}"),
                "cmdline": proc_info.get("cmdline", ""),
            },
            "target": {
                "type": "memory",
                "strings": extracted,
                "details": {"count": len(extracted)},
            },
            "tags": ["memory:strings"],
            "severity": "info",
            "source": "virtio_serial",
        })

    def fast_forward(self, seconds: int = 60) -> int:
        """Terminate active sleep/nanosleep delays and advance guest system time."""
        killed_count = 0
        try:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    pid = int(entry)
                    if pid <= 1:
                        continue
                    try:
                        comm = Path(f"/proc/{pid}/comm").read_text().strip()
                        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("latin1", errors="replace")
                        if comm == "sleep" or "sleep" in comm.lower() or "sleep " in cmdline:
                            os.kill(pid, signal.SIGKILL)
                            killed_count += 1
                            logger.info("Fast-forward: killed sleep process PID %d (%s)", pid, comm)
                    except (ProcessLookupError, FileNotFoundError, PermissionError):
                        continue
        except Exception as err:
            logger.warning("Error scanning sleep processes for fast-forward: %s", err)

        # Advance system clock
        try:
            target_time = int(time.time()) + seconds
            subprocess.run(
                ["date", "-s", f"@{target_time}"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as err:
            logger.warning("Error advancing guest clock: %s", err)

        self.channel.emit({
            "type": "system:fast_forward",
            "category": "system",
            "action": "fast_forward",
            "timestamp_ns": time.time_ns(),
            "actor": {"pid": os.getpid(), "comm": "system", "exe": "system"},
            "target": {"type": "time", "details": {"offset_seconds": seconds, "killed_sleep_count": killed_count}},
            "tags": ["sandbox:fast_forward"],
            "severity": "info",
            "source": "virtio_serial",
        })
        return killed_count

    def inject_file(self, target_path: str, content_b64: str, chmod: str = "0755") -> bool:
        """Write injected file payload to disk and apply permissions."""
        try:
            import base64
            p = Path(target_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = base64.b64decode(content_b64)
            p.write_bytes(raw)
            try:
                mode = int(chmod, 8) if isinstance(chmod, str) and (chmod.startswith("0") or len(chmod) in (3, 4)) else 0o755
                os.chmod(target_path, mode)
            except Exception:
                pass
            logger.info("Injected file to %s (%d bytes)", target_path, len(raw))
            self.channel.emit({
                "type": "file:injected",
                "category": "file",
                "action": "injected",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "comm": "agent", "exe": sys.executable},
                "target": {"type": "file", "path": target_path, "details": {"size": len(raw)}},
                "tags": ["file:injected", "staging:auxiliary"],
                "severity": "info",
                "source": "virtio_serial",
            })
            return True
        except Exception as err:
            logger.error("Failed to inject file to %s: %s", target_path, err)
            return False

    def execute_command(self, cmd_id: str, command: str, timeout: float = 10.0) -> None:
        """Execute an interactive analyst command via /bin/sh and emit bounded output."""
        bounded_timeout = min(max(float(timeout or 10.0), 0.5), 30.0)
        max_out = 64 * 1024
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command],
                capture_output=True,
                text=True,
                timeout=bounded_timeout,
            )
            exit_code = int(proc.returncode)
            stdout = (proc.stdout or "")[:max_out]
            stderr = (proc.stderr or "")[:max_out]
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
            "timestamp_ns": time.time_ns(),
            "actor": {
                "pid": os.getpid(),
                "comm": "agent",
                "exe": "/bin/sh",
                "cmdline": command,
            },
            "target": {
                "type": "system",
                "details": {
                    "cmd_id": cmd_id,
                    "command": command,
                    "exit_code": exit_code,
                    "stdout": stdout,
                    "stderr": stderr,
                },
            },
            "severity": "info",
            "source": "virtio_serial",
        })

        # Also emit terminal:output for interactive analyst shell synchronization
        self.channel.emit({
            "type": "terminal:output",
            "category": "terminal",
            "action": "output",
            "timestamp_ns": time.time_ns(),
            "actor": {
                "pid": os.getpid(),
                "comm": "agent",
                "exe": "/bin/sh",
                "cmdline": command,
            },
            "target": {
                "type": "stream",
                "path": command,
            },
            "details": {
                "cmd_id": cmd_id,
                "command": command,
                "exit_code": exit_code,
                "stdout": stdout,
                "stderr": stderr,
            },
            "severity": "info",
            "source": "in_guest_runtime",
        })

    def run_proc_poll_loop(self, poll_interval: float = 0.5) -> None:
        """Poll /proc for active processes and handle host commands."""
        known_pids: dict[int, dict[str, Any]] = {}

        while self.running:
            try:
                # Check for incoming commands from host (drain any pending commands)
                while True:
                    cmd_line = self.channel.read_line(timeout=0.01)
                    if not cmd_line:
                        break
                    try:
                        cmd_data = json.loads(cmd_line)
                        action = cmd_data.get("action")
                        if action == "detonate":
                            req_mode = cmd_data.get("trace_mode")
                            if isinstance(req_mode, str) and req_mode in ("strace", "tracerless"):
                                self.trace_mode = req_mode
                            self.detonate_payload(
                                cmd_data.get("name", "sample.elf"),
                                cmd_data.get("content", ""),
                                trace_mode=req_mode if isinstance(req_mode, str) else None,
                            )
                        elif action == "set_trace_mode":
                            req_mode = str(cmd_data.get("trace_mode") or "strace").lower().strip()
                            if req_mode in ("strace", "tracerless"):
                                self.trace_mode = req_mode
                        elif action == "kill":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 0:
                                self.kill_process(pid)
                        elif action == "suspend":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 1:
                                self.suspend_process(pid)
                        elif action == "resume":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 1:
                                self.resume_process(pid)
                        elif action == "kill_tree":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 1:
                                self.kill_process_tree(pid)
                        elif action == "dump_strings":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 0:
                                self.dump_strings(pid)
                        elif action == "get_memory_map":
                            pid = int(cmd_data.get("pid", 0))
                            if pid > 0:
                                self.emit_memory_map(pid)
                        elif action == "dump_memory":
                            pid = int(cmd_data.get("pid", 0))
                            start_addr = cmd_data.get("start_addr")
                            size = int(cmd_data.get("size_bytes", 1024))
                            if pid > 0:
                                self.dump_memory(pid, start_addr=start_addr, size_bytes=size)
                        elif action == "fast_forward":
                            sec = int(cmd_data.get("seconds", 60))
                            self.fast_forward(seconds=sec)
                        elif action in ("drop_file", "inject_file"):
                            target_path = cmd_data.get("path") or f"/tmp/{cmd_data.get('name', 'injected.bin')}"
                            b64 = cmd_data.get("content_b64") or cmd_data.get("content", "")
                            chmod_val = cmd_data.get("chmod", "0755")
                            auto_exec = bool(cmd_data.get("execute", False))
                            ok = self.inject_file(target_path, b64, chmod_val)
                            if ok and auto_exec:
                                req_mode = cmd_data.get("trace_mode")
                                self.detonate_payload(
                                    Path(target_path).name,
                                    b64,
                                    force=True,
                                    target_path_override=Path(target_path),
                                    trace_mode=req_mode if isinstance(req_mode, str) else None,
                                )
                        elif action == "exec":
                            cmd_id = str(cmd_data.get("cmd_id") or "")
                            command_str = str(cmd_data.get("command") or "")
                            timeout_val = float(cmd_data.get("timeout", 10.0))
                            if command_str.strip():
                                self.execute_command(cmd_id, command_str, timeout=timeout_val)
                    except Exception as e:
                        logger.warning("Failed to parse host command: %s", e)

                current_pids = set()
                for entry in os.listdir("/proc"):
                    if entry.isdigit():
                        pid = int(entry)
                        # Filter kernel threads (< 50, empty cmdline, etc.)
                        if pid < 50 and pid != 1:
                            continue
                        current_pids.add(pid)
                        if pid not in known_pids:
                            info = get_proc_info(pid)
                            known_pids[pid] = info
                            # Skip kernel threads
                            if info["ppid"] in (0, 2) and pid != 1:
                                continue
                            if not info["cmdline"] and not info["exe"]:
                                continue
                            comm_name = info.get("comm", "")
                            if comm_name.startswith(("kworker", "ksoftirqd", "rcu_", "migration", "cpuhp", "kthreadd", "idle_inject")):
                                continue

                            cmd_lower = (info.get("cmdline") or "").lower()

                            # Check for Sleep-Bomb Timing Evasion (>30s)
                            sleep_duration = 0
                            cmd_raw = info.get("cmdline") or ""
                            comm_raw = info.get("comm") or ""
                            m_sleep = re.search(r"\bsleep\s+([0-9]+)", cmd_raw, re.IGNORECASE)
                            if m_sleep:
                                sleep_duration = int(m_sleep.group(1))
                            elif comm_raw == "sleep" or "sleep" in comm_raw.lower():
                                parts = cmd_raw.split()
                                if len(parts) >= 2 and parts[1].isdigit():
                                    sleep_duration = int(parts[1])

                            if sleep_duration > 30:
                                self.channel.emit({
                                    "type": "alert:sleep_bomb",
                                    "category": "alert",
                                    "action": "sleep_bomb_detected",
                                    "timestamp_ns": time.time_ns(),
                                    "actor": {
                                        "pid": pid,
                                        "ppid": info["ppid"],
                                        "exe": info["exe"],
                                        "cmdline": info["cmdline"],
                                    },
                                    "target": {
                                        "type": "process",
                                        "details": {"duration_sec": sleep_duration, "pid": pid},
                                    },
                                    "tags": ["T1497.003", "time-based-evasion", "defense-evasion"],
                                    "severity": "suspicious",
                                    "source": "virtio_serial",
                                })
                                self.fast_forward(seconds=sleep_duration)

                            is_recovery_inhibit = any(pat in cmd_lower for pat in RECOVERY_INHIBIT_PATTERNS)
                            if is_recovery_inhibit:
                                self.channel.emit({
                                    "category": "alert",
                                    "action": "ransomware_canary_tripped",
                                    "timestamp_ns": time.time_ns(),
                                    "actor": {
                                        "pid": pid,
                                        "ppid": info["ppid"],
                                        "exe": info["exe"],
                                        "cmdline": info["cmdline"],
                                    },
                                    "target": {
                                        "type": "process",
                                        "details": {"command": info["cmdline"], "rule": "Inhibit System Recovery"},
                                    },
                                    "tags": ["ransomware", "T1486", "data_encrypted", "T1490", "inhibit_system_recovery"],
                                    "severity": "malicious",
                                    "source": "virtio_serial",
                                })

                            if info["exe"] and not info["exe"].startswith("/usr/bin/python"):
                                if pid == os.getpid() or _is_infra_agent_process(info["exe"], info["cmdline"]):
                                    continue
                                if (pid, info["exe"]) in self._strace_seen_execs or (pid, info["exe"]) in self._kernel_seen_execs:
                                    continue
                                if info["ppid"] in self.tracked_pids:
                                    self.tracked_pids.add(pid)
                                is_interactive_probe = (
                                    info["ppid"] == os.getpid()
                                    and not self.tracked_pids
                                    and not self.sample_path.exists()
                                )
                                is_mal = (
                                    not is_interactive_probe
                                    and (
                                        pid in self.tracked_pids
                                        or "/tmp" in info["exe"]
                                        or "/dev/shm" in info["exe"]
                                        or "/var/tmp" in info["exe"]
                                        or "/tmp" in info["cmdline"]
                                    )
                                )
                                self.channel.emit({
                                    "category": "process",
                                    "action": "execve",
                                    "timestamp_ns": time.time_ns(),
                                    "actor": {
                                        "pid": pid,
                                        "ppid": info["ppid"],
                                        "exe": info["exe"],
                                        "cmdline": info["cmdline"],
                                    },
                                    "target": {"type": "process", "path": info["exe"]},
                                    "tags": ["process:spawn", "staging:tmp"] if is_mal else ["process:spawn"],
                                    "severity": "suspicious" if is_mal else "clean",
                                    "source": "virtio_serial",
                                })

                # Detect exited processes
                for old_pid in list(known_pids.keys()):
                    if old_pid not in current_pids:
                        old_info = known_pids.pop(old_pid)
                        if old_info.get("exe"):
                            self.channel.emit({
                                "category": "process",
                                "action": "exit",
                                "timestamp_ns": time.time_ns(),
                                "actor": {"pid": old_pid, "exe": old_info["exe"]},
                                "target": {"type": "process"},
                                "tags": ["process:exit"],
                                "severity": "info",
                                "source": "virtio_serial",
                            })

                self.scan_volatile_files()
                time.sleep(poll_interval)

            except Exception as err:
                logger.error("Error in agent polling loop: %s", err)
                time.sleep(1.0)

    def start(self, once: bool = False) -> None:
        self.running = True
        self.seed_decoys()
        if not once:
            self._snapshot_known_files()
            if not self.channel.socket_path:
                self.proc_connector.start()
            self.fanotify.start()
            self.dns_relay.start()
        self.send_handshake()
        self._ready_emitted.set()

        if self.auto_detonate:
            self.detonate_sample()

        if once:
            self.scan_volatile_files()
            self.running = False
            return

        self.run_proc_poll_loop()

    def stop(self) -> None:
        self.running = False
        self.proc_connector.stop()
        self.fanotify.stop()
        self.dns_relay.stop()
        self.channel.emit({
            "category": "system",
            "action": "stopping",
            "timestamp_ns": time.time_ns(),
            "actor": {"pid": os.getpid(), "exe": sys.executable},
            "tags": ["agent:stop"],
            "severity": "info",
            "source": "virtio_serial",
        })
        self.channel.close()


def main():
    parser = argparse.ArgumentParser(description="MalVim In-Guest VirtIO Sensor Agent")
    parser.add_argument("--virtio-port", help="Path to virtio-serial port device")
    parser.add_argument("--socket", help="Path to UNIX domain socket (test/debug)")
    parser.add_argument("--stdout", action="store_true", help="Print NDJSON events to stdout")
    parser.add_argument("--sample", help="Target malware sample path")
    parser.add_argument("--no-detonate", action="store_true", help="Do not auto-detonate sample")
    parser.add_argument("--no-scan", action="store_true", help="Do not scan filesystem directories")
    parser.add_argument("--once", action="store_true", help="Send handshake, scan once, and exit")
    parser.add_argument("--trace-mode", choices=["strace", "tracerless"], default=None, help="Telemetry tracing mode")
    args = parser.parse_args()

    channel = VirtIOChannel(port_path=args.virtio_port, socket_path=args.socket, use_stdout=args.stdout)
    if not channel.connect():
        sys.exit(1)

    agent = InGuestAgent(
        channel=channel,
        sample_path=Path(args.sample) if args.sample else None,
        auto_detonate=not args.no_detonate,
        trace_mode=args.trace_mode,
    )

    def sig_handler(signum, frame):
        # Clean termination on SIGTERM/SIGINT: avoid acquiring _emit_lock or I/O inside signal handler
        # (prevents self-deadlock if SIGTERM interrupts an in-progress VirtIOChannel.emit()).
        agent.running = False
        sys.exit(0)

    signal.signal(signal.SIGTERM, sig_handler)
    signal.signal(signal.SIGINT, sig_handler)

    try:
        if args.no_scan:
            agent.send_handshake()
            return
        agent.start(once=args.once)
    finally:
        channel.close()


if __name__ == "__main__":
    main()

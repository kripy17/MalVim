#!/usr/bin/env python3
"""MalVim In-Guest Sensor & Execution Agent.

Zero-dependency Python 3 daemon running inside the guest VM.
Transmits process spawns, file writes, and execution telemetry
out-of-band over /dev/virtio-ports/malvim.agent directly to the host.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import socket
import struct
import subprocess
import sys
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
        self._read_file: TextIO | None = None
        self._sock: socket.socket | None = None

    def connect(self) -> bool:
        if self.use_stdout:
            self._file = sys.stdout
            return True

        if self.socket_path:
            try:
                self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self._sock.connect(self.socket_path)
                self._file = self._sock.makefile("w", buffering=1, encoding="utf-8")
                self._read_file = self._sock.makefile("r", buffering=1, encoding="utf-8")
                logger.info("Connected to host UNIX domain socket: %s", self.socket_path)
                return True
            except Exception as err:
                logger.warning("Failed to connect to socket %s: %s", self.socket_path, err)

        if Path(self.port_path).exists():
            try:
                fd = os.open(self.port_path, os.O_RDWR)
                fd_r = os.dup(fd)
                self._file = os.fdopen(fd, "w", buffering=1, encoding="utf-8")
                self._read_file = os.fdopen(fd_r, "r", buffering=1, encoding="utf-8")
                logger.info("Opened VirtIO serial port: %s", self.port_path)
                return True
            except Exception as err:
                logger.warning("Failed to open %s: %s", self.port_path, err)

        # Fallback to stdout if in dev/container mode
        logger.warning("VirtIO channel unavailable; falling back to stdout.")
        self._file = sys.stdout
        return True

    def read_line(self, timeout: float = 0.0) -> str | None:
        """Non-blocking or timed read of a single line from the host channel."""
        if not self._read_file:
            return None
        import select
        try:
            if hasattr(self._read_file, "buffer") and hasattr(self._read_file.buffer, "peek"):
                if len(self._read_file.buffer.peek()) > 0:
                    line = self._read_file.readline()
                    return line.strip() if line else None

            rlist, _, _ = select.select([self._read_file], [], [], timeout)
            if rlist:
                line = self._read_file.readline()
                return line.strip() if line else None
        except Exception:
            pass
        return None

    def emit(self, event: dict[str, Any]) -> None:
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


class InGuestAgent:
    """Main in-guest sensor and execution runner."""

    def __init__(self, channel: VirtIOChannel, sample_path: Path | None = None, auto_detonate: bool = True):
        self.channel = channel
        self.sample_path = sample_path or Path(os.environ.get("MALVIM_SAMPLE_PATH", DEFAULT_SAMPLE_PATH))
        self.auto_detonate = auto_detonate
        self.running = False
        self.known_files: dict[Path, float] = {}
        self.tracked_pids: set[int] = set()

    def send_handshake(self) -> None:
        uname = os.uname()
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
                    "sysname": uname.sysname,
                    "release": uname.release,
                    "version": uname.version,
                    "machine": uname.machine,
                },
            },
            "tags": ["agent:ready", "kernel:" + uname.release],
            "severity": "info",
            "source": "virtio_serial",
        }
        self.channel.emit(event)

    def scan_volatile_files(self) -> None:
        """Scan volatile staging directories for new files or modifications."""
        current_files: dict[Path, float] = {}
        for root in WATCH_DIRS:
            if not root.exists():
                continue
            try:
                # Fast non-recursive scan of volatile staging directory
                for entry in root.iterdir():
                    if entry.is_file():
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
                                try:
                                    if entry.stat().st_size > 0 and (is_canary or has_ransom_ext):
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
                                                "size": entry.stat().st_size,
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
                                    self.channel.emit({
                                        "category": "file",
                                        "action": "write",
                                        "timestamp_ns": time.time_ns(),
                                        "actor": {"pid": os.getpid(), "exe": "guest.agent"},
                                        "target": {
                                            "type": "file",
                                            "path": str(entry),
                                            "details": {"size": entry.stat().st_size},
                                        },
                                        "tags": ["file:created"],
                                        "severity": "suspicious" if str(entry).startswith(("/tmp/.", "/dev/shm/.")) else "info",
                                        "source": "virtio_serial",
                                    })
                        except (FileNotFoundError, PermissionError):
                            pass
            except Exception:
                pass

        # Detect unlinked files
        for old_file in list(self.known_files.keys()):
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
    ) -> None:
        """Stream sample stdout/stderr to tty_out and emit terminal:output over VirtIO."""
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

    def detonate_sample(self) -> None:
        """Stage and detonate target sample if present."""
        if not self.sample_path.exists():
            return

        logger.info("Found target sample at %s. Staging execution...", self.sample_path)
        try:
            # chmod +x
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

            # 1. Build interactive execution wrapper (ANY.RUN style)
            sh_bin = "/bin/bash" if Path("/bin/bash").exists() else "/bin/sh"
            ext = self.sample_path.suffix.lower()
            if ext in (".sh", ".bash"):
                exec_part = f"{sh_bin} '{self.sample_path}'"
            elif ext == ".py":
                exec_part = f"{sys.executable} '{self.sample_path}'"
            else:
                exec_part = f"'{self.sample_path}'"

            banner_finish = "\\n\\033[1;32m[+] [OPENWARE] Execution complete (Exit: $?). Dropping to interactive shell for analysis.\\033[0m\\n"
            if Path("/dev/tty0").exists():
                interactive_shell = f"exec {sh_bin} -i < /dev/tty0 > /dev/tty0 2>&1"
            elif Path("/dev/console").exists():
                interactive_shell = f"exec {sh_bin} -i < /dev/console > /dev/console 2>&1"
            else:
                interactive_shell = f"exec {sh_bin} -i"

            wrapped_script = f"{exec_part}; RET=$?; echo -e \"{banner_finish}\"; {interactive_shell}"
            cmd = [sh_bin, "-c", wrapped_script]

            # 2. Acquire active visual console (tty0 -> console -> tty1)
            tty_out = None
            for dev in ("/dev/tty0", "/dev/console", "/dev/tty1"):
                try:
                    tty_out = open(dev, "w")
                    break
                except Exception:
                    continue

            banner = (
                "\033[1;36m===================================================================\033[0m\n"
                f"\033[1;32m>>> [OPENWARE] DETONATING: {self.sample_path.name} <<<\033[0m\n"
                "\033[1;33m>>> Live terminal telemetry active. Interactive shell on exit. <<<\033[0m\n"
                "\033[1;36m===================================================================\033[0m\n\n"
            )

            # Write ANY.RUN banner BEFORE spawning process so canvas displays it immediately
            if tty_out:
                try:
                    tty_out.write("\033[2J\033[H" + banner)
                    tty_out.flush()
                except Exception:
                    pass

            # Spawn sample with piped output for live VirtIO terminal streaming
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd="/tmp",
            )
            self.tracked_pids.add(proc.pid)
            logger.info("Detonated sample PID: %d", proc.pid)

            # Emit initial banner as terminal output
            self.channel.emit({
                "category": "terminal",
                "action": "output",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": proc.pid, "exe": str(self.sample_path)},
                "target": {"type": "stream", "path": str(self.sample_path)},
                "details": {
                    "stdout": banner,
                    "stderr": "",
                    "exit_code": None,
                    "command": self.sample_path.name,
                },
                "severity": "info",
                "source": "in_guest_runtime",
            })

            # Start background stdout/stderr streaming thread
            stream_thread = threading.Thread(
                target=self._stream_process_output,
                args=(proc, self.sample_path, tty_out, self.sample_path.name),
                daemon=True,
                name="term_streamer",
            )
            stream_thread.start()

            self.channel.emit({
                "category": "process",
                "action": "execve",
                "timestamp_ns": time.time_ns(),
                "actor": {
                    "pid": proc.pid,
                    "ppid": os.getpid(),
                    "exe": cmd[0],
                    "cmdline": " ".join(cmd),
                },
                "target": {"type": "process", "path": str(self.sample_path)},
                "tags": ["sample_root", "execution:entry"],
                "severity": "malicious",
                "source": "virtio_serial",
            })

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

    def detonate_payload(self, name: str, content_b64: str) -> None:
        """Drop base64 sample payload to /tmp, chmod +x, and execute."""
        import base64
        target_path = Path("/tmp") / name
        try:
            raw_bytes = base64.b64decode(content_b64)
            target_path.write_bytes(raw_bytes)
            os.chmod(target_path, 0o755)
            self.channel.emit({
                "category": "file",
                "action": "write",
                "timestamp_ns": time.time_ns(),
                "actor": {"pid": os.getpid(), "exe": sys.executable},
                "target": {"type": "file", "path": str(target_path), "details": {"size": len(raw_bytes)}},
                "tags": ["payload:dropped"],
                "severity": "suspicious",
                "source": "virtio_serial",
            })

            # 1. Build interactive execution wrapper (ANY.RUN style)
            sh_bin = "/bin/bash" if Path("/bin/bash").exists() else "/bin/sh"
            ext = target_path.suffix.lower()
            if ext in (".sh", ".bash"):
                exec_part = f"{sh_bin} '{target_path}'"
            elif ext == ".py":
                exec_part = f"{sys.executable} '{target_path}'"
            else:
                exec_part = f"'{target_path}'"

            banner_finish = "\\n\\033[1;32m[+] [OPENWARE] Execution complete (Exit: $?). Dropping to interactive shell for analysis.\\033[0m\\n"
            if Path("/dev/tty0").exists():
                interactive_shell = f"exec {sh_bin} -i < /dev/tty0 > /dev/tty0 2>&1"
            elif Path("/dev/console").exists():
                interactive_shell = f"exec {sh_bin} -i < /dev/console > /dev/console 2>&1"
            else:
                interactive_shell = f"exec {sh_bin} -i"

            wrapped_script = f"{exec_part}; RET=$?; echo -e \"{banner_finish}\"; {interactive_shell}"
            cmd = [sh_bin, "-c", wrapped_script]

            # 2. Acquire active visual console (tty0 -> console -> tty1)
            tty_out = None
            for dev in ("/dev/tty0", "/dev/console", "/dev/tty1"):
                try:
                    tty_out = open(dev, "w")
                    break
                except Exception:
                    continue

            # Write ANY.RUN banner BEFORE spawning process
            banner = (
                "\033[1;36m===================================================================\033[0m\n"
                f"\033[1;32m>>> [OPENWARE] DETONATING: {name} <<<\033[0m\n"
                "\033[1;33m>>> Live terminal telemetry active. Interactive shell on exit. <<<\033[0m\n"
                "\033[1;36m===================================================================\033[0m\n\n"
            )
            if tty_out:
                try:
                    tty_out.write("\033[2J\033[H" + banner)
                    tty_out.flush()
                except Exception:
                    pass

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd="/tmp",
            )
            self.tracked_pids.add(proc.pid)
            logger.info("Detonated pushed sample PID: %d", proc.pid)

            # Emit initial banner as terminal output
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
                    "command": name,
                },
                "severity": "info",
                "source": "in_guest_runtime",
            })

            # Start background stdout/stderr streaming thread
            stream_thread = threading.Thread(
                target=self._stream_process_output,
                args=(proc, target_path, tty_out, name),
                daemon=True,
                name="term_streamer",
            )
            stream_thread.start()

            self.channel.emit({
                "category": "process",
                "action": "execve",
                "timestamp_ns": time.time_ns(),
                "actor": {
                    "pid": proc.pid,
                    "ppid": os.getpid(),
                    "exe": cmd[0],
                    "cmdline": " ".join(cmd),
                },
                "target": {"type": "process", "path": str(target_path)},
                "tags": ["sample_root", "execution:entry"],
                "severity": "malicious",
                "source": "virtio_serial",
            })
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

        try:
            base_addr = int(start_addr, 16) if start_addr else 0x00400000
        except ValueError:
            base_addr = 0x00400000

        if mem_path.exists():
            try:
                with open(mem_path, "rb", buffering=0) as f:
                    f.seek(base_addr)
                    raw_bytes = f.read(size_bytes)
            except Exception as e:
                logger.warning("Could not read /proc/%d/mem: %s", pid, e)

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
                    "start_addr": f"0x{base_addr:08X}",
                    "size_bytes": len(raw_bytes),
                    "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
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
                            self.detonate_payload(
                                cmd_data.get("name", "sample.elf"),
                                cmd_data.get("content", ""),
                            )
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
                                self.detonate_payload(Path(target_path).name, b64)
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
                                is_mal = (
                                    pid in self.tracked_pids
                                    or "/tmp" in info["exe"]
                                    or "/dev/shm" in info["exe"]
                                    or "/var/tmp" in info["exe"]
                                    or "/tmp" in info["cmdline"]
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
        self.send_handshake()

        if self.auto_detonate:
            self.detonate_sample()

        if once:
            self.scan_volatile_files()
            self.running = False
            return

        self.run_proc_poll_loop()

    def stop(self) -> None:
        self.running = False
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
    args = parser.parse_args()

    channel = VirtIOChannel(port_path=args.virtio_port, socket_path=args.socket, use_stdout=args.stdout)
    if not channel.connect():
        sys.exit(1)

    agent = InGuestAgent(
        channel=channel,
        sample_path=Path(args.sample) if args.sample else None,
        auto_detonate=not args.no_detonate,
    )

    def sig_handler(signum, frame):
        logger.info("Received termination signal %d", signum)
        agent.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, sig_handler)
    signal.signal(signal.SIGINT, sig_handler)

    if args.no_scan:
        agent.send_handshake()
        channel.close()
        sys.exit(0)

    agent.start(once=args.once)


if __name__ == "__main__":
    main()

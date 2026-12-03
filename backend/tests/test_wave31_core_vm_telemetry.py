"""Wave 31 Tests: Strace Kernel Syscall Parsing, Single-Run Detonate ACK & Live Command Exec."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession
from app.hypervisor.virtio_reader import VirtioReader
from app.telemetry.models import GuestEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
GUEST_AGENT_PATH = REPO_ROOT / "guest" / "agent.py"


def _load_guest_agent_module():
    spec = importlib.util.spec_from_file_location("malvim_guest_agent", GUEST_AGENT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_strace_execve_connect_file_rwx_and_memfd() -> None:
    """Verify parse_strace_line & StraceStreamParser normalize fast syscalls and C2 attempts."""
    mod = _load_guest_agent_module()
    parse_strace_line = mod.parse_strace_line
    StraceStreamParser = mod.StraceStreamParser

    # 1. Sub-50ms child execve with leading PID
    ev_exec = parse_strace_line(
        '[pid  2014] execve("/bin/uname", ["uname", "-a"], 0x7ffd1234 /* 12 vars */) = 0',
        sample_pid=1999,
        sample_exe="/tmp/sample.sh",
    )
    assert ev_exec is not None
    assert ev_exec["category"] == "process"
    assert ev_exec["action"] == "execve"
    assert ev_exec["actor"]["pid"] == 2014
    assert ev_exec["actor"]["ppid"] == 1999
    assert ev_exec["actor"]["exe"] == "/bin/uname"
    assert ev_exec["actor"]["cmdline"] == "uname -a"
    assert "syscall:strace" in ev_exec["tags"]

    # 2. Outbound connect() to blocked public IP C2
    ev_conn = parse_strace_line(
        '2015  connect(3, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("198.51.100.77")}, 16) = -1 EINPROGRESS (Operation in progress)',
        sample_pid=1999,
        sample_exe="/tmp/sample.sh",
    )
    assert ev_conn is not None
    assert ev_conn["category"] == "network"
    assert ev_conn["action"] == "connect"
    assert ev_conn["target"]["addr"] == "198.51.100.77"
    assert ev_conn["target"]["port"] == 4444
    assert ev_conn["severity"] == "suspicious"
    assert {"network:attempt", "C2", "T1071", "syscall:strace"}.issubset(set(ev_conn["tags"]))

    # 3. Unfinished / resumed connect() reassembly across threads
    stream = StraceStreamParser(sample_pid=1999, sample_exe="/tmp/sample.sh")
    assert (
        stream.feed(
            '2016  connect(4, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("203.0.113.9")}, 16 <unfinished ...>'
        )
        is None
    )
    ev_resumed = stream.feed("2016  <... connect resumed>) = -1 ETIMEDOUT (Connection timed out)")
    assert ev_resumed is not None
    assert ev_resumed["target"]["addr"] == "203.0.113.9"
    assert ev_resumed["target"]["port"] == 8443

    # 4. open() / openat() hidden dotfile outside WATCH_DIRS + read-only suppression
    assert (
        parse_strace_line('openat(AT_FDCWD, "/etc/ld-musl-x86_64.path", O_RDONLY|O_CLOEXEC) = 3', sample_pid=1999)
        is None
    )
    ev_open = parse_strace_line(
        '2017  open("/var/lock/.hidden_flag", O_WRONLY|O_CREAT|O_TRUNC|O_LARGEFILE, 0666) = 3',
        sample_pid=1999,
        sample_exe="/tmp/sample.sh",
    )
    assert ev_open is not None
    assert ev_open["category"] == "file"
    assert ev_open["action"] == "create"
    assert ev_open["target"]["path"] == "/var/lock/.hidden_flag"
    assert "T1564.001" in ev_open["tags"]
    assert ev_open["severity"] == "suspicious"

    ev_openat = parse_strace_line(
        '2017  openat(AT_FDCWD, "/var/lock/.hidden_openat", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3',
        sample_pid=1999,
        sample_exe="/tmp/sample.sh",
    )
    assert ev_openat is not None and ev_openat["target"]["path"] == "/var/lock/.hidden_openat"

    # 5. fchmodat & unlinkat
    ev_chmod = parse_strace_line(
        '2018  fchmodat(AT_FDCWD, "/var/lock/.hidden_flag", 0755) = 0',
        sample_pid=1999,
    )
    assert ev_chmod is not None and ev_chmod["action"] == "chmod" and "T1222.002" in ev_chmod["tags"]

    ev_del = parse_strace_line(
        '2018  unlinkat(AT_FDCWD, "/var/lock/.hidden_flag", 0) = 0',
        sample_pid=1999,
    )
    assert ev_del is not None and ev_del["action"] == "delete"

    # 6. mprotect RWX vs RO, memfd_create, ptrace
    assert (
        parse_strace_line("mprotect(0x7f0000001000, 4096, PROT_READ) = 0", sample_pid=1999) is None
    )
    ev_rwx = parse_strace_line(
        "2019  mprotect(0x7f0000002000, 8192, PROT_READ|PROT_WRITE|PROT_EXEC) = 0",
        sample_pid=1999,
    )
    assert ev_rwx is not None
    assert ev_rwx["category"] == "memory"
    assert ev_rwx["action"] == "rwx_alloc"
    assert ev_rwx["severity"] == "malicious"

    ev_memfd = parse_strace_line('2020  memfd_create("stage2", MFD_CLOEXEC) = 5', sample_pid=1999)
    assert ev_memfd is not None and ev_memfd["action"] == "memfd_create" and "T1620" in ev_memfd["tags"]


def test_virtio_reader_stops_redispatching_immediately_on_ack(tmp_path: Path) -> None:
    """Verify VirtioReader honors action=ack before checking dispatch, preventing duplicate pushes."""
    queue: asyncio.Queue[GuestEvent] = asyncio.Queue()
    history: list[GuestEvent] = []
    sent_count = 0

    reader = VirtioReader(
        session_id="sess_w31_ack",
        socket_path=tmp_path / "agent.sock",
        events_queue=queue,
        events_history=history,
        sample_payload={"action": "detonate", "name": "sample.sh", "content": "ZWNobyBoaQo="},
    )

    async def fake_send_sample_payload() -> bool:
        nonlocal sent_count
        sent_count += 1
        return True

    reader.send_sample_payload = fake_send_sample_payload  # type: ignore[method-assign]

    async def _run() -> None:
        # 1. Agent signals ready -> dispatches once
        await reader._process_line(b'{"category":"system","action":"ready","tags":["agent:ready"]}\n')
        assert sent_count == 1
        assert reader._payload_acknowledged is False

        # 2. Rapid noisy process events within 1.5s backoff should not re-dispatch
        await reader._process_line(b'{"category":"process","action":"execve","actor":{"pid":101,"exe":"/bin/ash"}}\n')
        assert sent_count == 1

        # 3. Explicit ACK arrives -> immediately marks _payload_acknowledged=True without re-sending
        await reader._process_line(b'{"category":"system","action":"ack","tags":["payload:ack"]}\n')
        assert reader._payload_acknowledged is True
        assert sent_count == 1

    asyncio.run(_run())


def test_session_manager_promotes_strace_connect_to_network_sink(tmp_path: Path) -> None:
    """Verify public IP network:connect events from strace create NetworkSinkEntry records."""
    base_img = tmp_path / "base_linux.qcow2"
    base_img.write_bytes(b"QCOW2")

    cfg = SessionConfig(
        session_id="sess_w31_sink",
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(config=cfg, vnc_display=41, ws_port=6141, base_sessions_dir=tmp_path)

    ev = GuestEvent.from_dict(
        {
            "category": "network",
            "action": "connect",
            "actor": {"pid": 2044, "exe": "/usr/bin/nc"},
            "target": {
                "type": "network",
                "path": "198.51.100.77:4444",
                "addr": "198.51.100.77",
                "port": 4444,
                "protocol": "tcp",
                "details": {"dst_ip": "198.51.100.77", "dst_port": 4444, "return": "-1 ETIMEDOUT"},
            },
            "tags": ["network:connect", "network:attempt", "C2", "T1071"],
            "severity": "suspicious",
        },
        default_session_id="sess_w31_sink",
    )
    session._handle_guest_event(ev)

    assert len(session.network_sinks) == 1
    sink = session.network_sinks[0]
    assert sink.path == "198.51.100.77:4444"
    assert sink.status == "blocked"
    assert sink.process_name == "nc"


def test_agent_deduplicates_identical_detonate_and_executes_rpc_command(tmp_path: Path) -> None:
    """Verify real guest/agent.py ignores duplicate detonate pushes and returns exec stdout."""
    sock_path = tmp_path / "agent_w31.sock"
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    proc = subprocess.Popen(
        [sys.executable, str(GUEST_AGENT_PATH), "--socket", str(sock_path), "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    dropped_file = Path("/tmp/w31_dedup_test.sh")
    try:
        conn, _ = server_sock.accept()
        conn.settimeout(5.0)
        r_file = conn.makefile("r", encoding="utf-8")
        w_file = conn.makefile("w", encoding="utf-8")

        ready = json.loads(r_file.readline())
        assert ready["action"] == "ready"
        assert ready["target"]["details"]["runtime"] == "python3"

        script = b"#!/bin/sh\necho wave31_once\n"
        payload = {
            "action": "detonate",
            "name": "w31_dedup_test.sh",
            "content": base64.b64encode(script).decode("ascii"),
        }
        # Send TWO identical detonate commands back-to-back
        w_file.write(json.dumps(payload) + "\n" + json.dumps(payload) + "\n")
        w_file.write(json.dumps({"action": "exec", "cmd_id": "c_w31", "command": "echo RPC_OK_W31"}) + "\n")
        w_file.flush()

        collected: list[dict] = []
        for _ in range(30):
            line = r_file.readline()
            if not line:
                break
            ev = json.loads(line)
            collected.append(ev)
            if ev.get("action") == "command_output" and ev.get("target", {}).get("details", {}).get("cmd_id") == "c_w31":
                break

        sample_roots = [e for e in collected if "sample_root" in e.get("tags", [])]
        assert len(sample_roots) == 1, f"Expected exactly 1 sample_root, got {len(sample_roots)}"
        acks = [e for e in collected if e.get("action") == "ack"]
        assert len(acks) >= 2
        cmd_outs = [e for e in collected if e.get("action") == "command_output"]
        assert cmd_outs and "RPC_OK_W31" in cmd_outs[0]["target"]["details"]["stdout"]

        conn.close()
    finally:
        server_sock.close()
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        if dropped_file.exists():
            dropped_file.unlink()

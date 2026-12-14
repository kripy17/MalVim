"""Integration tests for In-Guest Sensor Agent (guest/agent.py)."""

import json
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def temp_agent_env():
    """Create a temporary socket directory for testing guest/agent.py."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_agent_"))
    sock_path = tmpdir / "agent.sock"
    yield tmpdir, sock_path
    shutil.rmtree(tmpdir, ignore_errors=True)


def test_agent_handshake_over_socket(temp_agent_env):
    """Verify agent connects to UNIX socket and emits handshake event."""
    tmpdir, sock_path = temp_agent_env

    # 1. Start mock server socket
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    # 2. Launch guest/agent.py in subprocess with --socket and --no-scan
    agent_script = Path(__file__).resolve().parent.parent.parent / "guest" / "agent.py"
    proc = subprocess.Popen(
        [sys.executable, str(agent_script), "--socket", str(sock_path), "--no-scan", "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        conn, _ = server_sock.accept()
        conn.settimeout(3.0)

        file_obj = conn.makefile("r", encoding="utf-8")
        handshake_line = file_obj.readline().strip()
        assert handshake_line, "No handshake line received from agent"

        handshake = json.loads(handshake_line)
        assert handshake["category"] == "system"
        assert handshake["action"] == "ready"
        assert "actor" in handshake
        assert handshake["actor"]["exe"] == sys.executable

        conn.close()
        proc.wait(timeout=3.0)
        assert proc.returncode == 0

    finally:
        server_sock.close()
        if proc.poll() is None:
            proc.kill()


def test_agent_sample_push_protocol(temp_agent_env):
    """Verify agent receives push payload, drops binary, and emits events."""
    import base64
    tmpdir, sock_path = temp_agent_env

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    agent_script = Path(__file__).resolve().parent.parent.parent / "guest" / "agent.py"
    proc = subprocess.Popen(
        [sys.executable, str(agent_script), "--socket", str(sock_path), "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        conn, _ = server_sock.accept()
        conn.settimeout(4.0)

        r_file = conn.makefile("r", encoding="utf-8")
        w_file = conn.makefile("w", encoding="utf-8")

        # 1. Read handshake (drain any early async proc events if host sensor fired first)
        ev1 = None
        for _ in range(25):
            line1 = r_file.readline().strip()
            if not line1:
                continue
            cand = json.loads(line1)
            if cand.get("action") == "ready":
                ev1 = cand
                break
        assert ev1 is not None and ev1["action"] == "ready"

        # 2. Push sample payload (a benign echo shell script)
        script_content = b"#!/bin/sh\necho 'payload running'\n"
        payload = {
            "action": "detonate",
            "name": "test_dropped_payload.sh",
            "content": base64.b64encode(script_content).decode("ascii"),
        }
        w_file.write(json.dumps(payload) + "\n")
        w_file.flush()

        # 3. Read emitted events: file:write and process:execve
        events = []
        for _ in range(2):
            l = r_file.readline().strip()
            if l:
                events.append(json.loads(l))

        actions = [e.get("action") for e in events]
        assert "write" in actions or "execve" in actions

        conn.close()
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)

    finally:
        server_sock.close()
        if proc.poll() is None:
            proc.kill()
        # Clean up test dropped payload if created
        dropped = Path("/tmp/test_dropped_payload.sh")
        if dropped.exists():
            dropped.unlink()


def test_agent_kill_and_dump_strings_commands(temp_agent_env):
    """Verify in-guest agent handles in-flight kill and memory string extraction commands."""
    import os
    tmpdir, sock_path = temp_agent_env

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)
    server_sock.settimeout(5.0)

    # Launch a dummy worker process that we will kill
    victim = subprocess.Popen(["sleep", "30"])

    agent_script = Path(__file__).resolve().parent.parent.parent / "guest" / "agent.py"
    proc = subprocess.Popen(
        [sys.executable, str(agent_script), "--socket", str(sock_path), "--no-detonate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        conn, _ = server_sock.accept()
        conn.settimeout(4.0)

        r_file = conn.makefile("r", encoding="utf-8")
        w_file = conn.makefile("w", encoding="utf-8")

        # Helper to read until expected event arrives
        def get_event(matcher, max_tries=30):
            for _ in range(max_tries):
                l = r_file.readline().strip()
                if not l:
                    continue
                try:
                    event = json.loads(l)
                    if matcher(event):
                        return event
                except Exception:
                    pass
            return None

        # 1. Read handshake
        handshake = get_event(lambda e: e.get("action") == "ready")
        assert handshake is not None
        assert handshake["action"] == "ready"

        # 2. Test dump_strings command on current test process PID
        w_file.write(json.dumps({"action": "dump_strings", "pid": os.getpid()}) + "\n")
        w_file.flush()

        dump_event = get_event(
            lambda e: (e.get("action") == "strings" or e.get("type") == "process:strings")
            and e.get("actor", {}).get("pid") == os.getpid()
        )
        assert dump_event is not None
        assert "strings" in dump_event["target"]
        assert isinstance(dump_event["target"]["strings"], list)

        # 3. Test kill command on victim process
        w_file.write(json.dumps({"action": "kill", "pid": victim.pid}) + "\n")
        w_file.flush()

        kill_event = get_event(
            lambda e: e.get("action") == "exit" and e.get("actor", {}).get("pid") == victim.pid
        )
        assert kill_event is not None
        assert kill_event["action"] == "exit"
        assert kill_event["actor"]["pid"] == victim.pid
        assert kill_event["target"]["details"]["status"] == "TERMINATED"

        # Victim should now be dead
        victim.wait(timeout=2.0)
        assert victim.poll() is not None

        conn.close()
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)

    finally:
        server_sock.close()
        if proc.poll() is None:
            proc.kill()
        if victim.poll() is None:
            victim.kill()

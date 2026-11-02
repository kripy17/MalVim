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

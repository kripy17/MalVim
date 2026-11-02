"""Unit tests for Host-Side VirtIO Socket Reader."""

import asyncio
import json
import shutil
import tempfile
from pathlib import Path

import pytest
from app.hypervisor.virtio_reader import VirtioReader, enrich_event_heuristics
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


@pytest.fixture
def temp_reader_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_reader_"))
    sock_path = tmpdir / "agent.sock"
    yield tmpdir, sock_path
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_virtio_reader_ingestion_and_enrichment(temp_reader_env):
    """Verify VirtioReader connects, ingests stream, enriches tags, and handles garbage."""
    tmpdir, sock_path = temp_reader_env
    events_queue = asyncio.Queue()
    history = []

    # Mock server streaming lines
    async def mock_qemu_server(reader, writer):
        test_lines = [
            json.dumps({
                "category": "system",
                "action": "ready",
                "actor": {"pid": 1001, "exe": "/usr/bin/python3"},
            }) + "\n",
            # Suspicious drop execution
            json.dumps({
                "category": "process",
                "action": "execve",
                "actor": {"pid": 1043, "exe": "/tmp/dropper.elf", "cmdline": "./dropper.elf"},
                "target": {"type": "file", "path": "/tmp/dropper.elf"},
            }) + "\n",
            # Corrupted / malformed line
            "{{corrupt-json--!!\n",
            # Permission modify
            json.dumps({
                "category": "file",
                "action": "chmod",
                "actor": {"pid": 1043, "cmdline": "chmod +x /tmp/.hidden_miner"},
                "target": {"type": "file", "path": "/tmp/.hidden_miner"},
            }) + "\n",
        ]

        for line in test_lines:
            writer.write(line.encode("utf-8"))
            await writer.drain()
            await asyncio.sleep(0.05)

        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(mock_qemu_server, str(sock_path))

    reader = VirtioReader(
        session_id="sess_reader_test",
        socket_path=sock_path,
        events_queue=events_queue,
        events_history=history,
        max_connect_attempts=5,
        retry_delay_sec=0.1,
    )

    reader_task = asyncio.create_task(reader.run())

    # Wait for all events to be processed
    await asyncio.sleep(0.4)

    await reader.close()
    await reader_task
    server.close()
    await server.wait_closed()

    assert reader.events_received == 4
    assert reader.malformed_lines_count == 1
    assert len(history) == 4

    # Check sequence monotonicity
    assert history[0].seq == 1
    assert history[1].seq == 2
    assert history[2].seq == 3
    assert history[3].seq == 4

    # Check heuristics enrichment
    exec_event = history[1]
    assert "T1059" in exec_event.tags
    assert exec_event.severity in ("suspicious", "malicious")

    chmod_event = history[3]
    assert "T1222.002" in chmod_event.tags
    assert "T1564.001" in chmod_event.tags  # hidden dotfile

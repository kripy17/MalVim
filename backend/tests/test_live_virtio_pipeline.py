"""End-to-End Integration tests for VirtIO telemetry pipeline."""

import asyncio
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.hypervisor.models import SessionConfig, SessionState
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import HypervisorSession
from app.hypervisor.virtio_reader import VirtioReader


@pytest.fixture
def temp_pipeline_env():
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_pipeline_"))
    base_img = tmpdir / "base_linux.qcow2"

    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(base_img), "50M"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enforce_base_image_readonly(base_img)
    yield tmpdir, base_img
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_session_virtio_stream_consumption(temp_pipeline_env):
    """Verify session streams events asynchronously to consumer queues."""
    tmpdir, base_img = temp_pipeline_env

    config = SessionConfig(
        session_id="sess_pipe_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmpdir / "sessions",
        timeout_sec=30,
        enable_virtio=True,
    )

    session = HypervisorSession(config=config, vnc_display=22, ws_port=6092)
    await session.initialize()

    # Mock agent stream server
    async def mock_agent_stream(reader, writer):
        events = [
            {"category": "system", "action": "ready", "tags": ["boot"]},
            {"category": "process", "action": "execve", "actor": {"pid": 1042, "exe": "/bin/bash"}},
        ]
        for ev in events:
            writer.write((json.dumps(ev) + "\n").encode("utf-8"))
            await writer.drain()
            await asyncio.sleep(0.02)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(mock_agent_stream, str(session.agent_socket_path))

    reader = VirtioReader(
        session_id=session.session_id,
        socket_path=session.agent_socket_path,
        events_queue=session.events_queue,
        events_history=session.events_history,
        max_connect_attempts=5,
        retry_delay_sec=0.1,
    )
    reader_task = asyncio.create_task(reader.run())

    # Consume directly from session.events_queue
    ev1 = await asyncio.wait_for(session.events_queue.get(), timeout=2.0)
    assert ev1.action == "ready"
    assert ev1.seq == 1

    ev2 = await asyncio.wait_for(session.events_queue.get(), timeout=2.0)
    assert ev2.action == "execve"
    assert ev2.actor.pid == 1042
    assert ev2.seq == 2

    await reader.close()
    await reader_task
    server.close()
    await server.wait_closed()
    await session.terminate()

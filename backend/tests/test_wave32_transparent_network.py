"""Wave 32 Tests: Sample Name Sync, Catch-All Raw C2 Sink & Guest Transparent NAT."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.sessions import get_manager
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession
from app.main import app
from app.network.fake_services import FakeServicesManager, RawC2SinkServer


def test_raw_c2_sink_server_captures_beacon_and_emits_telemetry(tmp_path: Path) -> None:
    """Verify RawC2SinkServer accepts arbitrary TCP beacons, replies ACK|OK, and records telemetry."""
    recorded: list[tuple] = []

    def on_event(ev, sink):
        recorded.append((ev, sink))

    async def _exercise() -> dict:
        sink_srv = RawC2SinkServer(
            host="127.0.0.1",
            port=0,
            session_id="sess_w32_rawc2",
            artifacts_dir=tmp_path,
            on_event=on_event,
        )
        bound_port = await sink_srv.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", bound_port)
            writer.write(b"BEACON|HWID=999\n")
            await writer.drain()
            reply = await asyncio.wait_for(reader.read(128), timeout=3.0)
            writer.close()
            await writer.wait_closed()
            # Give server handler a tick to finalize post-EOF callback
            await asyncio.sleep(0.05)
            return {
                "port": bound_port,
                "reply": reply.decode("utf-8", errors="replace"),
                "connections": list(sink_srv.captured_connections),
            }
        finally:
            await sink_srv.stop()

    res = asyncio.run(_exercise())
    assert res["port"] > 0
    assert "ACK|OK" in res["reply"]
    assert len(res["connections"]) == 1
    assert "BEACON|HWID=999" in res["connections"][0]["ascii_preview"]
    assert len(recorded) == 1
    ev, sink_entry = recorded[0]
    assert ev.category == "network"
    assert ev.action == "connect"
    assert "network:c2_raw" in ev.tags
    assert sink_entry.type == "raw_tcp"
    assert "BEACON|HWID=999" in sink_entry.request
    assert sink_entry.status == "intercepted"


def test_fake_services_manager_starts_raw_c2_and_qemu_forwards_4444_with_restrict_on(tmp_path: Path) -> None:
    """Verify FakeServicesManager includes RawC2SinkServer and QEMU preserves restrict=on + 4444 guestfwd."""
    base_img = tmp_path / "base_linux.qcow2"
    base_img.write_bytes(b"QCOW2")

    async def _check_mgr() -> dict:
        mgr = FakeServicesManager(session_id="sess_w32_mgr", artifacts_dir=tmp_path)
        ports = await mgr.start_all()
        try:
            summary = mgr.get_summary()
            return {"ports": ports, "summary": summary}
        finally:
            await mgr.stop_all()

    mgr_out = asyncio.run(_check_mgr())
    assert mgr_out["ports"]["raw_c2"] > 0
    assert "raw_c2" in mgr_out["summary"]["ports"]

    cfg = SessionConfig(
        session_id="sess_w32_qemu",
        os_profile=OSProfile.LINUX_ALPINE,
        sample_path=tmp_path / "w32_c2_beacon.sh",
        custom_sessions_dir=tmp_path,
        enable_network=True,
    )
    session = HypervisorSession(config=cfg, vnc_display=44, ws_port=6144, base_sessions_dir=tmp_path)
    session.sample_name = "w32_c2_beacon.sh"
    session.status.sample_name = "w32_c2_beacon.sh"

    args_str = " ".join(session.build_qemu_args())
    assert "restrict=on" in args_str
    assert "guestfwd=tcp:192.168.100.2:4444-" in args_str
    assert f"127.0.0.1:{session.raw_c2_port}" in args_str or f"127.0.0.1 {session.raw_c2_port}" in args_str


def test_session_status_returns_sample_name_for_live_uploads(tmp_path: Path) -> None:
    """Verify GET /api/v1/sessions/{id}/status includes sample_name at top level and in session."""
    sample_file = tmp_path / "w32_beacon.sh"
    sample_file.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

    cfg = SessionConfig(
        session_id="sess_w32_status",
        os_profile=OSProfile.LINUX_ALPINE,
        sample_path=sample_file,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(config=cfg, vnc_display=46, ws_port=6146, base_sessions_dir=tmp_path)
    session.sample_name = "w32_beacon.sh"

    manager = get_manager()
    manager._sessions["sess_w32_status"] = session
    client = TestClient(app)
    try:
        resp = client.get("/api/v1/sessions/sess_w32_status/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["sample_name"] == "w32_beacon.sh"
        assert body["session"]["sample_name"] == "w32_beacon.sh"
    finally:
        manager._sessions.pop("sess_w32_status", None)


def test_guest_scripts_contain_transparent_nat_rules() -> None:
    """Verify Alpine build script, launcher, and agent telemetry cover transparent OUTPUT DNAT."""
    repo_root = Path(__file__).resolve().parents[2]
    build_sh = (repo_root / "guest" / "build_image.sh").read_text(encoding="utf-8")
    launcher_sh = (repo_root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    agent_py = (repo_root / "guest" / "agent.py").read_text(encoding="utf-8")

    for script_text in (build_sh, launcher_sh):
        assert "iptables -t nat -A OUTPUT" in script_text
        assert "--to-destination 192.168.100.2:80" in script_text
        assert "--to-destination 192.168.100.2:443" in script_text
        assert "--to-destination 192.168.100.2:4444" in script_text

    assert "transparent_nat" in agent_py
    assert "agent:status" in agent_py

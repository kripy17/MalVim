"""Wave 45: Tracerless kernel telemetry (ProcConnector + fanotify), trace_mode & dynamic cloaking tests."""

from __future__ import annotations

import importlib.util
import io
import os
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.sessions import get_manager
from app.hypervisor.models import OSProfile, SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession, SMBIOS_OEM_PROFILES
from app.main import app


def _load_guest_agent_module():
    root = Path(__file__).resolve().parents[2]
    agent_path = root / "guest" / "agent.py"
    spec = importlib.util.spec_from_file_location("malvim_guest_agent_w45", agent_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_dummy_channel():
    events: list[dict] = []

    class DummyChannel:
        socket_path = None

        def emit(self, ev: dict) -> None:
            events.append(ev)

        def close(self) -> None:
            pass

    return DummyChannel(), events


def test_proc_connector_fork_exec_exit_and_infra_filtering() -> None:
    agent_mod = _load_guest_agent_module()
    chan, _events = _make_dummy_channel()
    agent = agent_mod.InGuestAgent(channel=chan, auto_detonate=False, trace_mode="tracerless")
    agent.tracked_pids.add(200)
    mon = agent_mod.ProcConnectorMonitor(agent)

    # 1. FORK packet: parent=200 -> child=201
    fork_body = struct.pack("=IIQIIII", agent_mod.PROC_EVENT_FORK, 0, 1000, 200, 200, 201, 201)
    nl_fork = struct.pack("=IHHII", 36 + len(fork_body), 3, 0, 0, 1) + struct.pack("=IIIIHH", 1, 1, 0, 0, len(fork_body), 0) + fork_body

    # 2. EXEC packet for tracked child=201
    exec_body = struct.pack("=IIQII", agent_mod.PROC_EVENT_EXEC, 0, 2000, 201, 201)
    nl_exec = struct.pack("=IHHII", 36 + len(exec_body), 3, 0, 0, 1) + struct.pack("=IIIIHH", 1, 1, 0, 0, len(exec_body), 0) + exec_body

    # 3. EXEC packet for internal Openbox infra pid=301 (must be filtered)
    infra_body = struct.pack("=IIQII", agent_mod.PROC_EVENT_EXEC, 0, 3000, 301, 301)

    bodies = mon.iter_netlink_messages(nl_fork + nl_exec)
    assert len(bodies) == 2

    def fake_proc_info(pid: int) -> dict:
        if pid == 201:
            return {"exe": "/tmp/payload_child", "comm": "payload_child", "cmdline": "/tmp/payload_child --probe", "ppid": 200}
        if pid == 301:
            return {"exe": "/usr/bin/openbox", "comm": "openbox", "cmdline": "openbox-session", "ppid": 1}
        return {"exe": "", "comm": "", "cmdline": "", "ppid": 0}

    assert mon.decode_proc_event(bodies[0], proc_info_fn=fake_proc_info) is None
    assert 201 in agent.tracked_pids

    exec_ev = mon.decode_proc_event(bodies[1], proc_info_fn=fake_proc_info)
    assert exec_ev is not None
    assert exec_ev["source"] == "kernel_proc_connector"
    assert exec_ev["actor"]["pid"] == 201
    assert exec_ev["actor"]["ppid"] == 200
    assert exec_ev["severity"] == "suspicious"
    assert "kernel:proc_connector" in exec_ev["tags"]

    # Infra process filtered
    assert mon.decode_proc_event(infra_body, proc_info_fn=fake_proc_info) is None

    # 4. EXIT packet returns cached exe and cleans caches
    exit_body = struct.pack("=IIQIIIIII", agent_mod.PROC_EVENT_EXIT, 0, 4000, 201, 201, 0, 0, 200, 200)
    exit_ev = mon.decode_proc_event(exit_body, proc_info_fn=fake_proc_info)
    assert exit_ev is not None
    assert exit_ev["action"] == "exit"
    assert exit_ev["actor"]["exe"] == "/tmp/payload_child"
    assert exit_ev["source"] == "kernel_proc_connector"


def test_fanotify_decoy_detection_and_fd_cleanup(tmp_path: Path) -> None:
    agent_mod = _load_guest_agent_module()
    chan, _events = _make_dummy_channel()
    agent = agent_mod.InGuestAgent(channel=chan, auto_detonate=False, trace_mode="tracerless")
    fmon = agent_mod.FanotifyMonitor(agent)

    canary_doc = tmp_path / "financials.xlsx"
    canary_doc.write_bytes(os.urandom(512))

    # Build 3 metadata records:
    # fd=101 -> Honey-Vault O_RDONLY access on /root/.aws/credentials
    # fd=102 -> Benign synthetic chromium_profile/Login Data (must be ignored AND fd closed!)
    # fd=103 -> Infra xterm write (must be ignored AND fd closed!)
    fmt = fmon._STRUCT_FMT
    sz = fmon._STRUCT_SIZE
    rec1 = struct.pack(fmt, sz, 3, 0, sz, fmon.FAN_OPEN | fmon.FAN_ACCESS, 101, 701)
    rec2 = struct.pack(fmt, sz, 3, 0, sz, fmon.FAN_OPEN, 102, 702)
    rec3 = struct.pack(fmt, sz, 3, 0, sz, fmon.FAN_MODIFY, 103, 703)

    closed_fds: list[int] = []
    paths = {
        101: "/root/.aws/credentials",
        102: "/tmp/chromium_profile/Default/Login Data",
        103: "/tmp/mal_probe",
    }

    def fake_proc_info(pid: int) -> dict:
        if pid == 701:
            return {"exe": "/bin/cat", "comm": "cat", "cmdline": "cat /root/.aws/credentials", "ppid": 700}
        if pid == 702:
            return {"exe": "/usr/lib/chromium/chromium", "comm": "chromium", "cmdline": "chromium", "ppid": 1}
        return {"exe": "/usr/bin/xterm", "comm": "xterm", "cmdline": "xterm", "ppid": 1}

    events = fmon.parse_fanotify_events(
        rec1 + rec2 + rec3,
        fd_path_resolver=lambda fd: paths[fd],
        fd_closer=lambda fd: closed_fds.append(fd),
        proc_info_fn=fake_proc_info,
    )

    assert closed_fds == [101, 102, 103], "Every metadata.fd must always be closed to prevent fd leaks"
    assert len(events) == 1
    ev = events[0]
    assert ev["source"] == "kernel_fanotify"
    assert ev["target"]["path"] == "/root/.aws/credentials"
    assert ev["severity"] == "malicious"
    assert "honey_vault:breached" in ev["tags"]


def test_build_traced_command_tracerless_vs_strace(tmp_path: Path) -> None:
    agent_mod = _load_guest_agent_module()
    chan, events = _make_dummy_channel()
    target = tmp_path / "probe.sh"
    target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    with patch.object(agent_mod.shutil, "which", return_value="/usr/bin/strace"):
        agent_strace = agent_mod.InGuestAgent(channel=chan, auto_detonate=False, trace_mode="strace")
        cmd_s, _exec_s, log_s, has_s = agent_strace._build_traced_command(target)
        assert has_s is True
        assert log_s is not None
        assert "strace" in " ".join(cmd_s)

        agent_tl = agent_mod.InGuestAgent(channel=chan, auto_detonate=False, trace_mode="tracerless")
        cmd_tl, _exec_tl, log_tl, has_tl = agent_tl._build_traced_command(target)
        assert has_tl is False
        assert log_tl is None
        assert "strace" not in " ".join(cmd_tl)

        agent_tl.send_handshake()
        ready_evs = [e for e in events if e.get("action") == "ready"]
        assert ready_evs
        details = ready_evs[-1]["target"]["details"]
        assert details["trace_mode"] == "tracerless"
        assert "sensors" in details
        assert set(details["sensors"].keys()) == {"proc_connector", "fanotify"}


def test_dynamic_per_boot_cloaking_and_smbios_diversification(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    launcher = (root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    assert "c4a79e1b3d204f8a9c61e5b2703f8a14" not in launcher
    assert "ws-dev-01" not in launcher
    assert "ws-eng-04" not in launcher
    assert "/run/malvim-identity.initialized" in launcher
    assert "/dev/urandom" in launcher

    base_img = tmp_path / "base.qcow2"
    base_img.write_bytes(b"qcow2-stub")
    observed_products: set[str] = set()
    observed_vendors: set[str] = set()
    for i in range(40):
        cfg = SessionConfig(
            session_id=f"sess_smbios_{i}",
            custom_base_image=base_img,
            custom_sessions_dir=tmp_path / "sessions",
            trace_mode="tracerless",
        )
        sess = HypervisorSession(config=cfg, vnc_display=10 + i, ws_port=6080 + i)
        args_str = " ".join(sess.build_qemu_args())
        observed_products.add(sess.smbios_profile["product"])
        observed_vendors.add(sess.smbios_profile["manufacturer"])
        assert sess.smbios_profile["product"] in args_str
        assert sess.smbios_profile["board"] in args_str

    expected_products = {p["product"] for p in SMBIOS_OEM_PROFILES}
    assert len(observed_products) >= 2
    assert observed_products.issubset(expected_products)


@pytest.mark.asyncio
async def test_api_propagates_and_validates_trace_mode(tmp_path: Path) -> None:
    manager = get_manager()
    base_img = tmp_path / "base_linux.qcow2"
    base_img.write_bytes(b"stub")

    created_configs: list[SessionConfig] = []

    async def fake_create_session(cfg: SessionConfig, enqueue_if_busy: bool = True):
        created_configs.append(cfg)
        st = SessionStatus(
            session_id=cfg.session_id,
            state=SessionState.INTERACTING,
            sample_name=cfg.sample_path.name if cfg.sample_path else "clean_interactive_vm",
            trace_mode=cfg.trace_mode,
        )
        fake_sess = SimpleNamespace(
            session_id=cfg.session_id,
            status=st,
            ws_port=6089,
            config=cfg,
            sample_name=cfg.sample_path.name if cfg.sample_path else "clean_interactive_vm",
            sample_bytes=b"",
            static_result=None,
            preflight_report=None,
            secondary_payloads={},
            dropped_artifacts={},
            events_history=[],
            spawn=lambda: _async_noop(),
        )
        manager._sessions[cfg.session_id] = fake_sess
        return fake_sess

    async def _async_noop():
        return None

    with (
        patch.dict("app.api.sessions.OS_BASE_IMAGES", {OSProfile.LINUX_ALPINE: base_img}),
        patch.object(manager, "create_session", side_effect=fake_create_session),
        patch.dict(os.environ, {"MALVIM_TEST_AUTH_BYPASS": "1"}),
    ):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Invalid trace_mode returns 400
            r_bad = await client.post(
                "/api/v1/sessions",
                json={"os_profile": "linux_alpine", "trace_mode": "invalid_mode"},
            )
            assert r_bad.status_code == 400

            # 2. Clean VM with trace_mode=tracerless
            r_clean = await client.post(
                "/api/v1/sessions",
                json={"os_profile": "linux_alpine", "trace_mode": "tracerless"},
            )
            assert r_clean.status_code == 201, r_clean.text
            assert r_clean.json()["trace_mode"] == "tracerless"

            # 3. Detonate endpoint with trace_mode=tracerless
            r_det = await client.post(
                "/api/v1/sessions/detonate",
                files={"file": ("evasion.sh", io.BytesIO(b"#!/bin/sh\necho ok\n"), "text/x-sh")},
                data={"os_profile": "linux_alpine", "trace_mode": "tracerless"},
            )
            assert r_det.status_code == 201, r_det.text
            assert r_det.json()["trace_mode"] == "tracerless"

            # 4. /status returns trace_mode
            sid = r_det.json()["session_id"]
            r_stat = await client.get(f"/api/v1/sessions/{sid}/status")
            assert r_stat.status_code == 200
            assert r_stat.json()["trace_mode"] == "tracerless"

            manager._sessions.pop(r_clean.json()["session_id"], None)
            manager._sessions.pop(sid, None)

    assert [c.trace_mode for c in created_configs] == ["tracerless", "tracerless"]


def test_frontend_upload_modal_has_tracerless_toggle() -> None:
    root = Path(__file__).resolve().parents[2]
    src = (root / "frontend" / "src" / "deck" / "topbar" / "SampleUploadModal.tsx").read_text(encoding="utf-8")
    assert "checkbox-tracerless-mode" in src
    assert "trace_mode" in src
    assert "TracerPid=0" in src

"""Wave 46: Clean-VM ProcConnector tree polish, admin-gated network_mode & active_sessions registry."""

from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.sessions import get_manager
from app.core.config import settings
from app.db.audit import AuditLogger
from app.db.vault import ThreatVault
from app.hypervisor.models import OSProfile, SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app


class _EnforceAuthCtx:
    """Temporarily enforce AUTH_ENABLED=True and disable MALVIM_TEST_AUTH_BYPASS."""

    def __enter__(self):
        self.prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
        os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"
        self.prev_auth = settings.AUTH_ENABLED
        object.__setattr__(settings, "AUTH_ENABLED", True)
        return self

    def __exit__(self, *exc):
        object.__setattr__(settings, "AUTH_ENABLED", self.prev_auth)
        if self.prev_bypass is None:
            os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
        else:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = self.prev_bypass


def test_clean_vm_tree_excludes_ubuntu_bootstrap_and_synthetic_sample_root() -> None:
    root = Path(__file__).resolve().parents[2]
    dag_src = (root / "frontend" / "src" / "deck" / "right" / "ProcessTreeDag.tsx").read_text(encoding="utf-8")
    builder_src = (root / "frontend" / "src" / "deck" / "services" / "processTreeBuilder.ts").read_text(encoding="utf-8")

    for tok in (
        "cloud-init",
        "systemd-journald",
        "systemd-udevd",
        "systemd-resolved",
        "systemd-timesyncd",
        "systemd-networkd",
        "systemd-logind",
        "systemd-executor",
        "snapd",
        "agetty",
        "dpkg",
        "debconf",
    ):
        assert tok in dag_src
        assert tok in builder_src

    assert "if (isCleanInteractiveVm)" in dag_src
    assert "if (!hasExplicitThreatNode)" in dag_src
    assert "flattenedMalwareList: []" in dag_src

    topbar_src = (root / "frontend" / "src" / "deck" / "topbar" / "TopBar.tsx").read_text(encoding="utf-8")
    vnc_src = (root / "frontend" / "src" / "deck" / "left" / "VncDeck.tsx").read_text(encoding="utf-8")
    assert "CONTROLLED EGRESS" in topbar_src
    assert "CONTROLLED EGRESS" in vnc_src


def test_qemu_args_airgapped_vs_controlled_egress_vs_offline(tmp_path: Path) -> None:
    base_img = tmp_path / "base.qcow2"
    base_img.write_bytes(b"stub")

    # 1. Default airgapped keeps restrict=on
    sess_air = HypervisorSession(
        config=SessionConfig(
            session_id="sess_air_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmp_path / "sessions",
        ),
        vnc_display=12,
        ws_port=6082,
    )
    args_air = " ".join(sess_air.build_qemu_args())
    assert "restrict=on" in args_air
    assert "filter-dump,id=dump0" in args_air
    assert "malvim.net_mode=controlled_egress" not in args_air

    # 2. Offline omits network completely
    sess_off = HypervisorSession(
        config=SessionConfig(
            session_id="sess_off_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmp_path / "sessions",
            enable_network=False,
        ),
        vnc_display=13,
        ws_port=6083,
    )
    assert sess_off.network_mode == "offline"
    assert "-net none" in " ".join(sess_off.build_qemu_args())

    # 3. Controlled egress omits restrict=on, keeps PCAP filter-dump and signals fw_cfg + kernel cmdline
    sess_eg = HypervisorSession(
        config=SessionConfig(
            session_id="sess_eg_1",
            custom_base_image=base_img,
            custom_sessions_dir=tmp_path / "sessions",
            network_mode="controlled_egress",
        ),
        vnc_display=14,
        ws_port=6084,
    )
    args_eg = " ".join(sess_eg.build_qemu_args())
    assert "restrict=on" not in args_eg
    assert "filter-dump,id=dump0" in args_eg
    assert "name=opt/malvim.net_mode,string=controlled_egress" in args_eg

    launcher = (Path(__file__).resolve().parents[2] / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    assert "malvim.net_mode=controlled_egress" in launcher
    assert "/sys/firmware/qemu_fw_cfg/by_name/opt/malvim.net_mode/raw" in launcher


@pytest.mark.asyncio
async def test_controlled_egress_requires_server_opt_in_and_admin_role(tmp_path: Path) -> None:
    manager = get_manager()
    base_img = tmp_path / "base.qcow2"
    base_img.write_bytes(b"stub")

    async def fake_create_session(cfg: SessionConfig, enqueue_if_busy: bool = True):
        st = SessionStatus(
            session_id=cfg.session_id,
            state=SessionState.INTERACTING,
            sample_name=cfg.sample_path.name if cfg.sample_path else "clean_interactive_vm",
            trace_mode=cfg.trace_mode,
            network_mode=cfg.network_mode,
        )
        fake_sess = SimpleNamespace(
            session_id=cfg.session_id,
            status=st,
            ws_port=6091,
            config=cfg,
            network_mode=cfg.network_mode,
            sample_name=st.sample_name,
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

    AuditLogger.reset_instance()
    AuditLogger.get_instance(db_path=tmp_path / "audit_w46.db")
    prev_egress = settings.ALLOW_CONTROLLED_EGRESS
    try:
        with (
            _EnforceAuthCtx(),
            patch.dict("app.api.sessions.OS_BASE_IMAGES", {OSProfile.LINUX_ALPINE: base_img}),
            patch.object(manager, "create_session", side_effect=fake_create_session),
        ):
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                # 1. Default ALLOW_CONTROLLED_EGRESS=False -> 403 even for admin
                object.__setattr__(settings, "ALLOW_CONTROLLED_EGRESS", False)
                r1 = await client.post(
                    "/api/v1/sessions",
                    headers={"X-API-Key": settings.ADMIN_API_KEY},
                    json={"os_profile": "linux_alpine", "network_mode": "controlled_egress"},
                )
                assert r1.status_code == 403

                # 2. Enabled on server, but analyst role -> 403
                object.__setattr__(settings, "ALLOW_CONTROLLED_EGRESS", True)
                r2 = await client.post(
                    "/api/v1/sessions/detonate",
                    headers={"X-API-Key": settings.ANALYST_API_KEY},
                    files={"file": ("probe.sh", io.BytesIO(b"#!/bin/sh\necho 1\n"), "text/x-sh")},
                    data={"os_profile": "linux_alpine", "network_mode": "controlled_egress"},
                )
                assert r2.status_code == 403

                # 3. Enabled on server AND admin role -> 201 + audit entry
                r3 = await client.post(
                    "/api/v1/sessions",
                    headers={"X-API-Key": settings.ADMIN_API_KEY},
                    json={"os_profile": "linux_alpine", "network_mode": "controlled_egress"},
                )
                assert r3.status_code == 201, r3.text
                body = r3.json()
                assert body["network_mode"] == "controlled_egress"
                sid = body["session_id"]

                r_stat = await client.get(
                    f"/api/v1/sessions/{sid}/status",
                    headers={"X-API-Key": settings.ADMIN_API_KEY},
                )
                assert r_stat.status_code == 200
                assert r_stat.json()["network_mode"] == "controlled_egress"
                manager._sessions.pop(sid, None)

                logs = AuditLogger.get_instance().get_recent(limit=25)
                assert any(e["action"] == "launch_controlled_egress" for e in logs)
    finally:
        object.__setattr__(settings, "ALLOW_CONTROLLED_EGRESS", prev_egress)
        AuditLogger.reset_instance()


@pytest.mark.asyncio
async def test_active_sessions_registry_and_reconcile_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "vault_w46.db"
    ThreatVault.reset_instance()
    vault = ThreatVault.get_instance(db_path=db_path)

    sess_dir_orphan = tmp_path / "sessions" / "sess_orphan_1"
    sess_dir_orphan.mkdir(parents=True, exist_ok=True)
    (sess_dir_orphan / "agent.sock").write_bytes(b"")
    (sess_dir_orphan / "overlay.qcow2").write_bytes(b"stale")

    sess_dir_recycled = tmp_path / "sessions" / "sess_recycled_2"
    sess_dir_recycled.mkdir(parents=True, exist_ok=True)

    vault.upsert_active_session(
        session_id="sess_orphan_1",
        qemu_pid=44444,
        os_profile="linux_alpine",
        network_mode="airgapped",
        vnc_display=15,
        ws_port=6085,
        qmp_socket_path=str(sess_dir_orphan / "qmp.sock"),
        session_dir=str(sess_dir_orphan),
        state="interacting",
    )
    vault.upsert_active_session(
        session_id="sess_recycled_2",
        qemu_pid=55555,
        os_profile="linux_ubuntu",
        network_mode="airgapped",
        vnc_display=16,
        ws_port=6086,
        qmp_socket_path=str(sess_dir_recycled / "qmp.sock"),
        session_dir=str(sess_dir_recycled),
        state="interacting",
    )
    assert len(vault.list_active_sessions()) == 2

    mgr = SessionManager(sessions_dir=tmp_path / "sessions")
    killed_calls: list[tuple[int, int]] = []

    def fake_cmdline(pid: int) -> str:
        # 44444 actually belongs to malvim-sess_orphan_1; 55555 was recycled by an unrelated daemon
        if pid == 44444:
            return "qemu-system-x86_64 -name malvim-sess_orphan_1 -m 512"
        if pid == 55555:
            return "/usr/sbin/cron -f"
        return ""

    def fake_kill(pid: int, sig: int) -> None:
        killed_calls.append((pid, sig))

    with patch("app.hypervisor.session_manager.os.kill", side_effect=fake_kill):
        summary = await mgr.reconcile_orphaned_sessions(pid_cmdline_reader=fake_cmdline)

    assert summary["reconciled_count"] == 2
    assert set(summary["cleaned_rows"]) == {"sess_orphan_1", "sess_recycled_2"}
    assert summary["reclaimed_pids"] == [44444]
    assert summary["cleaned_overlays"] == 1
    assert all(pid == 44444 for pid, _ in killed_calls), "Must NEVER signal unrelated PID 55555"
    assert not (sess_dir_orphan / "agent.sock").exists()
    assert not (sess_dir_orphan / "overlay.qcow2").exists()
    assert vault.list_active_sessions() == []

    # Admin RBAC check on POST /api/v1/system/reconcile
    with _EnforceAuthCtx():
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_unauth = await client.post("/api/v1/system/reconcile")
            assert r_unauth.status_code == 401
            r_analyst = await client.post(
                "/api/v1/system/reconcile",
                headers={"X-API-Key": settings.ANALYST_API_KEY},
            )
            assert r_analyst.status_code == 403
            r_admin = await client.post(
                "/api/v1/system/reconcile",
                headers={"X-API-Key": settings.ADMIN_API_KEY},
            )
            assert r_admin.status_code == 200
            assert r_admin.json()["status"] == "ok"

    ThreatVault.reset_instance()

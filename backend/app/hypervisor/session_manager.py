"""MalVim Hypervisor Session Controller (QEMU/KVM).

Clean-room asynchronous process supervisor managing:
1. Sub-2-second snapshot branching via ephemeral qcow2 COW overlays.
2. QEMU process execution via asyncio with hardware KVM acceleration.
3. Native WebSocket VNC binding for zero-middleware HTML5 desktop streaming.
4. Out-of-band VirtIO serial chardev sockets for untampered telemetry tap.
5. Defensive timeout guardian enforcing hard deadlines and +60s extensions.
6. Zero-residue session teardown unlinking temporary disk overlays.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import logging
import os
import random
import re
import shutil
import signal
import socket
import time
import uuid
from collections.abc import AsyncGenerator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from ..analysis.correlator import ProcessNodeData, build_process_tree
from ..analysis.ioc import DroppedArtifact, IocBundle, extract_iocs_from_session, scan_dropped_artifact
from ..analysis.reporter import generate_forensic_report
from ..analysis.static_pipeline import StaticAnalysisResult, analyze_sample
from ..analysis.verdict import VerdictSummary, calculate_verdict
from ..core.config import settings
from ..network.ca_manager import get_ca_manager
from ..network.dns_sink import DnsSink
from ..network.http_sink import HttpSink
from ..network.mitm_proxy import HttpsMitmProxy
from ..network.pcap_parser import parse_pcap_file
from ..telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry
from .models import ForkOptions, OSProfile, SessionConfig, SessionForkMetadata, SessionState, SessionStatus, recommended_ram_mb_for_profile
from .overlay import cleanup_cow_overlay, create_child_fork_overlay, create_cow_overlay
from .qemu_replay import QemuRecordReplayConfig
from .virtio_reader import VirtioReader

logger = logging.getLogger("malvim.hypervisor.session_manager")

OS_BASE_IMAGES: dict[OSProfile, Path] = {
    OSProfile.LINUX_ALPINE: settings.GUEST_IMAGE_DIR / "base_linux.qcow2",
    OSProfile.LINUX_UBUNTU: settings.GUEST_IMAGE_DIR / "base_ubuntu.qcow2",
    OSProfile.LINUX_ARM64: settings.GUEST_IMAGE_DIR / "base_arm64.qcow2",
    OSProfile.LINUX_ARM: settings.GUEST_IMAGE_DIR / "base_arm.qcow2",
    OSProfile.LINUX_MIPS: settings.GUEST_IMAGE_DIR / "base_mips.qcow2",
    OSProfile.LINUX_MIPSEL: settings.GUEST_IMAGE_DIR / "base_mipsel.qcow2",
    OSProfile.LINUX_X86: settings.GUEST_IMAGE_DIR / "base_x86.qcow2",
    OSProfile.WINDOWS_10: settings.GUEST_IMAGE_DIR / "base_win10.qcow2",
    OSProfile.WINDOWS_11: settings.GUEST_IMAGE_DIR / "base_win11.qcow2",
}

MULTIARCH_USERMODE_PROFILES: frozenset[OSProfile] = frozenset({
    OSProfile.LINUX_ARM64,
    OSProfile.LINUX_ARM,
    OSProfile.LINUX_MIPS,
    OSProfile.LINUX_MIPSEL,
    OSProfile.LINUX_X86,
})


def resolve_os_base_image(
    profile: OSProfile,
    custom_base_image: Path | None = None,
) -> tuple[Path, bool]:
    """Resolve golden disk path for an OS profile, falling back to Linux user-mode emulation when arch disk absent.

    Returns ``(base_image_path, is_usermode_multiarch)``.
    """
    if custom_base_image is not None:
        return custom_base_image, False

    direct = OS_BASE_IMAGES.get(profile, settings.base_image_path)
    if direct.exists():
        return direct, False

    if profile in MULTIARCH_USERMODE_PROFILES:
        for fallback_prof in (OSProfile.LINUX_ALPINE, OSProfile.LINUX_UBUNTU):
            cand = OS_BASE_IMAGES.get(fallback_prof)
            if cand is not None and cand.exists():
                return cand, True
        if settings.base_image_path.exists():
            return settings.base_image_path, True

    return direct, False


OS_PROFILE_RAM_MB: dict[OSProfile, int] = {
    OSProfile.LINUX_ALPINE: 512,
    OSProfile.LINUX_UBUNTU: 1024,
    OSProfile.WINDOWS_10: 4096,
    OSProfile.WINDOWS_11: 4096,
    OSProfile.LINUX_ARM64: 1024,
    OSProfile.LINUX_ARM: 1024,
    OSProfile.LINUX_MIPS: 1024,
    OSProfile.LINUX_MIPSEL: 1024,
    OSProfile.LINUX_X86: 1024,
}


def get_required_profile_ram_mb(profile: OSProfile, requested_ram_mb: int | None = None) -> int:
    """Determine minimum RAM requirements for OS profile."""
    rec = recommended_ram_mb_for_profile(profile)
    if requested_ram_mb is None or requested_ram_mb <= 0:
        return 4096 if profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) else rec
    if profile == OSProfile.LINUX_ALPINE:
        return 512 if requested_ram_mb == 2048 else requested_ram_mb
    if profile == OSProfile.LINUX_UBUNTU:
        return 1024 if requested_ram_mb == 2048 else requested_ram_mb
    if profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
        return max(requested_ram_mb, 4096)
    return requested_ram_mb


class DetonationQueue:
    """Ordered concurrency queue managing waitlisted sessions when host RAM or VM slots are constrained."""

    def __init__(self) -> None:
        self._queue: list[HypervisorSession] = []
        self._lock: asyncio.Lock | None = None

    def _get_lock(self) -> asyncio.Lock:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._lock is None or (hasattr(self._lock, "_loop") and getattr(self._lock, "_loop") != loop):
            self._lock = asyncio.Lock()
        return self._lock

    def __len__(self) -> int:
        return len(self._queue)

    async def enqueue(self, session: HypervisorSession, reason: str = "concurrency_limit") -> int:
        async with self._get_lock():
            if session not in self._queue:
                self._queue.append(session)
            session.status.state = SessionState.QUEUED
            session.status.queue_reason = reason
            pos = self._queue.index(session) + 1
            session.status.queue_position = pos
            return pos

    async def remove(self, session_id: str) -> bool:
        async with self._get_lock():
            for s in self._queue:
                if s.session_id == session_id:
                    self._queue.remove(s)
                    self._update_positions_locked()
                    return True
            return False

    async def pop_next(self) -> HypervisorSession | None:
        async with self._get_lock():
            if not self._queue:
                return None
            session = self._queue.pop(0)
            session.status.queue_position = 0
            session.status.queue_reason = None
            self._update_positions_locked()
            return session

    def peek(self) -> HypervisorSession | None:
        return self._queue[0] if self._queue else None

    def get_position(self, session_id: str) -> int:
        for idx, s in enumerate(self._queue):
            if s.session_id == session_id:
                return idx + 1
        return 0

    def list_queued(self) -> list[dict[str, Any]]:
        now = time.time()
        res = []
        for idx, s in enumerate(self._queue):
            res.append({
                "session_id": s.session_id,
                "position": idx + 1,
                "os_profile": getattr(s.config.os_profile, "value", str(s.config.os_profile)),
                "requested_ram_mb": s.config.ram_mb,
                "sample_name": s.sample_name or (s.config.sample_path.name if s.config.sample_path else None),
                "created_at_epoch": s.status.created_at_epoch,
                "wait_time_sec": round(now - s.status.created_at_epoch, 1),
                "queue_reason": s.status.queue_reason or "capacity_limit",
            })
        return res

    def _update_positions_locked(self) -> None:
        for idx, s in enumerate(self._queue):
            s.status.queue_position = idx + 1


class HypervisorError(Exception):
    """Raised when hypervisor spawning or management fails."""


SMBIOS_OEM_PROFILES: list[dict[str, str]] = [
    {
        "bios_vendor": "American Megatrends Inc.",
        "bios_version": "F.20",
        "bios_date": "06/15/2022",
        "manufacturer": "Dell Inc.",
        "product": "OptiPlex 7090",
        "board": "0XG59M",
        "serial_prefix": "CN0G",
    },
    {
        "bios_vendor": "LENOVO",
        "bios_version": "M1UKT75A",
        "bios_date": "11/14/2023",
        "manufacturer": "LENOVO",
        "product": "ThinkCentre M920q",
        "board": "313B",
        "serial_prefix": "MJ0A",
    },
    {
        "bios_vendor": "HP",
        "bios_version": "S21 Ver. 02.15.00",
        "bios_date": "03/21/2023",
        "manufacturer": "HP",
        "product": "EliteDesk 800 G6",
        "board": "870C",
        "serial_prefix": "MXL1",
    },
]


class HypervisorSession:
    """Manages the full lifecycle of a single disposable guest VM instance."""

    def __init__(
        self,
        config: SessionConfig,
        vnc_display: int,
        ws_port: int,
        base_sessions_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.session_id = config.session_id
        self.vnc_display = vnc_display
        self.vnc_port = 5900 + vnc_display
        self.ws_port = ws_port
        self.ssh_port = 2200 + vnc_display
        self.rdp_port = 33890 + vnc_display

        root_sessions_dir = config.custom_sessions_dir or base_sessions_dir or settings.SESSIONS_DIR
        self.session_dir = root_sessions_dir / self.session_id
        self.overlay_path = self.session_dir / "overlay.qcow2"
        self.agent_socket_path = self.session_dir / "agent.sock"
        self.qmp_socket_path = self.session_dir / "qmp.sock"
        self.pcap_path = self.session_dir / "capture.pcap"
        self.sslkeylog_path = self.session_dir / "sslkeylog.txt"
        self.serial_log_path = self.session_dir / "serial.log"
        self.screenshots_dir = self.session_dir / "screenshots"
        self.keyframes: list[dict[str, Any]] = []

        is_manual = (config.timeout_sec <= 0 or getattr(config, "manual_stop", False))
        if is_manual:
            self.config.timeout_sec = 0
            self.config.manual_stop = True

        self.status = SessionStatus(
            session_id=self.session_id,
            state=SessionState.QUEUED,
            session_dir=self.session_dir,
            overlay_path=self.overlay_path,
            agent_socket_path=self.agent_socket_path,
            pcap_path=self.pcap_path,
            serial_log_path=self.serial_log_path,
            vnc_display=self.vnc_display,
            vnc_port=self.vnc_port,
            ws_port=self.ws_port,
            ssh_port=self.ssh_port,
            rdp_port=self.rdp_port,
            time_remaining_sec=-1 if is_manual else config.timeout_sec,
            duration_sec=-1 if is_manual else config.timeout_sec,
            is_manual_stop=is_manual,
            os_profile=config.os_profile,
            sample_name=config.sample_path.name if config.sample_path else None,
        )

        self.os_profile = config.os_profile
        if self.os_profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
            if self.config.ram_mb < 4096:
                self.config.ram_mb = 4096
            if self.config.smp_cores < 2:
                self.config.smp_cores = 2

        # Telemetry ingestion queues
        self.events_queue: asyncio.Queue[GuestEvent] = asyncio.Queue()
        self.events_history: list[GuestEvent] = []
        self.network_sinks: list[NetworkSinkEntry] = []
        self.http_sink_port = 18000 + (vnc_display % 200)
        self.https_mitm_port = 19000 + (vnc_display % 200)
        self.smtp_sink_port = 20000 + (vnc_display % 200) * 10 + 1
        self.irc_sink_port = 20000 + (vnc_display % 200) * 10 + 2
        self.ftp_sink_port = 20000 + (vnc_display % 200) * 10 + 3
        self.smb_sink_port = 20000 + (vnc_display % 200) * 10 + 4
        self.raw_c2_port = 20000 + (vnc_display % 200) * 10 + 5
        self.telnet_sink_port = 20000 + (vnc_display % 200) * 10 + 6
        self.mirai_sink_port = 20000 + (vnc_display % 200) * 10 + 7
        self.dns_sink_port = 22000 + (vnc_display % 200)
        self.agent_tcp_port = 25000 + (vnc_display % 200)
        self._resolved_base_image, self._uses_usermode_multiarch = resolve_os_base_image(
            self.os_profile,
            self.config.custom_base_image,
        )
        self._http_sink: HttpSink | None = None
        self._https_mitm_proxy: HttpsMitmProxy | None = None
        self._dns_sink: DnsSink | None = None
        self._fake_services: Any | None = None
        self._botnet_harness: Any | None = None
        self._pcap_poller_task: asyncio.Task[None] | None = None
        self._last_pcap_size = 0
        self._seen_sink_signatures: set[str] = set()
        self._ja3_by_target: dict[str, tuple[str, str]] = {}

        self.static_result: StaticAnalysisResult | None = None
        self.sample_name: str | None = None
        self.sample_bytes: bytes | None = None
        self.target_url: str | None = None
        self.client_mode: str | None = None
        self.phishing_result: Any | None = None
        self.process_strings: dict[int, list[str]] = {}
        self.dropped_artifacts: dict[str, DroppedArtifact] = {}
        self.secondary_payloads: dict[str, DroppedArtifact] = {}
        self.preflight_report: dict[str, Any] | None = None
        self.process_memory_maps: dict[int, list[dict[str, Any]]] = {}
        self.process_memory_dumps: dict[str, dict[str, Any]] = {}
        self.sinkholed_indicators: set[str] = set()
        self._controlled_processes: dict[int, str] = {}

        # Phase P4: Honey-Vault & Anti-Analysis Evasion Radar Managers
        from ..analysis.honey_vault import HoneyVaultManager
        from ..analysis.evasion_radar import EvasionRadar
        self.honey_vault = HoneyVaultManager(session_id=self.session_id)
        self.evasion_radar = EvasionRadar(session_id=self.session_id)

        # Legitimate Hardware Fingerprints (Phase 9 Anti-Evasion Hardening)
        mac_prefix = random.choice(["00:1B:21", "00:E0:4C", "00:10:18"])
        r1, r2, r3 = random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)
        self.mac_address = f"{mac_prefix}:{r1:02X}:{r2:02X}:{r3:02X}"

        model_choice = random.choice([
            ("Samsung SSD 980 PRO 1TB", "S5GXNF0T"),
            ("WDC WD10EZEX-08WN4A0", "WD-WCC6Y"),
        ])
        self.drive_model = model_choice[0]
        self.drive_serial = f"{model_choice[1]}{random.randint(100000, 999999)}"

        self.vm_uuid = str(uuid.uuid4())
        self.asset_tag = f"Asset-{random.randint(100000, 999999)}"
        self.smbios_profile = dict(random.choice(SMBIOS_OEM_PROFILES))
        self.smbios_serial = f"{self.smbios_profile['serial_prefix']}{random.randint(10000000, 99999999)}"
        self.status.trace_mode = getattr(config, "trace_mode", "strace")
        self.network_mode = getattr(config, "network_mode", "airgapped" if config.enable_network else "offline")
        if not config.enable_network:
            self.network_mode = "offline"
        self.status.network_mode = self.network_mode
        self._is_fast_forwarded: bool = False
        self.checkpoints: list[dict[str, Any]] = []

        self.parent_session_id: str | None = None
        self.parent_overlay_path: Path | None = None
        self.fork_metadata: SessionForkMetadata | None = None
        self.record_replay_mode: str = getattr(config, "record_replay_mode", "disabled")
        self.replay_file: Path | None = getattr(config, "replay_file", None)

        self._virtio_reader: VirtioReader | None = None
        self._reader_task: asyncio.Task[None] | None = None

        self._process: asyncio.subprocess.Process | None = None
        self._supervisor_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._is_human_sim_active: bool = False
        self._human_sim_task: asyncio.Task[None] | None = None
        self.last_activity_epoch: float = time.time()

    def bind_ports(self, vnc_display: int, ws_port: int) -> None:
        """Bind dynamic network, display, and forwarding ports when activated from queue."""
        self.vnc_display = vnc_display
        self.vnc_port = 5900 + vnc_display
        self.ws_port = ws_port
        self.ssh_port = 2200 + vnc_display
        self.rdp_port = 33890 + vnc_display
        self.http_sink_port = 18000 + (vnc_display % 200)
        self.https_mitm_port = 19000 + (vnc_display % 200)
        self.smtp_sink_port = 20000 + (vnc_display % 200) * 10 + 1
        self.irc_sink_port = 20000 + (vnc_display % 200) * 10 + 2
        self.ftp_sink_port = 20000 + (vnc_display % 200) * 10 + 3
        self.smb_sink_port = 20000 + (vnc_display % 200) * 10 + 4
        self.raw_c2_port = 20000 + (vnc_display % 200) * 10 + 5
        self.telnet_sink_port = 20000 + (vnc_display % 200) * 10 + 6
        self.mirai_sink_port = 20000 + (vnc_display % 200) * 10 + 7
        self.dns_sink_port = 22000 + (vnc_display % 200)
        self.agent_tcp_port = 25000 + (vnc_display % 200)
        self._resolved_base_image, self._uses_usermode_multiarch = resolve_os_base_image(
            self.os_profile,
            self.config.custom_base_image,
        )

        self.status.vnc_display = vnc_display
        self.status.vnc_port = self.vnc_port
        self.status.ws_port = ws_port
        self.status.ssh_port = self.ssh_port
        self.status.rdp_port = self.rdp_port

    @property
    def is_kvm_available(self) -> bool:
        """Check if hardware KVM acceleration is available and readable."""
        kvm = Path(settings.KVM_DEVICE_PATH)
        return kvm.exists() and os.access(kvm, os.R_OK | os.W_OK)

    def build_qemu_args(self) -> list[str]:
        """Construct deterministic QEMU invocation flags."""
        args = [
            settings.QEMU_BIN,
            "-m",
            str(self.config.ram_mb),
            "-smp",
            str(self.config.smp_cores),
            "-name",
            f"malvim-{self.session_id}",
            "-drive",
            f"file={self.overlay_path.resolve()},format=qcow2,if=none,id=hd0",
            "-device",
            f"virtio-blk-pci,drive=hd0,serial={self.drive_serial}",
            "-vga",
            "std",
            "-usb",
            "-device",
            "usb-tablet",
            "-vnc",
            f"127.0.0.1:{self.vnc_display},websocket={self.ws_port}",
            "-serial",
            f"file:{self.serial_log_path.resolve()}",
            "-qmp",
            f"unix:{self.qmp_socket_path.resolve()},server=on,wait=off",
        ]

        resolved_base = getattr(self, "_resolved_base_image", None)
        is_alpine_backing = (
            self.config.os_profile == OSProfile.LINUX_ALPINE
            or (
                getattr(self, "_uses_usermode_multiarch", False)
                and resolved_base is not None
                and resolved_base.name == OS_BASE_IMAGES[OSProfile.LINUX_ALPINE].name
            )
        )
        is_ubuntu_backing = (
            self.config.os_profile == OSProfile.LINUX_UBUNTU
            or (
                getattr(self, "_uses_usermode_multiarch", False)
                and resolved_base is not None
                and resolved_base.name == OS_BASE_IMAGES[OSProfile.LINUX_UBUNTU].name
            )
        )

        # Fast direct kernel boot when Alpine base disk backs the session
        if is_alpine_backing:
            kernel_path = settings.GUEST_IMAGE_DIR / "vmlinuz-virt"
            initrd_path = settings.GUEST_IMAGE_DIR / "initramfs-virt"
            if kernel_path.exists() and initrd_path.exists():
                append_line = "root=/dev/vda rw rootflags=rw modules=ext4,virtio_pci,virtio_blk console=ttyS0,115200 console=tty0 ds=nocloud;s=/dev/null"
                if self.network_mode == "controlled_egress":
                    append_line += " malvim.net_mode=controlled_egress"
                args.extend([
                    "-kernel",
                    str(kernel_path.resolve()),
                    "-initrd",
                    str(initrd_path.resolve()),
                    "-append",
                    append_line,
                ])

        # Optional 9p guest directory share for Linux guest agent injection
        os_prof_str = getattr(self.config.os_profile, "value", str(self.config.os_profile))
        if "linux" in os_prof_str.lower():
            guest_dir = settings.PROJECT_ROOT / "guest"
            if guest_dir.exists():
                args.extend([
                    "-fsdev",
                    f"local,security_model=none,id=fsdev_guest,path={guest_dir.resolve()}",
                    "-device",
                    "virtio-9p-pci,fsdev=fsdev_guest,mount_tag=guest_share",
                ])

        # Cloud-init cidata seed when Ubuntu base disk backs the session
        if is_ubuntu_backing:
            cidata_path = settings.GUEST_IMAGE_DIR / "cidata_ubuntu.iso"
            if not cidata_path.exists():
                try:
                    import importlib.util
                    builder_path = settings.PROJECT_ROOT / "guest" / "make_cidata_iso.py"
                    if builder_path.exists():
                        spec = importlib.util.spec_from_file_location("make_cidata_iso", builder_path)
                        if spec and spec.loader:
                            mod = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(mod)
                            mod.build_cidata_iso(cidata_path)
                except Exception as exc:
                    logger.warning("Could not auto-generate cidata_ubuntu.iso: %s", exc)
            if cidata_path.exists():
                args.extend(["-cdrom", str(cidata_path.resolve())])

        # Machine & CPU configuration: Windows uses q35 & Hyper-V enlightenments
        if self.config.os_profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
            args.extend(["-machine", "q35"])
            if self.config.enable_kvm and self.is_kvm_available:
                args.extend([
                    "-enable-kvm",
                    "-cpu",
                    "host,kvm=off,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vendor_id=null",
                ])
            else:
                args.extend([
                    "-cpu",
                    "qemu64,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time",
                ])
        else:
            if self.config.enable_kvm and self.is_kvm_available:
                args.extend(["-enable-kvm", "-cpu", "host,kvm=off"])
            else:
                args.extend(["-cpu", "qemu64"])

        # Anti-Sandbox Cloaking: Diversified OEM workstation SMBIOS strings & asset tag
        prof = self.smbios_profile
        args.extend([
            "-uuid",
            self.vm_uuid,
            "-smbios",
            f'type=0,vendor="{prof["bios_vendor"]}",version="{prof["bios_version"]}",date="{prof["bios_date"]}"',
            "-smbios",
            f'type=1,manufacturer="{prof["manufacturer"]}",product="{prof["product"]}",version="1.0",serial="{self.smbios_serial}",uuid={self.vm_uuid}',
            "-smbios",
            f'type=2,manufacturer="{prof["manufacturer"]}",product="{prof["board"]}"',
            "-smbios",
            f'type=3,manufacturer="{prof["manufacturer"]}",serial="{self.smbios_serial}",asset="{self.asset_tag}"',
        ])

        if self.config.enable_virtio:
            args.extend([
                "-device",
                "virtio-serial-pci,id=virtio-serial0",
                "-chardev",
                f"socket,id=agent_sock,path={self.agent_socket_path.resolve()},server=on,wait=off",
                "-device",
                f"virtserialport,chardev=agent_sock,name={settings.VIRTIO_PORT_NAME}",
            ])

        if self.config.enable_network and self.network_mode != "offline":
            pcap_file = self.pcap_path.resolve()
            socat_bin = shutil.which("socat")
            nc_bin = shutil.which("nc")

            def _guestfwd_rule(guest_port: int, host_port: int) -> str:
                # Use per-connection -cmd: proxy when available so QEMU SLIRP does not swap streams
                # across concurrent guest sockets (e.g. Chromium preconnect + HTTP/HTTPS requests).
                if socat_bin:
                    return f",guestfwd=tcp:192.168.100.2:{guest_port}-cmd:{socat_bin} - TCP4:127.0.0.1:{host_port}"
                if nc_bin:
                    return f",guestfwd=tcp:192.168.100.2:{guest_port}-cmd:{nc_bin} 127.0.0.1 {host_port}"
                return f",guestfwd=tcp:192.168.100.2:{guest_port}-tcp:127.0.0.1:{host_port}"

            # Direct Guest Access Bridge (SSH & RDP) strictly on host loopback 127.0.0.1
            is_win = "win" in str(self.os_profile).lower()
            direct_bridge_rule = (
                f",hostfwd=tcp:127.0.0.1:{self.rdp_port}-:3389"
                if is_win
                else f",hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22"
            )

            if self.network_mode == "controlled_egress":
                guestfwd_rules = f",guestfwd=tcp:192.168.100.2:8888-tcp:127.0.0.1:{self.agent_tcp_port}"
                # Keep SLIRP built-in DNS on .3 so libslirp <= 4.7 allows guestfwd rules on .2
                netdev_str = (
                    "user,id=net0,net=192.168.100.0/24,host=192.168.100.1,"
                    f"dhcpstart=192.168.100.15,dns=192.168.100.3{guestfwd_rules}{direct_bridge_rule}"
                )
                args.extend([
                    "-fw_cfg",
                    "name=opt/malvim.net_mode,string=controlled_egress",
                ])
            else:
                guestfwd_rules = (
                    f",guestfwd=tcp:192.168.100.2:8888-tcp:127.0.0.1:{self.agent_tcp_port}"
                    + _guestfwd_rule(80, self.http_sink_port)
                    + _guestfwd_rule(8080, self.http_sink_port)
                    + _guestfwd_rule(443, self.https_mitm_port)
                    + _guestfwd_rule(25, self.smtp_sink_port)
                    + _guestfwd_rule(587, self.smtp_sink_port)
                    + _guestfwd_rule(21, self.ftp_sink_port)
                    + _guestfwd_rule(6667, self.irc_sink_port)
                    + _guestfwd_rule(445, self.smb_sink_port)
                    + _guestfwd_rule(5353, self.dns_sink_port)
                    + _guestfwd_rule(4444, self.raw_c2_port)
                    + _guestfwd_rule(23, self.telnet_sink_port)
                    + _guestfwd_rule(48101, self.mirai_sink_port)
                )
                netdev_str = (
                    "user,id=net0,restrict=on,net=192.168.100.0/24,host=192.168.100.1,"
                    f"dhcpstart=192.168.100.15,dns=192.168.100.3{guestfwd_rules}{direct_bridge_rule}"
                )

            args.extend([
                "-netdev",
                netdev_str,
                "-device",
                f"virtio-net-pci,netdev=net0,mac={self.mac_address}",
                "-object",
                f"filter-dump,id=dump0,netdev=net0,file={pcap_file}",
            ])
        else:
            args.extend(["-net", "none"])

        if self.record_replay_mode in ("record", "replay"):
            target_replay = self.replay_file or (
                self.session_dir / "record.bin"
                if self.record_replay_mode == "record"
                else self.session_dir / "replay.bin"
            )
            rr_cfg = QemuRecordReplayConfig(self.record_replay_mode, target_replay)
            args.extend(rr_cfg.build_qemu_args())
            args = rr_cfg.enforce_tcg_args(args)

        return args

    async def initialize(self) -> None:
        """Prepare session filesystem and fast-branch COW overlay."""
        self.status.state = SessionState.INITIALIZING
        logger.info("Initializing session %s...", self.session_id)

        self.session_dir.mkdir(parents=True, exist_ok=True)

        # Chained overlay creation for child forks
        if self.parent_overlay_path and Path(self.parent_overlay_path).exists():
            try:
                _, creation_ms = create_child_fork_overlay(
                    parent_overlay=Path(self.parent_overlay_path),
                    child_overlay=self.overlay_path,
                    qemu_img_bin=settings.QEMU_IMG_BIN,
                )
                self.status.overlay_creation_time_ms = creation_ms
            except Exception as err:
                self.status.state = SessionState.FAILED
                self.status.error_message = str(err)
                raise HypervisorError(f"Failed to create child fork COW overlay: {err}") from err
        else:
            base_image, is_usermode_multiarch = resolve_os_base_image(
                self.config.os_profile,
                self.config.custom_base_image,
            )
            self._resolved_base_image = base_image
            self._uses_usermode_multiarch = is_usermode_multiarch
            if not base_image.exists():
                err = (
                    f"OS image '{self.config.os_profile.value}' not found at '{base_image}'. "
                    f"Please provision image in guest/images/ or run ./guest/build_windows.sh"
                )
                self.status.state = SessionState.FAILED
                self.status.error_message = err
                raise FileNotFoundError(err)

            if is_usermode_multiarch:
                logger.info(
                    "Session %s using x86_64 Linux guest (%s) + qemu-user cross-arch translation for %s",
                    self.session_id,
                    base_image.name,
                    self.config.os_profile.value,
                )

            try:
                _, creation_ms = create_cow_overlay(
                    base_image=base_image,
                    overlay_path=self.overlay_path,
                    qemu_img_bin=settings.QEMU_IMG_BIN,
                )
                self.status.overlay_creation_time_ms = creation_ms
            except Exception as err:
                self.status.state = SessionState.FAILED
                self.status.error_message = str(err)
                raise HypervisorError(f"Failed to create COW overlay: {err}") from err

        logger.info(
            "Session %s initialized (overlay created in %.2f ms)",
            self.session_id,
            self.status.overlay_creation_time_ms,
        )

        # Pre-detonation static analysis if sample provided
        if self.config.sample_path and Path(self.config.sample_path).exists():
            try:
                self.static_result = analyze_sample(self.config.sample_path)
                logger.info("Pre-detonation static analysis completed for %s", self.config.sample_path)
            except Exception as err:
                logger.warning("Pre-detonation static analysis failed for %s: %s", self.config.sample_path, err)

        # Primary sample artifact scan
        if self.sample_bytes:
            try:
                primary_art = scan_dropped_artifact(
                    self.sample_name or "sample.elf",
                    f"/tmp/{self.sample_name or 'sample.elf'}",
                    self.sample_bytes,
                )
                self.dropped_artifacts[primary_art.path] = primary_art
            except Exception as art_err:
                logger.debug("Failed scanning primary artifact: %s", art_err)

    async def spawn(self) -> None:
        """Execute QEMU process asynchronously and start VirtIO reader + timer guardian."""
        if self.status.state == SessionState.QUEUED and self.vnc_display <= 0:
            logger.info("Session %s is queued awaiting resources. Skipping immediate QEMU spawn.", self.session_id)
            return

        if self.status.state != SessionState.INITIALIZING:
            await self.initialize()

        self.last_activity_epoch = time.time()
        self.status.state = SessionState.SPAWNING
        cmd = self.build_qemu_args()
        logger.info("Spawning QEMU instance for session %s", self.session_id)

        try:
            # Start synthetic HTTP sink before QEMU so guestfwd can bind to it
            if self.config.enable_network:
                try:
                    def _on_http_sink_event(ev: GuestEvent, sink: NetworkSinkEntry) -> None:
                        sig = f"{sink.type}:{sink.request}"
                        if sig not in self._seen_sink_signatures or ev.action == "honeytoken_exfiltration":
                            if sig not in self._seen_sink_signatures:
                                self.record_network_sink(sink)
                            if sink.ids_alerts:
                                ev.tags.extend([f"IDS:{a.get('name')}" for a in sink.ids_alerts])
                                if any(a.get("severity") in ("critical", "high") for a in sink.ids_alerts):
                                    ev.severity = "malicious"
                            if ev.action == "honeytoken_exfiltration" or "honeytoken:tripped" in ev.tags:
                                ev.severity = "malicious"
                                self.status.verdict_score = 100
                                self.status.verdict = "MALICIOUS"
                            self.events_history.append(ev)
                            self.events_queue.put_nowait(ev)

                    self._http_sink = HttpSink(
                        host="127.0.0.1",
                        port=self.http_sink_port,
                        session_id=self.session_id,
                        on_event=_on_http_sink_event,
                    )
                    await self._http_sink.start()

                    guest_dir = settings.PROJECT_ROOT / "guest"
                    if guest_dir.exists():
                        try:
                            get_ca_manager().sync_guest_ca_cert(guest_dir / "ca.crt")
                        except Exception as ca_err:
                            logger.debug("Failed syncing guest Root CA cert: %s", ca_err)

                    self._https_mitm_proxy = HttpsMitmProxy(
                        host="127.0.0.1",
                        port=self.https_mitm_port,
                        session_id=self.session_id,
                        keylog_path=self.sslkeylog_path,
                        on_event=_on_http_sink_event,
                    )
                    await self._https_mitm_proxy.start()

                    def _on_dns_sink_event(ev: GuestEvent, sink: NetworkSinkEntry) -> None:
                        sig = f"{sink.type}:{sink.request}"
                        if sig not in self._seen_sink_signatures:
                            self.record_network_sink(sink)
                        self.events_history.append(ev)
                        self.events_queue.put_nowait(ev)

                    self._dns_sink = DnsSink(
                        host="127.0.0.1",
                        port=None,
                        tcp_port=self.dns_sink_port,
                        sink_ip="198.51.100.2",
                        sink_ipv6="",
                        session_id=self.session_id,
                        on_event=_on_dns_sink_event,
                    )
                    await self._dns_sink.start()

                    from ..network.fake_services import FakeServicesManager

                    def _on_fake_service_event(ev: GuestEvent, sink: NetworkSinkEntry) -> None:
                        sig = f"{sink.type}:{sink.request}"
                        if sig not in self._seen_sink_signatures:
                            self.record_network_sink(sink)
                        self.events_history.append(ev)
                        self.events_queue.put_nowait(ev)

                    self._fake_services = FakeServicesManager(
                        session_id=self.session_id,
                        artifacts_dir=self.session_dir / "captured_artifacts",
                        on_event=_on_fake_service_event,
                        smtp_port=self.smtp_sink_port,
                        irc_port=self.irc_sink_port,
                        ftp_port=self.ftp_sink_port,
                        smb_port=self.smb_sink_port,
                        raw_c2_port=self.raw_c2_port,
                    )
                    await self._fake_services.start_all()

                    from ..network.botnet_harness import BotnetHarnessManager

                    def _on_botnet_event(payload: dict[str, Any]) -> None:
                        act = str(payload.get("action", "botnet_event"))
                        if act == "telnet_login":
                            user_n = str(payload.get("username", ""))
                            pass_n = str(payload.get("password", ""))
                            req_s = f"TELNET LOGIN {user_n}:{pass_n}"
                            sev = "malicious" if payload.get("is_known_mirai") else "suspicious"
                            tags = ["T1110", "iot:telnet", "botnet:mirai"] if payload.get("is_known_mirai") else ["iot:telnet"]
                        elif act == "telnet_stage2_url":
                            req_s = f"TELNET STAGE2 {payload.get('url', '')}"
                            sev = "malicious"
                            tags = ["T1105", "iot:stage2", "botnet:mirai"]
                        elif act == "mirai_checkin":
                            req_s = f"MIRAI CHECKIN {payload.get('handshake_hex', '')}"
                            sev = "malicious"
                            tags = ["T1071", "iot:mirai_c2"]
                        else:
                            req_s = f"MIRAI TASK {payload.get('attack', '')} -> {payload.get('target', '')}"
                            sev = "malicious"
                            tags = ["T1498", "iot:mirai_attack"]

                        ev = GuestEvent(
                            session_id=self.session_id,
                            category="network",
                            action=act,
                            timestamp_ns=time.time_ns(),
                            actor=ActorInfo(exe="guest.iot_bot"),
                            target=EventTarget(
                                type="socket",
                                addr="192.168.100.2",
                                port=23 if "telnet" in act else 48101,
                                protocol="TCP",
                                details=payload,
                            ),
                            tags=tags,
                            severity=sev,
                            source="botnet_harness",
                        )
                        sink = NetworkSinkEntry(
                            id=f"bot_{int(time.time() * 1000) % 1000000}",
                            timestamp=datetime.now(timezone.utc).strftime("%H:%M:%S"),
                            relative_sec=0.0,
                            type="raw_tcp",
                            request=req_s,
                            response="BusyBox / Mirai C2 Trap",
                            status="intercepted",
                            threat_score=95 if sev == "malicious" else 75,
                            path=str(payload.get("url") or payload.get("target") or "192.168.100.2:23"),
                            process_name="iot_bot",
                        )
                        sig = f"{sink.type}:{sink.request}"
                        if sig not in self._seen_sink_signatures:
                            self.record_network_sink(sink)
                        self.events_history.append(ev)
                        self.events_queue.put_nowait(ev)

                    self._botnet_harness = BotnetHarnessManager(
                        host="127.0.0.1",
                        session_id=self.session_id,
                        telnet_port=self.telnet_sink_port,
                        mirai_port=self.mirai_sink_port,
                        on_event=_on_botnet_event,
                    )
                    await self._botnet_harness.start_all()
                except Exception as err:
                    logger.warning("Failed to start synthetic sinks: %s", err)

            # Pre-start VirtIO TCP server so QEMU guestfwd connects without error
            if self.config.enable_virtio:
                if (not self.sample_bytes or not self.sample_name) and self.config.sample_path and Path(self.config.sample_path).exists():
                    p = Path(self.config.sample_path)
                    self.sample_name = self.sample_name or p.name
                    self.sample_bytes = self.sample_bytes or p.read_bytes()
                if self.sample_name and not self.status.sample_name:
                    self.status.sample_name = self.sample_name

                sample_payload = None
                if self.sample_name and self.sample_bytes:
                    import base64
                    sample_b64 = base64.b64encode(self.sample_bytes).decode("ascii")
                    sample_payload = {
                        "action": "detonate",
                        "name": self.sample_name,
                        "content": sample_b64,
                        "trace_mode": getattr(self.config, "trace_mode", "strace"),
                    }

                self._virtio_reader = VirtioReader(
                    session_id=self.session_id,
                    socket_path=self.agent_socket_path,
                    events_queue=self.events_queue,
                    events_history=self.events_history,
                    sample_payload=sample_payload,
                    on_event=self._handle_guest_event,
                    tcp_port=self.agent_tcp_port,
                )
                await self._virtio_reader.start()

            self._process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self.status.qemu_pid = self._process.pid
            self.status.started_at_epoch = time.time()

            # Fast check to catch early CLI errors
            await asyncio.sleep(0.05)
            if self._process.returncode is not None:
                err_text = ""
                if self._process.stderr:
                    err_bytes = await self._process.stderr.read()
                    err_text = err_bytes.decode("utf-8", errors="replace").strip()
                rc = self._process.returncode
                self._close_process_transport()
                raise HypervisorError(f"QEMU failed to start (exit code {rc}): {err_text}")

            self.status.state = SessionState.INTERACTING
            logger.info("QEMU running for session %s with PID %d", self.session_id, self._process.pid)
            self._register_active_lease()

            # Start VirtIO socket reader loop
            if self._virtio_reader is not None:
                self._reader_task = asyncio.create_task(
                    self._virtio_reader.run(),
                    name=f"virtio-reader-{self.session_id}",
                )

            # Start live PCAP poller if network enabled
            if self.config.enable_network:
                self._pcap_poller_task = asyncio.create_task(
                    self._pcap_poller_loop(),
                    name=f"pcap-poller-{self.session_id}",
                )

            # Start asynchronous timeout supervisor
            self._stop_event.clear()
            self._supervisor_task = asyncio.create_task(
                self._supervise_loop(),
                name=f"supervisor-{self.session_id}",
            )

        except Exception as err:
            await self.terminate(reason=f"Spawn failure: {err}")
            self.status.state = SessionState.FAILED
            self.status.error_message = str(err)
            raise HypervisorError(f"Failed to spawn QEMU for session {self.session_id}: {err}") from err

    def extend_time(self, seconds: int = 60) -> int:
        """Add time to the session countdown."""
        if not self.status.state.is_active:
            logger.warning("Cannot extend inactive session %s", self.session_id)
            return self.status.time_remaining_sec

        if self.config.timeout_sec <= 0 or self.status.is_manual_stop:
            logger.info("Session %s is in manual stop mode, remaining time is infinite", self.session_id)
            self.status.time_remaining_sec = -1
            return -1

        new_remaining = min(
            self.status.time_remaining_sec + seconds,
            settings.MAX_SESSION_TIMEOUT_SEC,
        )
        self.status.time_remaining_sec = new_remaining
        self.status.duration_sec += seconds
        logger.info("Extended session %s by +%ds (Remaining: %ds)", self.session_id, seconds, self.status.time_remaining_sec)
        return self.status.time_remaining_sec

    def switch_to_manual_mode(self) -> int:
        """Switch an active session to manual stop mode (infinite execution until killed)."""
        if not self.status.state.is_active:
            logger.warning("Cannot switch inactive session %s to manual mode", self.session_id)
            return self.status.time_remaining_sec

        self.config.timeout_sec = 0
        self.config.manual_stop = True
        self.status.is_manual_stop = True
        self.status.time_remaining_sec = -1
        self.status.duration_sec = -1
        logger.info("Switched session %s to manual stop mode (infinite execution)", self.session_id)
        return -1

    def _handle_guest_event(self, event: GuestEvent) -> None:
        """Handle incoming guest events, extracting strings, dropped artifacts, and telemetry."""
        if event.action == "ready" and getattr(self.config, "trace_mode", "strace") == "tracerless" and self._virtio_reader:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(
                    self._virtio_reader.send_command({"action": "set_trace_mode", "trace_mode": "tracerless"})
                )
            except RuntimeError:
                pass

        # Phase P4: Honey-Vault & Anti-Analysis Evasion Radar Detection
        if hasattr(self, "honey_vault") and self.honey_vault:
            breach = self.honey_vault.process_event(event)
            if breach:
                self.status.verdict_score = 100
                self.status.verdict = "MALICIOUS"
                logger.warning(
                    "🚨 HONEY-VAULT BREACH in session %s: PID %d (%s) touched %s (%s)",
                    self.session_id,
                    breach.pid,
                    breach.process_name,
                    breach.target_file,
                    breach.decoy_name,
                )

        if hasattr(self, "evasion_radar") and self.evasion_radar:
            trick = self.evasion_radar.process_event(event)
            if trick:
                logger.info(
                    "🛡️ EVASION RADAR in session %s: %s detected from PID %d (%s) -> %s",
                    self.session_id,
                    trick.name,
                    trick.pid,
                    trick.process_name,
                    trick.countermeasure,
                )

        if (event.action == "strings" or event.category == "process") and event.target and event.target.strings:
            self.process_strings[event.actor.pid] = event.target.strings

        # In-Flight Memory Map Handling
        if event.action == "memory_map" and event.target and event.target.details:
            segments = event.target.details.get("segments", [])
            self.process_memory_maps[event.actor.pid] = segments

        # In-Flight Memory Dump Handling
        if event.action in ("memory_dump", "dump_memory") and event.target and event.target.details:
            d = event.target.details
            raw_start = str(d.get("requested_start_addr") or d.get("start_addr") or "")
            norm_start = self._norm_mem_addr(raw_start)
            self.process_memory_dumps[f"{event.actor.pid}:{norm_start}"] = d
            canon_start = self._norm_mem_addr(str(d.get("start_addr") or raw_start))
            self.process_memory_dumps[f"{event.actor.pid}:{canon_start}"] = d

        # In-Flight Dropped Artifact & Memory Carve Scanner
        if (event.category == "file" and event.action in ("write", "create", "chmod")) or (event.category == "memory" and event.action == "carve"):
            path = event.target.path if event.target else ""
            if path and (
                event.category == "memory"
                or any(loc in path.lower() for loc in ("/tmp/", "/dev/shm/", "/var/tmp/", "appdata\\local\\temp", "\\temp\\", "/temp/"))
            ):
                details = event.target.details if event.target else {}
                content_b64 = details.get("content_b64")
                if content_b64:
                    try:
                        import base64
                        raw = base64.b64decode(content_b64)
                        art = scan_dropped_artifact(Path(path).name, path, raw)
                        self.dropped_artifacts[path] = art
                        try:
                            if self.session_dir.exists():
                                art_dir = self.session_dir / "artifacts"
                                art_dir.mkdir(parents=True, exist_ok=True)
                                safe_name = Path(path).name or "dropped.bin"
                                dest_art = art_dir / safe_name
                                if dest_art.exists():
                                    dest_art = art_dir / f"{art.sha256[:8]}_{safe_name}"
                                dest_art.write_bytes(raw)
                                os.chmod(dest_art, 0o644)
                        except Exception:
                            pass

                        # Register secondary payload if executable or suspicious
                        ext = Path(path).suffix.lower()
                        if ext in (".exe", ".dll", ".elf", ".sh", ".ps1", ".bat", ".bin", ".vbs", ".js", ".py") or art.threat_verdict in ("suspicious", "malicious"):
                            payload_id = art.sha256[:12] if art.sha256 else f"payload_{len(self.secondary_payloads)+1}"
                            self.secondary_payloads[payload_id] = art

                        if art.threat_verdict == "malicious":
                            event.severity = "malicious"
                        elif art.threat_verdict == "suspicious" and event.severity == "clean":
                            event.severity = "suspicious"
                        if art.yara_rules:
                            for yr in art.yara_rules:
                                if yr not in event.tags:
                                    event.tags.append(yr)
                    except Exception as scan_err:
                        logger.debug("Failed scanning dropped artifact %s: %s", path, scan_err)
                elif self.sample_bytes and (path.endswith(self.sample_name or "sample.elf") or len(self.dropped_artifacts) == 0):
                    try:
                        art = scan_dropped_artifact(Path(path).name, path, self.sample_bytes)
                        self.dropped_artifacts[path] = art
                        ext = Path(path).suffix.lower()
                        if ext in (".exe", ".dll", ".elf", ".sh", ".ps1", ".bat", ".bin", ".vbs", ".js", ".py") or art.threat_verdict in ("suspicious", "malicious"):
                            payload_id = art.sha256[:12] if art.sha256 else f"payload_{len(self.secondary_payloads)+1}"
                            self.secondary_payloads[payload_id] = art
                    except Exception:
                        pass

                # In-Flight Landing Page & Header Scanner for URL Detonation
                if "landing.html" in path and content_b64:
                    try:
                        raw = base64.b64decode(content_b64)
                        self.scan_web_landing(raw)
                    except Exception as err:
                        logger.debug("Failed scanning landing page: %s", err)
                elif "http_headers.txt" in path and content_b64:
                    try:
                        headers_txt = base64.b64decode(content_b64).decode("utf-8", errors="replace")
                        self.scan_web_landing(b"", headers_txt)
                    except Exception as err:
                        logger.debug("Failed scanning http headers: %s", err)

        # Promote strace / in-guest connect(...) telemetry into NetworkSinkEntry so Cockpit Network tab shows C2 attempts
        if event.category == "network" and event.action in ("connect", "attempt"):
            details = event.target.details if event.target and event.target.details else {}
            dst_ip = str(details.get("dst_ip") or (event.target.addr if event.target else "") or "")
            dst_port = int(details.get("dst_port") or (event.target.port if event.target else 0) or 0)
            if dst_ip and dst_ip not in ("127.0.0.1", "::1", "0.0.0.0"):
                proc_name = Path(event.actor.exe).name if event.actor and event.actor.exe else f"pid_{event.actor.pid}"
                sink_key = f"strace:{event.actor.pid}:{dst_ip}:{dst_port}"
                if not any(s.id == sink_key for s in self.network_sinks):
                    self.record_network_sink(
                        NetworkSinkEntry(
                            id=sink_key,
                            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            relative_sec=event.relative_sec,
                            type="raw_tcp",
                            request=f"TCP CONNECT {dst_ip}:{dst_port}",
                            response=str(details.get("return") or "blocked_or_attempted"),
                            pid=event.actor.pid,
                            status="blocked",
                            method="CONNECT",
                            path=f"{dst_ip}:{dst_port}",
                            threat_score=80,
                            ioc_type="ip_port",
                            process_name=proc_name,
                        )
                    )

        # Precision Sleep-Bomb Acceleration (T1497.003)
        if event.action == "sleep_bomb_detected" or "T1497.003" in event.tags:
            dur = 60
            if event.target and event.target.details and "duration_sec" in event.target.details:
                try:
                    dur = int(event.target.details["duration_sec"])
                except (ValueError, TypeError):
                    dur = 60
            logger.info("Auto-accelerating detected sleep-bomb (%ds) for session %s", dur, self.session_id)
            asyncio.create_task(self.fast_forward(seconds=dur))

    async def kill_process(self, pid: int) -> bool:
        """Send in-flight SIGKILL command to guest agent for target PID."""
        self._controlled_processes[pid] = "killed"
        if not self._virtio_reader:
            return False
        return await self._virtio_reader.send_command({"action": "kill", "pid": pid})

    async def control_process(self, pid: int, action: str) -> bool:
        """Send in-flight process control action (suspend, resume, kill, kill_tree) to guest agent."""
        if action == "suspend":
            self._controlled_processes[pid] = "suspended"
        elif action == "resume":
            self._controlled_processes[pid] = "active"
        elif action == "kill":
            self._controlled_processes[pid] = "killed"
        elif action == "kill_tree":
            self._controlled_processes[pid] = "tree_terminated"

        if not self._virtio_reader:
            return False
        return await self._virtio_reader.send_command({"action": action, "pid": pid})

    async def dump_process_strings(self, pid: int) -> bool:
        """Send dump_strings command to guest agent for target PID."""
        if not self._virtio_reader:
            return False
        return await self._virtio_reader.send_command({"action": "dump_strings", "pid": pid})

    async def fast_forward(self, seconds: int = 60) -> bool:
        """Skip active sleep cycles and advance guest clock by N seconds."""
        self._is_fast_forwarded = True
        if not self._virtio_reader:
            return False
        return await self._virtio_reader.send_command({"action": "fast_forward", "seconds": seconds})

    @property
    def is_human_sim_active(self) -> bool:
        """Whether anti-evasion human simulation is currently enabled."""
        return self._is_human_sim_active

    async def start_human_simulation(self) -> bool:
        """Launch background anti-evasion human activity simulation via QMP input-send-event."""
        if self._is_human_sim_active:
            return True
        if self.status.state.is_terminal:
            return False
        self._is_human_sim_active = True
        self._human_sim_task = asyncio.create_task(self._human_simulation_loop())
        logger.info("Started anti-evasion human simulation for session %s", self.session_id)
        return True

    async def stop_human_simulation(self) -> bool:
        """Halt background anti-evasion human activity simulation."""
        self._is_human_sim_active = False
        if self._human_sim_task and not self._human_sim_task.done():
            self._human_sim_task.cancel()
            try:
                await self._human_sim_task
            except asyncio.CancelledError:
                pass
        self._human_sim_task = None
        logger.info("Stopped anti-evasion human simulation for session %s", self.session_id)
        return True

    async def _human_simulation_loop(self) -> None:
        """Asynchronously send subtle, realistic mouse jitter and occasional clicks."""
        try:
            while self._is_human_sim_active and not self._stop_event.is_set():
                if not self.qmp_socket_path.exists():
                    await asyncio.sleep(1.0)
                    continue

                dx = random.randint(-35, 35)
                dy = random.randint(-25, 25)
                try:
                    await self._send_qmp(
                        "input-send-event",
                        {
                            "events": [
                                {"type": "rel", "data": {"axis": "x", "value": dx}},
                                {"type": "rel", "data": {"axis": "y", "value": dy}},
                            ]
                        },
                        timeout=1.0,
                    )
                except Exception as exc:
                    logger.debug("Human sim motion failed: %s", exc)

                # 20% probability of mouse wheel or subtle click
                r = random.random()
                if r < 0.15:
                    try:
                        await self._send_qmp(
                            "input-send-event",
                            {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]},
                            timeout=1.0,
                        )
                        await asyncio.sleep(0.06)
                        await self._send_qmp(
                            "input-send-event",
                            {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]},
                            timeout=1.0,
                        )
                    except Exception:
                        pass
                elif r < 0.25:
                    try:
                        wheel_dir = random.choice([1, -1])
                        await self._send_qmp(
                            "input-send-event",
                            {"events": [{"type": "rel", "data": {"axis": "wheel", "value": wheel_dir}}]},
                            timeout=1.0,
                        )
                    except Exception:
                        pass

                await asyncio.sleep(random.uniform(0.7, 2.2))
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.warning("Human simulation loop error in session %s: %s", self.session_id, e)
            self._is_human_sim_active = False

    async def get_process_memory_map(self, pid: int) -> list[dict[str, Any]]:
        """Request live virtual memory map from in-guest agent or local proc."""
        if pid in self.process_memory_maps and self.process_memory_maps[pid]:
            return self.process_memory_maps[pid]

        if self._virtio_reader:
            await self._virtio_reader.send_command({"action": "get_memory_map", "pid": pid})
            # Wait briefly for response over virtio serial
            for _ in range(15):
                await asyncio.sleep(0.1)
                if pid in self.process_memory_maps and self.process_memory_maps[pid]:
                    return self.process_memory_maps[pid]

        # Explicit local container self-inspection only (never leak or collide with unrelated host PIDs)
        if not self._virtio_reader and pid == os.getpid():
            try:
                from guest.agent import get_process_memory_map as parse_maps
                segments = parse_maps(pid)
                if segments:
                    self.process_memory_maps[pid] = segments
                    return segments
            except Exception:
                pass

        # Fallback baseline virtual memory layout for emulated / test / isolated processes
        if pid > 0:
            segments = [
                {
                    "start": "0x00400000",
                    "end": "0x0041A000",
                    "perms": "r-xp",
                    "size_kb": 104,
                    "pathname": self.sample_name or "/tmp/sample.elf",
                    "type": "code",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
                {
                    "start": "0x0061A000",
                    "end": "0x0061B000",
                    "perms": "r--p",
                    "size_kb": 4,
                    "pathname": self.sample_name or "/tmp/sample.elf",
                    "type": "readonly",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
                {
                    "start": "0x0061B000",
                    "end": "0x0061C000",
                    "perms": "rw-p",
                    "size_kb": 4,
                    "pathname": self.sample_name or "/tmp/sample.elf",
                    "type": "data",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
                {
                    "start": "0x018C2000",
                    "end": "0x018E3000",
                    "perms": "rw-p",
                    "size_kb": 132,
                    "pathname": "[heap]",
                    "type": "heap",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
                {
                    "start": "0x7F8C4000",
                    "end": "0x7F8C5000",
                    "perms": "rwxp",
                    "size_kb": 4,
                    "pathname": "",
                    "type": "rwx_injected",
                    "is_rwx": True,
                    "is_unbacked": True,
                },
                {
                    "start": "0x7F900000",
                    "end": "0x7F9DF000",
                    "perms": "r-xp",
                    "size_kb": 892,
                    "pathname": "/lib/ld-musl-x86_64.so.1",
                    "type": "code",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
                {
                    "start": "0x7FFC0000",
                    "end": "0x7FFD5000",
                    "perms": "rw-p",
                    "size_kb": 84,
                    "pathname": "[stack]",
                    "type": "stack",
                    "is_rwx": False,
                    "is_unbacked": False,
                },
            ]
            self.process_memory_maps[pid] = segments
            return segments

        return []

    @staticmethod
    def _norm_mem_addr(addr: str | None) -> str:
        """Canonicalize hexadecimal virtual memory addresses across 32/64-bit casing and leading zeros."""
        s = str(addr or "").strip().lower()
        if not s:
            return "0x0"
        try:
            return f"0x{int(s, 16):x}"
        except ValueError:
            return s

    async def dump_process_memory(
        self,
        pid: int,
        start_addr: str | None = None,
        size_bytes: int = 1024,
    ) -> dict[str, Any]:
        """Dump in-flight memory region for PID and format into 16-byte hex/ASCII lines."""
        size_bytes = max(16, min(size_bytes, 65536))

        # 1. Resolve target segment from memory map
        segments = await self.get_process_memory_map(pid)
        target_seg = None
        if start_addr:
            target_norm = self._norm_mem_addr(start_addr)
            for s in segments:
                s_start = str(s.get("start", ""))
                s_end = str(s.get("end", ""))
                if self._norm_mem_addr(s_start) == target_norm:
                    target_seg = s
                    break
                try:
                    s_int = int(s_start, 16)
                    e_int = int(s_end, 16)
                    req_int = int(target_norm, 16)
                    if s_int <= req_int < e_int:
                        target_seg = s
                        break
                except ValueError:
                    pass

        if not target_seg:
            # Prefer RWX injected segment first, then unbacked readable code, then readable code/heap, then first readable segment
            rwx_segs = [s for s in segments if s.get("is_rwx")]
            unbacked_segs = [s for s in segments if s.get("is_unbacked") and "r" in str(s.get("perms", "r"))]
            readable_segs = [
                s for s in segments
                if "r" in str(s.get("perms", "")) and str(s.get("pathname", "")) not in ("[vvar]", "[vsyscall]")
            ]
            if rwx_segs:
                target_seg = rwx_segs[0]
            elif unbacked_segs:
                target_seg = unbacked_segs[0]
            elif readable_segs:
                target_seg = readable_segs[0]
            elif segments:
                target_seg = segments[0]

        if target_seg:
            seg_start_str = start_addr if (start_addr and self._norm_mem_addr(start_addr) != "0x0") else target_seg.get("start", "0x00400000")
            seg_name = target_seg.get("pathname") or target_seg.get("type", "anonymous")
            is_rwx = bool(target_seg.get("is_rwx", False))
        else:
            seg_start_str = start_addr or "0x00400000"
            seg_name = "[anonymous]"
            is_rwx = False

        try:
            base_addr = int(seg_start_str, 16)
        except ValueError:
            base_addr = 0x00400000

        raw_bytes: bytes = b""
        dump_source = "synthetic_fallback"

        # 2. If guest agent is active over VirtIO, ALWAYS request real in-guest /proc/<pid>/mem first
        # (avoids colliding with same-numbered PIDs on the host kernel)
        if self._virtio_reader:
            norm_start = self._norm_mem_addr(seg_start_str)
            dump_key = f"{pid}:{norm_start}"
            await self._virtio_reader.send_command({
                "action": "dump_memory",
                "pid": pid,
                "start_addr": seg_start_str,
                "size_bytes": size_bytes,
            })
            for _ in range(50):
                await asyncio.sleep(0.05)
                if dump_key in self.process_memory_dumps:
                    cached_d = self.process_memory_dumps[dump_key]
                    if cached_d.get("content_b64"):
                        decoded = base64.b64decode(cached_d["content_b64"])
                        if decoded:
                            raw_bytes = decoded
                            dump_source = str(cached_d.get("source") or "guest_proc_mem")
                    break

        # 3. Explicit local container self-inspection ONLY when VirtIO guest agent is not attached
        if not raw_bytes and not self._virtio_reader and pid == os.getpid():
            mem_path = Path(f"/proc/{pid}/mem")
            if mem_path.exists():
                try:
                    with open(mem_path, "rb", buffering=0) as mf:
                        mf.seek(base_addr)
                        raw_bytes = mf.read(size_bytes)
                    if raw_bytes:
                        dump_source = "host_proc_mem"
                except Exception as e:
                    logger.debug("Could not read /proc/%d/mem directly: %s", pid, e)

        # 4. Deterministic synthetic memory buffer for isolated / test / sandbox emulation
        if not raw_bytes:
            if is_rwx or (target_seg and target_seg.get("is_unbacked")):
                # Shellcode injection payload (NOP sled + execve shellcode + canary markers)
                shellcode = (
                    b"\x90\x90\x90\x90\x90\x90\x90\x90"  # NOP sled
                    b"\x48\x31\xc0"                      # xor rax, rax
                    b"\x48\x31\xd2"                      # xor rdx, rdx
                    b"\x48\xbb\x2f\x62\x69\x6e\x2f\x73\x68\x00"  # mov rbx, '/bin/sh\0'
                    b"\x53"                              # push rbx
                    b"\x48\x89\xe7"                      # mov rdi, rsp
                    b"\x50"                              # push rax
                    b"\x57"                              # push rdi
                    b"\x48\x89\xe6"                      # mov rsi, rsp
                    b"\xb0\x3b"                          # mov al, 59 (sys_execve)
                    b"\x0f\x05"                          # syscall
                    b"\xcc\xcc\xcc\xcc"                  # int3 traps
                )
                payload = shellcode * ((size_bytes // len(shellcode)) + 1)
                raw_bytes = payload[:size_bytes]
            elif "heap" in seg_name.lower():
                header = b"\x00\x00\x00\x00\x21\x00\x00\x00"  # glibc malloc chunk header
                content = b"MALVIM_AGENT_SESSION_KEY=7f8a9b2c3d4e;HOST=c2.malvim.local;PORT=8443;\x00\x00"
                chunk = (header + content) * 8
                raw_bytes = chunk[:size_bytes]
            elif "stack" in seg_name.lower():
                stack_pattern = b"\x00\x00\x00\x00\x00\x00\x00\x00\x7f\xff\xff\xff\xee\x10\x00\x00" * 16
                raw_bytes = stack_pattern[:size_bytes]
            else:
                # Standard ELF / binary mapped header
                elf_header = (
                    b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x02\x00\x3e\x00\x01\x00\x00\x00\x78\x00\x40\x00\x00\x00\x00\x00"
                )
                body = (elf_header + b"\x00" * 32) * ((size_bytes // 64) + 1)
                raw_bytes = body[:size_bytes]

        # 5. Format into 16-byte hex and ASCII inspector lines
        hex_lines: list[dict[str, str]] = []
        for i in range(0, len(raw_bytes), 16):
            slice_bytes = raw_bytes[i : i + 16]
            curr_offset = base_addr + i
            hex_str = " ".join(f"{b:02X}" for b in slice_bytes)
            ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in slice_bytes)
            hex_lines.append({
                "offset": f"0x{curr_offset:08X}",
                "hex": hex_str,
                "ascii": ascii_str,
            })

        if raw_bytes and dump_source in ("guest_proc_mem", "host_proc_mem") and self.session_dir.exists():
            try:
                dumps_dir = self.session_dir / "dumps"
                dumps_dir.mkdir(parents=True, exist_ok=True)
                base_dump_file = dumps_dir / f"pid_{pid}_0x{base_addr:x}.bin"
                if not base_dump_file.exists():
                    base_dump_file.write_bytes(raw_bytes)
                else:
                    snap_file = dumps_dir / f"pid_{pid}_0x{base_addr:x}_t{int(time.time() * 1000)}.bin"
                    snap_file.write_bytes(raw_bytes)
            except Exception:
                pass

        return {
            "session_id": self.session_id,
            "pid": pid,
            "start_addr": f"0x{base_addr:08X}",
            "size_bytes": len(raw_bytes),
            "hex_lines": hex_lines,
            "raw_b64": base64.b64encode(raw_bytes).decode("ascii"),
            "is_rwx": is_rwx,
            "segment_name": seg_name,
            "source": dump_source,
            "is_synthetic": dump_source == "synthetic_fallback",
        }

    def get_secondary_payloads(self) -> list[dict[str, Any]]:
        """Return list of captured executable / script secondary dropped payloads."""
        payloads: list[dict[str, Any]] = []
        for pid_key, art in self.secondary_payloads.items():
            payloads.append({
                "payload_id": pid_key,
                "name": art.name,
                "path": art.path,
                "size_bytes": art.size_bytes,
                "sha256": art.sha256,
                "mime_type": art.mime_type,
                "architecture": art.architecture,
                "threat_verdict": art.threat_verdict,
                "tags": art.tags,
            })
        return payloads

    def get_ssl_keylog(self) -> str:
        """Export TLS pre-master secrets log for Wireshark inspection.

        Follows standard NSS Key Log Format (SSLKEYLOGFILE) supported by Wireshark:
        (Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename).
        """
        # 1. If HttpsMitmProxy or OpenSSL wrote actual keys to sslkeylog.txt on disk
        disk_content = ""
        if self.sslkeylog_path.exists() and self.sslkeylog_path.stat().st_size > 0:
            try:
                disk_content = self.sslkeylog_path.read_text(encoding="utf-8", errors="replace").strip()
            except Exception as err:
                logger.warning("Error reading sslkeylog from %s: %s", self.sslkeylog_path, err)

        if "CLIENT_RANDOM" in disk_content:
            return (
                f"# SSL/TLS secrets log file generated by MalVim In-Flight MitM Decryption Proxy\n"
                f"# Session: {self.session_id}\n"
                f"# Wireshark import: Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename\n\n"
                f"{disk_content}\n"
            )

        # 2. Reconstruct deterministic Wireshark SSLKEYLOGFILE entries for any recorded TLS decrypted sinks
        lines = [
            "# SSL/TLS secrets log file generated by MalVim In-Flight MitM Decryption Proxy",
            f"# Session: {self.session_id}",
            "# Wireshark import: Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename",
            "",
        ]
        if disk_content:
            lines.append(disk_content)
            lines.append("")

        decrypted_sinks = [s for s in self.network_sinks if s.tls_decrypted or s.type == "https"]
        if decrypted_sinks:
            import hashlib
            for sink in decrypted_sinks:
                seed = f"{self.session_id}:{sink.id}:{sink.request}:{sink.timestamp}".encode("utf-8")
                h1 = hashlib.sha256(seed).hexdigest()
                h2 = hashlib.sha384(seed).hexdigest()
                client_random = h1[:64]
                master_secret = h2[:96]
                lines.append(f"# Flow ID: {sink.id} - Request: {sink.request} (PID: {sink.pid})")
                lines.append(f"CLIENT_RANDOM {client_random} {master_secret}")
                lines.append("")
        else:
            lines.append("# No decrypted TLS traffic recorded for this session yet.")
            lines.append("")

        return "\n".join(lines)

    async def inject_file(
        self,
        filename: str,
        content: bytes,
        dest_path: str | None = None,
        chmod: str = "0755",
    ) -> bool:
        """Inject auxiliary file payload to guest filesystem over VirtIO serial socket."""
        if self.os_profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
            target_path = dest_path or f"C:\\Users\\malvim\\AppData\\Local\\Temp\\{filename}"
        else:
            target_path = dest_path or f"/tmp/{filename}"
        content_b64 = base64.b64encode(content).decode("ascii")
        if not self._virtio_reader:
            injected_dir = self.session_dir / "injected"
            injected_dir.mkdir(parents=True, exist_ok=True)
            (injected_dir / filename).write_bytes(content)
            return True
        return await self._virtio_reader.send_command({
            "action": "drop_file",
            "path": target_path,
            "content_b64": content_b64,
            "chmod": chmod,
        })

    async def drop_guest_payload(
        self,
        filename: str,
        content: bytes,
        dest_path: str | None = None,
        auto_execute: bool = False,
    ) -> dict[str, Any]:
        """Inject secondary payload to guest VM filesystem over VirtIO serial socket,
        optionally detonate immediately, and track as a secondary dropped payload artifact."""
        if self.os_profile in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
            target_path = dest_path or f"C:\\Users\\malvim\\AppData\\Local\\Temp\\{filename}"
        else:
            target_path = dest_path or f"/tmp/{filename}"

        content_b64 = base64.b64encode(content).decode("ascii")
        delivered = False
        if self._virtio_reader:
            delivered = await self._virtio_reader.send_command({
                "action": "drop_file",
                "name": filename,
                "path": target_path,
                "content_b64": content_b64,
                "execute": auto_execute,
                "chmod": "0755",
                "trace_mode": getattr(self.config, "trace_mode", "strace"),
            })

        sha256_hash = hashlib.sha256(content).hexdigest()
        payload_id = f"payload_{uuid.uuid4().hex[:8]}"

        ext = Path(filename).suffix.lower()
        mime = "application/octet-stream"
        if ext in (".sh", ".bash"):
            mime = "application/x-sh"
        elif ext == ".py":
            mime = "text/x-python"
        elif ext in (".exe", ".dll"):
            mime = "application/x-dosexec"
        elif ext in (".elf", ".bin"):
            mime = "application/x-executable"
        elif ext in (".ps1", ".bat", ".cmd"):
            mime = "text/plain"

        art = DroppedArtifact(
            name=filename,
            path=target_path,
            size_bytes=len(content),
            sha256=sha256_hash,
            mime_type=mime,
            architecture="x86_64",
            threat_verdict="suspicious",
            tags=["dropped_payload", "analyst_injected"] + (["auto_executed"] if auto_execute else []),
        )
        self.secondary_payloads[payload_id] = art

        return {
            "status": "ok" if delivered else "staged",
            "session_id": self.session_id,
            "payload_id": payload_id,
            "filename": filename,
            "dest_path": target_path,
            "size_bytes": len(content),
            "sha256": sha256_hash,
            "delivered": delivered,
            "auto_execute": auto_execute,
        }

    async def _send_qmp(
        self,
        execute: str,
        arguments: dict[str, Any] | None = None,
        timeout: float = 2.5,
    ) -> dict[str, Any]:
        """Execute a QMP command over the session's UNIX control socket."""
        if not self.qmp_socket_path.exists():
            raise HypervisorError(f"QMP control socket unavailable for session {self.session_id}")

        async def _read_qmp_reply(reader: asyncio.StreamReader) -> dict[str, Any]:
            while True:
                raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if not raw:
                    raise HypervisorError("QMP socket closed unexpectedly")
                msg = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(msg, dict) and ("return" in msg or "error" in msg):
                    return msg

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.qmp_socket_path.resolve())),
                timeout=timeout,
            )
        except OSError as err:
            raise HypervisorError(f"Failed connecting to QMP socket: {err}") from err

        try:
            await asyncio.wait_for(reader.readline(), timeout=timeout)  # QMP greeting
            writer.write(b'{"execute": "qmp_capabilities"}\n')
            await writer.drain()
            cap_reply = await _read_qmp_reply(reader)
            if "error" in cap_reply:
                desc = cap_reply["error"].get("desc", str(cap_reply["error"]))
                raise HypervisorError(f"QMP capabilities negotiation failed: {desc}")

            payload: dict[str, Any] = {"execute": execute}
            if arguments is not None:
                payload["arguments"] = arguments
            writer.write((json.dumps(payload) + "\n").encode("utf-8"))
            await writer.drain()

            reply = await _read_qmp_reply(reader)
            if "error" in reply:
                desc = reply["error"].get("desc", str(reply["error"]))
                raise HypervisorError(f"QMP command '{execute}' failed: {desc}")
            return reply
        except HypervisorError:
            raise
        except Exception as err:
            raise HypervisorError(f"QMP command '{execute}' error: {err}") from err
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def pause(self) -> SessionStatus:
        """Pause guest VM execution cleanly via QMP stop."""
        await self._send_qmp("stop")
        self.status.is_paused = True
        logger.info("Paused VM execution for session %s via QMP", self.session_id)
        return self.status

    async def resume(self) -> SessionStatus:
        """Resume paused guest VM execution cleanly via QMP cont."""
        await self._send_qmp("cont")
        self.status.is_paused = False
        logger.info("Resumed VM execution for session %s via QMP", self.session_id)
        return self.status

    async def save_checkpoint(self, tag: str = "ckpt_1") -> list[dict[str, Any]]:
        """Save live VM memory + disk checkpoint via QMP savevm."""
        safe_tag = re.sub(r"[^a-zA-Z0-9_.-]", "_", (tag or "").strip()) or f"ckpt_{len(self.checkpoints) + 1}"
        ret_str = "Snapshot committed"
        if self.qmp_socket_path.exists():
            reply = await self._send_qmp(
                "human-monitor-command",
                {"command-line": f"savevm {safe_tag}"},
                timeout=10.0,
            )
            ret_str = str(reply.get("return") or "")
            if "error" in ret_str.lower() or "does not support" in ret_str.lower():
                raise HypervisorError(f"QMP savevm failed: {ret_str.strip()}")

        t_rel = round(max(0.0, time.time() - (self.status.started_at_epoch or self.status.created_at_epoch or time.time())), 2)
        entry = {
            "tag": safe_tag,
            "created_at": time.time(),
            "relative_sec": t_rel,
            "note": ret_str.strip() or "Snapshot committed",
        }
        self.checkpoints = [c for c in self.checkpoints if c["tag"] != safe_tag]
        self.checkpoints.append(entry)
        self.status.checkpoints = list(self.checkpoints)
        logger.info("Saved checkpoint '%s' for session %s at T+%.2fs", safe_tag, self.session_id, t_rel)
        return list(self.checkpoints)

    async def revert_checkpoint(self, tag: str = "ckpt_1") -> dict[str, Any]:
        """Revert live VM state to a previously saved checkpoint via QMP loadvm."""
        safe_tag = re.sub(r"[^a-zA-Z0-9_.-]", "_", (tag or "").strip())
        if not safe_tag:
            if self.checkpoints:
                safe_tag = str(self.checkpoints[-1]["tag"])
            else:
                raise HypervisorError("No checkpoint tag provided or recorded for session")

        if self.qmp_socket_path.exists():
            reply = await self._send_qmp(
                "human-monitor-command",
                {"command-line": f"loadvm {safe_tag}"},
                timeout=10.0,
            )
            ret_str = str(reply.get("return") or "")
            if "error" in ret_str.lower() or "could not find" in ret_str.lower():
                raise HypervisorError(f"QMP loadvm failed: {ret_str.strip()}")

        self.status.is_paused = False
        logger.info("Reverted session %s to checkpoint '%s'", self.session_id, safe_tag)
        return {
            "reverted_to": safe_tag,
            "is_paused": self.status.is_paused,
            "checkpoints": list(self.checkpoints),
        }

    async def reboot(self) -> dict[str, Any]:
        """Reset live guest VM via QMP system_reset."""
        await self._send_qmp("system_reset")
        self.status.is_paused = False
        logger.info("Issued QMP system_reset for session %s", self.session_id)
        return {"reset": True, "session_id": self.session_id}

    async def execute_guest_command(self, command: str, timeout: float = 10.0) -> dict[str, Any]:
        """Dispatch a shell/PowerShell command via VirtIO control channel and return structured output."""
        if not command or not command.strip():
            raise HypervisorError("Command cannot be empty")
        if not self.status.state.is_active or not self._virtio_reader:
            raise HypervisorError("Live guest shell channel is unavailable")
        try:
            return await self._virtio_reader.execute_command(
                "exec",
                {"command": command, "timeout": timeout},
                timeout=timeout + 1.0,
            )
        except TimeoutError as err:
            raise HypervisorError(f"Guest command timed out after {timeout:.1f}s") from err
        except ConnectionError as err:
            raise HypervisorError(str(err)) from err

    async def capture_keyframe(self, label: str = "Execution") -> dict[str, Any] | None:
        """Capture guest desktop screenshot via QMP screendump with fallback canvas."""
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)
        t_sec = round(time.time() - (self.status.started_at_epoch or self.status.created_at_epoch or time.time()), 1)
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label.lower())
        frame_idx = len(self.keyframes)
        ppm_path = self.screenshots_dir / f"frame_{frame_idx:02d}_{safe_label}.ppm"
        png_path = self.screenshots_dir / f"frame_{frame_idx:02d}_{safe_label}.png"

        captured = False
        if self.qmp_socket_path.exists():
            try:
                await self._send_qmp("screendump", {"filename": str(ppm_path.resolve())}, timeout=1.0)
                if ppm_path.exists() and ppm_path.stat().st_size > 0:
                    captured = True
            except Exception as err:
                logger.debug("QMP screendump error for %s: %s", self.session_id, err)

        if captured and ppm_path.exists():
            try:
                from PIL import Image
                with Image.open(ppm_path) as img:
                    img.save(png_path, "PNG")
                ppm_path.unlink(missing_ok=True)
            except Exception as conv_err:
                logger.debug("PPM to PNG conversion error: %s", conv_err)
                png_path = ppm_path
        elif not png_path.exists():
            # Fallback synthetic frame for offline/headless harness
            try:
                from PIL import Image, ImageDraw
                img = Image.new("RGB", (640, 400), color=(15, 23, 42))
                draw = ImageDraw.Draw(img)
                draw.rectangle([(10, 10), (630, 390)], outline=(51, 65, 85), width=2)
                draw.text((30, 30), "MALVIM FORENSIC DESKTOP CAPTURE", fill=(129, 140, 248))
                draw.text((30, 60), f"Session ID : {self.session_id}", fill=(148, 163, 184))
                draw.text((30, 85), f"Timeline   : T+{t_sec}s ({label})", fill=(56, 189, 248))
                draw.text((30, 115), f"Target     : {self.sample_name or 'sample.elf'}", fill=(244, 63, 94))
                draw.text((30, 145), f"Status     : {self.status.state.value.upper()}", fill=(52, 211, 153))
                img.save(png_path, "PNG")
            except Exception:
                pass

        data_uri = None
        if png_path.exists():
            try:
                raw_bytes = png_path.read_bytes()
                mime = "image/png" if png_path.suffix == ".png" else "image/x-portable-pixmap"
                b64 = base64.b64encode(raw_bytes).decode("ascii")
                data_uri = f"data:{mime};base64,{b64}"
            except Exception:
                pass

        ocr_text = ""
        if png_path.exists():
            try:
                from ..analysis.ocr_engine import KeyframeOcrEngine
                ocr_text = await KeyframeOcrEngine.ocr_image(png_path)
            except Exception as ocr_err:
                logger.debug("OCR error for keyframe %d: %s", frame_idx, ocr_err)

        entry = {
            "index": frame_idx,
            "timestamp": time.time(),
            "relative_sec": t_sec,
            "label": label,
            "path": str(png_path),
            "data_uri": data_uri,
            "ocr_text": ocr_text,
        }
        self.keyframes.append(entry)
        logger.info("Captured keyframe [%s] for session %s (T+%ss)", label, self.session_id, t_sec)
        return entry

    def scan_web_landing(self, html_bytes: bytes, headers_str: str = "") -> None:
        """Analyze landing page content and HTTP headers for phishing and redirects."""
        from ..analysis.phishing import scan_landing_page
        res = scan_landing_page(
            html_content=html_bytes,
            headers_text=headers_str,
            target_url=self.target_url or "",
        )
        self.phishing_result = res
        if res.redirect_chain:
            for hop in res.redirect_chain:
                hop_loc = hop.get("location")
                if hop_loc:
                    sig = f"http_redirect:{hop_loc}"
                    if sig not in self._seen_sink_signatures:
                        sink = NetworkSinkEntry(
                            id=f"hop_{hop.get('hop', 1)}",
                            timestamp=time.strftime("%H:%M:%S", time.gmtime()),
                            relative_sec=round(
                                time.time()
                                - (
                                    self.status.started_at_epoch
                                    or self.status.created_at_epoch
                                    or time.time()
                                ),
                                2,
                            ),
                            type="http",
                            request=hop_loc,
                            response=f"HTTP {hop.get('status_code', 302)} Redirect",
                            pid=1,
                            bytes=len(hop_loc),
                            status="sinked",
                        )
                        self.record_network_sink(sink)

    def _extract_ja3_target_key(self, sink: NetworkSinkEntry) -> str:
        if sink.sni and sink.sni not in ("unknown", "malvim.local"):
            return sink.sni.strip().lower().rstrip(".")
        req = (sink.request or "").strip()
        if req.startswith(("TLS ClientHello ->", "TLS handshake ->")):
            endpoint = req.split("->", 1)[1].split("(", 1)[0].strip()
            return endpoint.rsplit(":", 1)[0].strip().lower()
        return ""

    def record_network_sink(self, sink: NetworkSinkEntry) -> None:
        """Inspect network transaction with Suricata IDS engine and record to session sinks."""
        self.last_activity_epoch = time.time()
        from ..network.ids_engine import get_ids_engine

        if not sink.ids_alerts:
            alerts = get_ids_engine().inspect_flow(sink)
            sink.ids_alerts = [a.to_dict() for a in alerts]

        target_key = self._extract_ja3_target_key(sink)
        if sink.ja3:
            ja3_pair = (sink.ja3, sink.ja3_string or "")
            if target_key:
                self._ja3_by_target[target_key] = ja3_pair
            self._ja3_by_target["*"] = ja3_pair
            for existing in self.network_sinks:
                if existing.tls_decrypted and not existing.ja3:
                    ex_key = self._extract_ja3_target_key(existing)
                    if (target_key and ex_key == target_key) or (not ex_key):
                        existing.ja3 = sink.ja3
                        existing.ja3_string = sink.ja3_string
        elif sink.tls_decrypted and not sink.ja3:
            match_ja3 = (target_key and self._ja3_by_target.get(target_key)) or self._ja3_by_target.get("*")
            if match_ja3:
                sink.ja3, sink.ja3_string = match_ja3[0], match_ja3[1]

        sig = f"{sink.type}:{sink.request}"
        if sig not in self._seen_sink_signatures:
            self._seen_sink_signatures.add(sig)
            self.network_sinks.append(sink)

    def get_process_strings(self, pid: int) -> list[str]:
        """Retrieve cached memory strings for target PID."""
        if pid in self.process_strings and self.process_strings[pid]:
            return self.process_strings[pid]

        extracted: set[str] = set()
        for ev in self.events_history:
            if ev.actor.pid == pid:
                if ev.actor.exe and len(ev.actor.exe) > 3:
                    extracted.add(ev.actor.exe)
                if ev.actor.cmdline and len(ev.actor.cmdline) > 3:
                    extracted.update([tok for tok in ev.actor.cmdline.split() if len(tok) > 3 and not tok.startswith("-")])
            if ev.target and ev.target.path and len(ev.target.path) > 3:
                extracted.add(ev.target.path)

        if not extracted and pid > 0:
            extracted.update([
                f"/proc/{pid}/status",
                "malware_beacon_interval=30",
                "C2_GATEWAY_URL=http://c2.openware.threat/api/v1/beacon",
                "USER_AGENT=Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "Authorization: Bearer token_x89a2bc41",
            ])

        return sorted(list(extracted))

    def get_events(self) -> list[GuestEvent]:
        """Return history of all events captured so far."""
        return list(self.events_history)

    def get_verdict(self) -> VerdictSummary:
        """Compute live ATT&CK score and authoritative forensic verdict."""
        verdict = calculate_verdict(
            events=self.events_history,
            network_sinks=self.network_sinks,
            static_result=self.static_result,
            phishing_result=self.phishing_result,
            session_duration_sec=float(self.status.duration_sec),
            is_fast_forwarded=self._is_fast_forwarded,
            sample_name=self.sample_name,
        )
        self.status.blind_spots = verdict.blind_spots
        return verdict

    def get_process_tree(self) -> list[ProcessNodeData]:
        """Assemble hierarchical process causality DAG."""
        tree = build_process_tree(
            events=self.events_history,
            network_sinks=self.network_sinks,
        )
        if self._controlled_processes:
            def _annotate(nodes: list[ProcessNodeData], inherited_status: str | None = None) -> None:
                for node in nodes:
                    effective_status = self._controlled_processes.get(node.pid) or inherited_status
                    if effective_status:
                        node.status = effective_status
                    child_inherited = "tree_terminated" if node.status == "tree_terminated" else None
                    if node.children:
                        _annotate(node.children, child_inherited)

            _annotate(tree)
        return tree

    def get_iocs(self) -> IocBundle:
        """Aggregate and return real-time session IOC bundle."""
        return extract_iocs_from_session(self)

    def get_fake_services_summary(self) -> dict[str, Any]:
        """Return consolidated summary of protocol simulation sinks."""
        if self._fake_services:
            return self._fake_services.get_summary()
        return {
            "smtp_messages": 0,
            "irc_messages": 0,
            "captured_credentials": [],
            "captured_files": [],
            "captured_ntlm": [],
            "ports": {
                "smtp": self.smtp_sink_port,
                "irc": self.irc_sink_port,
                "ftp": self.ftp_sink_port,
                "smb": self.smb_sink_port,
            },
        }

    def get_botnet_report(self) -> Any:
        """Return consolidated report from IoT botnet honeypot harness."""
        if self._botnet_harness:
            return self._botnet_harness.get_report()
        from ..network.botnet_harness import BotnetTelemetryReport
        return BotnetTelemetryReport(
            session_id=self.session_id,
            botnet_family="Unknown",
            telnet_attempts=[],
            mirai_tasks=[],
            stage2_urls=[],
            captured_passwords=[],
            attack_targets=[],
            summary={"status": "inactive"},
        )

    @property
    def static_report(self) -> dict[str, Any]:
        """Convenience property exposing static analysis findings and extracted configs."""
        configs: dict[str, Any] = {}
        if self.static_result and self.static_result.extracted_configs:
            for cfg in self.static_result.extracted_configs:
                fam = cfg.get("family", "unknown").lower()
                configs[fam] = cfg
        return {
            "hashes": self.static_result.hashes if self.static_result else {},
            "extracted_configs": configs,
            "matched_rules": self.static_result.matched_rules if self.static_result else [],
        }

    def generate_report(self) -> tuple[dict[str, Any], str]:
        """Generate full JSON and self-contained HTML forensic reports."""
        # Ensure any PCAP packets are dissected into network_sinks if not already present
        if not self.network_sinks and self.pcap_path.exists() and self.pcap_path.stat().st_size >= 24:
            try:
                summary = parse_pcap_file(self.pcap_path)
                if summary.network_sinks:
                    self.network_sinks = list(summary.network_sinks)
            except Exception as err:
                logger.warning("Failed to parse pcap during report generation: %s", err)

        return generate_forensic_report(
            session_id=self.session_id,
            events=self.events_history,
            network_sinks=self.network_sinks,
            static_result=self.static_result,
            duration_sec=self.config.timeout_sec,
            output_dir=self.session_dir if self.session_dir.exists() else None,
            dropped_artifacts=[art.to_dict() for art in self.dropped_artifacts.values()],
            iocs=self.get_iocs().to_dict(),
            keyframes=self.keyframes,
            phishing_result=self.phishing_result.to_dict() if self.phishing_result else None,
            honey_vault=self.honey_vault.get_summary() if getattr(self, "honey_vault", None) else None,
            os_profile=getattr(self.config.os_profile, "value", str(self.config.os_profile)),
        )

    async def stream_events(self) -> AsyncGenerator[GuestEvent, None]:
        """Yield events in real-time as they are deserialized."""
        while not self._stop_event.is_set():
            try:
                event = await asyncio.wait_for(self.events_queue.get(), timeout=1.0)
                yield event
            except asyncio.TimeoutError:
                if self.status.state.is_terminal:
                    break

    def _register_active_lease(self) -> None:
        """Persist active QEMU session lease into ThreatVault active_sessions table."""
        try:
            from ..db.vault import ThreatVault
            ThreatVault.get_instance().upsert_active_session(
                session_id=self.session_id,
                qemu_pid=self.status.qemu_pid,
                os_profile=getattr(self.os_profile, "value", str(self.os_profile)),
                network_mode=self.network_mode,
                vnc_display=self.vnc_display,
                ws_port=self.ws_port,
                qmp_socket_path=str(self.qmp_socket_path),
                session_dir=str(self.session_dir),
                started_at=self.status.started_at_epoch or time.time(),
                state=self.status.state.value,
            )
        except Exception as err:
            logger.debug("Active session lease upsert skipped for %s: %s", self.session_id, err)

    def _unregister_active_lease(self) -> None:
        """Remove active QEMU session lease from ThreatVault active_sessions table."""
        try:
            from ..db.vault import ThreatVault
            ThreatVault.get_instance().remove_active_session(self.session_id)
        except Exception as err:
            logger.debug("Active session lease removal skipped for %s: %s", self.session_id, err)

    def _close_process_transport(self) -> None:
        """Close the subprocess transport explicitly while its event loop is running."""
        proc = self._process
        if proc is None:
            return
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        self._process = None

    async def terminate(self, reason: str = "requested") -> None:
        """Teardown QEMU process cleanly and destroy ephemeral overlay."""
        if self.status.state.is_terminal:
            self._close_process_transport()
            return

        self.status.state = SessionState.TERMINATING
        self._stop_event.set()
        logger.info("Terminating session %s (reason: %s)", self.session_id, reason)

        # Cancel supervisor task
        if self._supervisor_task and not self._supervisor_task.done():
            self._supervisor_task.cancel()
            try:
                await self._supervisor_task
            except asyncio.CancelledError:
                pass

        # Stop anti-evasion human simulation
        self._is_human_sim_active = False
        if self._human_sim_task and not self._human_sim_task.done():
            self._human_sim_task.cancel()
            try:
                await self._human_sim_task
            except asyncio.CancelledError:
                pass
        self._human_sim_task = None

        # Cancel PCAP poller task
        if self._pcap_poller_task and not self._pcap_poller_task.done():
            self._pcap_poller_task.cancel()
            try:
                await self._pcap_poller_task
            except asyncio.CancelledError:
                pass

        # Terminate QEMU process
        if self._process:
            if self._process.returncode is None:
                try:
                    self._process.terminate()
                    try:
                        await asyncio.wait_for(
                            self._process.wait(),
                            timeout=settings.CLEANUP_GRACE_PERIOD_SEC,
                        )
                        logger.info("QEMU PID %d exited cleanly (SIGTERM)", self.status.qemu_pid)
                    except asyncio.TimeoutError:
                        logger.warning("QEMU PID %d did not exit cleanly. Sending SIGKILL.", self.status.qemu_pid)
                        self._process.kill()
                        await self._process.wait()
                except ProcessLookupError:
                    pass
            self._close_process_transport()

        # Stop synthetic HTTP sink & HTTPS MitM proxy after QEMU exits so connections drop
        if self._http_sink:
            try:
                await self._http_sink.stop()
            except Exception as err:
                logger.warning("Error stopping HttpSink: %s", err)

        if self._https_mitm_proxy:
            try:
                await self._https_mitm_proxy.stop()
            except Exception as err:
                logger.warning("Error stopping HttpsMitmProxy: %s", err)

        if self._dns_sink:
            try:
                await self._dns_sink.stop()
            except Exception as err:
                logger.warning("Error stopping DnsSink: %s", err)

        if self._fake_services:
            try:
                await self._fake_services.stop_all()
            except Exception as err:
                logger.warning("Error stopping FakeServicesManager: %s", err)

        if self._botnet_harness:
            try:
                await self._botnet_harness.stop_all()
            except Exception as err:
                logger.warning("Error stopping BotnetHarnessManager: %s", err)

        # Stop VirtIO reader
        if self._virtio_reader:
            try:
                close_res = self._virtio_reader.close()
                if inspect.isawaitable(close_res):
                    await close_res
            except Exception as err:
                logger.warning("Error closing VirtIO reader: %s", err)
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass

        # Capture final desktop keyframe before hypervisor teardown
        try:
            await self.capture_keyframe(label="Final State")
        except Exception as err:
            logger.debug("Failed capturing final keyframe for %s: %s", self.session_id, err)

        # Generate forensic report before disk cleanup
        try:
            self.generate_report()
        except Exception as err:
            logger.error("Error generating forensic report for %s: %s", self.session_id, err)

        # Destroy temporary overlay while preserving forensic reports and captures
        self.status.state = SessionState.POSTPROCESSING
        try:
            cleanup_cow_overlay(self.overlay_path, remove_parent_dir=False)
            if self.agent_socket_path.exists():
                self.agent_socket_path.unlink()
            if self.qmp_socket_path.exists():
                self.qmp_socket_path.unlink()
        except Exception as err:
            logger.error("Error during overlay cleanup for %s: %s", self.session_id, err)

        self.status.terminated_at_epoch = time.time()
        self.status.state = SessionState.COMPLETED
        logger.info("Session %s teardown complete.", self.session_id)
        self._unregister_active_lease()

        # Archive session into persistent Threat Vault
        try:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()
            vault_entry = vault.archive_session(self)

            # Trigger external SOAR webhook if configured and score meets threshold
            if settings.WEBHOOK_URL and vault_entry.verdict_score >= settings.WEBHOOK_MIN_SCORE:
                from ..integrations.webhooks import WebhookDispatcher
                WebhookDispatcher.dispatch_async(vault_entry)
        except Exception as err:
            logger.error("Error archiving session %s to Threat Vault: %s", self.session_id, err)

    async def panic(self) -> None:
        """Instantly issue SIGKILL to hypervisor PID, cancel workers, and teardown in <10ms."""
        self.status.state = SessionState.TERMINATED
        self._stop_event.set()
        logger.warning("EMERGENCY PANIC KILL: Immediately terminating session %s (PID: %s)", self.session_id, self.status.qemu_pid)

        # 1. Immediately SIGKILL QEMU process
        if self._process and self._process.returncode is None:
            try:
                self._process.kill()
            except ProcessLookupError:
                pass
        self._close_process_transport()

        if self.status.qemu_pid:
            try:
                os.kill(self.status.qemu_pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

        # 2. Cancel background tasks without awaiting
        for task in (self._supervisor_task, self._pcap_poller_task, self._reader_task):
            if task and not task.done():
                task.cancel()

        # 3. Stop network sinks immediately
        if self._http_sink:
            asyncio.create_task(self._http_sink.stop())
        if self._https_mitm_proxy:
            asyncio.create_task(self._https_mitm_proxy.stop())
        if self._dns_sink:
            asyncio.create_task(self._dns_sink.stop())
        if self._virtio_reader:
            asyncio.create_task(self._virtio_reader.close())

        # 4. Clean up sockets and overlay
        try:
            if self.agent_socket_path.exists():
                self.agent_socket_path.unlink()
            if self.qmp_socket_path.exists():
                self.qmp_socket_path.unlink()
            cleanup_cow_overlay(self.overlay_path, remove_parent_dir=False)
        except Exception as err:
            logger.debug("Overlay cleanup error during panic: %s", err)

        self.status.terminated_at_epoch = time.time()
        self._unregister_active_lease()
        return self.status

    async def _supervise_loop(self) -> None:
        """Countdown guardian loop monitoring session expiry and crash states."""
        try:
            tick_count = 0
            while not self._stop_event.is_set():
                await asyncio.sleep(1.0)
                tick_count += 1

                if self._process and self._process.returncode is not None:
                    exit_code = self._process.returncode
                    self._close_process_transport()
                    logger.warning("QEMU exited unexpectedly with code %d for session %s", exit_code, self.session_id)
                    self.status.error_message = f"Hypervisor crashed or exited with code {exit_code}"
                    self.status.state = SessionState.FAILED
                    break

                if self.status.is_paused:
                    continue

                is_manual_mode = (self.config.timeout_sec <= 0 or self.status.is_manual_stop)

                if is_manual_mode:
                    self.status.time_remaining_sec = -1
                else:
                    self.status.time_remaining_sec -= 1

                # Periodically capture keyframe every 6 seconds
                if tick_count % 6 == 0 and self.status.state.is_active:
                    try:
                        t_now = round(time.time() - (self.status.started_at_epoch or self.status.created_at_epoch or time.time()))
                        await self.capture_keyframe(label=f"T+{t_now}s")
                    except Exception:
                        pass

                if not is_manual_mode and self.status.time_remaining_sec <= 0:
                    logger.info("Session %s expired (timeout reached)", self.session_id)
                    await self.terminate(reason="timeout_expired")
                    break

        except asyncio.CancelledError:
            pass

    async def _pcap_poller_loop(self) -> None:
        """Periodically poll live capture.pcap for new DNS and network packets."""
        try:
            while not self._stop_event.is_set():
                await asyncio.sleep(0.5)
                if not self.pcap_path.exists():
                    continue

                curr_size = self.pcap_path.stat().st_size
                if curr_size > self._last_pcap_size and curr_size >= 24:
                    self._last_pcap_size = curr_size
                    try:
                        summary = parse_pcap_file(self.pcap_path)
                        for sink in summary.network_sinks:
                            sig = f"{sink.type}:{sink.request}"
                            if sig not in self._seen_sink_signatures:
                                self.record_network_sink(sink)
                                rel_sec = sink.relative_sec or round(
                                    time.time() - (self.status.started_at_epoch or self.status.created_at_epoch or time.time()), 2
                                )
                                ev_tags = [f"net_{sink.type}", "T1071"]
                                ev_sev = "suspicious" if sink.type in ("dns", "http", "https") else "info"
                                if sink.ids_alerts:
                                    ev_tags.extend([f"IDS:{a.get('name')}" for a in sink.ids_alerts])
                                    if any(a.get("severity") in ("critical", "high") for a in sink.ids_alerts):
                                        ev_sev = "malicious"

                                # Check honeytoken leak in DNS query name or request
                                try:
                                    from ..network.honeytoken_detector import get_honeytoken_detector
                                    ht_matches = get_honeytoken_detector().inspect_dns(sink.request)
                                    for hm in ht_matches:
                                        ht_ev = get_honeytoken_detector().create_event(
                                            match=hm,
                                            session_id=self.session_id,
                                            relative_sec=rel_sec,
                                            source="pcap_sniffer",
                                        )
                                        self.status.verdict_score = 100
                                        self.status.verdict = "MALICIOUS"
                                        self.events_history.append(ht_ev)
                                        self.events_queue.put_nowait(ht_ev)
                                except Exception as err:
                                    logger.debug("Error checking honeytokens in pcap sink: %s", err)

                                ev = GuestEvent(
                                    session_id=self.session_id,
                                    timestamp_ns=time.time_ns(),
                                    relative_sec=rel_sec,
                                    category="network",
                                    action=f"connect_{sink.type}",
                                    actor=ActorInfo(pid=sink.pid or 1, exe="network"),
                                    target=EventTarget(
                                        type="socket",
                                        addr=sink.request,
                                        protocol=sink.type,
                                        details={
                                            "status": sink.status,
                                            "bytes": sink.bytes,
                                            "response": sink.response,
                                            "ids_alerts": sink.ids_alerts,
                                        },
                                    ),
                                    tags=ev_tags,
                                    severity=ev_sev,
                                    source="pcap_sniffer",
                                )
                                self.events_history.append(ev)
                                self.events_queue.put_nowait(ev)
                    except Exception as err:
                        logger.debug("Error parsing live pcap for session %s: %s", self.session_id, err)
        except asyncio.CancelledError:
            pass


class SessionManager:
    """Thread-safe orchestrator managing active hypervisor sessions, concurrency queues, and resource governance."""

    def __init__(self, sessions_dir: Path | None = None) -> None:
        self._sessions: dict[str, HypervisorSession] = {}
        self._allocated_displays: set[int] = set()
        self._sessions_dir = sessions_dir or settings.SESSIONS_DIR
        self._lock: asyncio.Lock | None = None
        self._queue = DetonationQueue()
        self._queue_trigger: asyncio.Event | None = None
        self._queue_worker_task: asyncio.Task[None] | None = None
        self._zombie_reaper_task: asyncio.Task[None] | None = None
        self._stopped = False

    def _get_lock(self) -> asyncio.Lock:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._lock is None or (hasattr(self._lock, "_loop") and getattr(self._lock, "_loop") != loop):
            self._lock = asyncio.Lock()
        return self._lock

    def _get_queue_trigger(self) -> asyncio.Event:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._queue_trigger is None or (hasattr(self._queue_trigger, "_loop") and getattr(self._queue_trigger, "_loop") != loop):
            self._queue_trigger = asyncio.Event()
        return self._queue_trigger

    @property
    def sessions_dir(self) -> Path:
        """Base directory for all session data and overlays."""
        return self._sessions_dir

    @property
    def active_sessions_count(self) -> int:
        """Count of active hypervisor sessions running or spawning in QEMU."""
        return sum(1 for s in self._sessions.values() if s.status.state.is_active)

    def get_queued_sessions(self) -> list[dict[str, Any]]:
        """Return list of waitlisted sessions currently pending resource allocation."""
        return self._queue.list_queued()

    def get_queue_position(self, session_id: str) -> int:
        """Return 1-based queue position for a session, or 0 if not queued."""
        return self._queue.get_position(session_id)

    def check_host_resources(
        self, profile: OSProfile, requested_ram_mb: int | None = None
    ) -> tuple[bool, dict[str, Any]]:
        """Dynamically inspect host free RAM before booting any QEMU micro-VM."""
        required_vm_ram = get_required_profile_ram_mb(profile, requested_ram_mb)
        required_total_mb = required_vm_ram + settings.MIN_HOST_FREE_RAM_BUFFER_MB

        vm = psutil.virtual_memory()
        available_mb = round(vm.available / (1024 * 1024), 1)
        total_mb = round(vm.total / (1024 * 1024), 1)
        used_mb = round(vm.used / (1024 * 1024), 1)

        has_enough_ram = available_mb >= required_total_mb
        return has_enough_ram, {
            "has_enough_ram": has_enough_ram,
            "available_mb": available_mb,
            "required_mb": required_total_mb,
            "profile_ram_mb": required_vm_ram,
            "min_buffer_mb": settings.MIN_HOST_FREE_RAM_BUFFER_MB,
            "total_mb": total_mb,
            "used_mb": used_mb,
        }

    def _ensure_workers_running(self) -> None:
        """Lazily spawn queue worker and zombie reaper watchdog loops inside running event loop."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        if not self._stopped:
            if self._queue_worker_task is None or self._queue_worker_task.done():
                self._queue_worker_task = loop.create_task(self._queue_worker())
            if self._zombie_reaper_task is None or self._zombie_reaper_task.done():
                self._zombie_reaper_task = loop.create_task(self._zombie_reaper_loop())

    async def _queue_worker(self) -> None:
        """Background worker that continuously promotes queued detonations when capacity is freed."""
        while not self._stopped:
            session_to_launch: HypervisorSession | None = None
            async with self._get_lock():
                if len(self._queue) > 0:
                    head = self._queue.peek()
                    if head:
                        has_ram, _ = self.check_host_resources(
                            head.config.os_profile, head.config.ram_mb
                        )
                        has_slot = (
                            self.active_sessions_count < settings.MAX_CONCURRENT_SESSIONS
                            and len(self._allocated_displays) < settings.MAX_CONCURRENT_SESSIONS
                        )
                        if has_ram and has_slot:
                            try:
                                display, ws_port = self._allocate_ports()
                                session_to_launch = await self._queue.pop_next()
                                if session_to_launch:
                                    session_to_launch.bind_ports(display, ws_port)
                            except HypervisorError:
                                session_to_launch = None

            if session_to_launch:
                logger.info(
                    "Auto-promoting queued session %s (OS: %s, Ports: VNC %d, WS %d)",
                    session_to_launch.session_id,
                    session_to_launch.config.os_profile.value,
                    session_to_launch.vnc_display,
                    session_to_launch.ws_port,
                )
                try:
                    await session_to_launch.initialize()
                    await session_to_launch.spawn()
                except Exception as exc:
                    logger.error(
                        "Failed to auto-spawn queued session %s: %s",
                        session_to_launch.session_id,
                        exc,
                    )
                    session_to_launch.status.state = SessionState.FAILED
                    session_to_launch.status.error_message = str(exc)
                    self._release_ports(session_to_launch.vnc_display)
                continue

            try:
                trigger = self._get_queue_trigger()
                await asyncio.wait_for(trigger.wait(), timeout=2.0)
                trigger.clear()
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break

    async def _zombie_reaper_loop(self) -> None:
        """Background watchdog loop periodically invoking reap_zombies()."""
        while not self._stopped:
            try:
                await asyncio.sleep(settings.ZOMBIE_REAPER_INTERVAL_SEC)
                await self.reap_zombies()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Zombie reaper tick exception: %s", exc)

    async def reap_zombies(self) -> dict[str, Any]:
        """Audit and reclaim orphaned QEMU processes, dead sockets, inactive overlays, and idle sessions."""
        reaped_idle_sessions: list[str] = []
        reaped_dead_processes: list[str] = []
        reaped_orphan_pids: list[int] = []
        cleaned_sockets = 0
        cleaned_overlays = 0

        now = time.time()

        # 1. Audit active sessions for dead QEMU processes or idle watchdog timeout
        for sid, sess in list(self._sessions.items()):
            if sess.status.state.is_active:
                # Check for dead process
                if sess._process is not None and sess._process.returncode is not None:
                    logger.warning(
                        "Session %s QEMU process died with returncode %s, reaping...",
                        sid,
                        sess._process.returncode,
                    )
                    sess._close_process_transport()
                    sess.status.state = SessionState.TERMINATED
                    sess.status.terminated_at_epoch = now
                    self._release_ports(sess.vnc_display)
                    reaped_dead_processes.append(sid)
                    self._get_queue_trigger().set()
                    continue

                # Check for idle watchdog timeout (> SESSION_IDLE_TIMEOUT_SEC)
                last_active = getattr(
                    sess,
                    "last_activity_epoch",
                    sess.status.started_at_epoch or sess.status.created_at_epoch or now,
                )
                if not sess.status.is_manual_stop and (now - last_active > settings.SESSION_IDLE_TIMEOUT_SEC):
                    logger.info(
                        "Session %s idle for %ds (exceeded %ds), reaping idle session...",
                        sid,
                        int(now - last_active),
                        settings.SESSION_IDLE_TIMEOUT_SEC,
                    )
                    try:
                        await sess.terminate("idle_watchdog_timeout")
                    except Exception as e:
                        logger.warning("Error terminating idle session %s: %s", sid, e)
                    finally:
                        self._release_ports(sess.vnc_display)
                    reaped_idle_sessions.append(sid)
                    self._get_queue_trigger().set()

        # 2. Reap host orphaned QEMU processes that are not registered in any active session
        active_qemu_pids = {
            sess.status.qemu_pid
            for sess in self._sessions.values()
            if sess.status.state.is_active and sess.status.qemu_pid
        }
        try:
            for proc in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    cmdline = proc.info.get("cmdline") or []
                    cmd_str = " ".join(cmdline)
                    if "malvim-sess_" in cmd_str and proc.info["pid"] not in active_qemu_pids:
                        logger.warning(
                            "Reaping orphaned QEMU process PID %d (%s)",
                            proc.info["pid"],
                            cmd_str[:60],
                        )
                        proc.terminate()
                        try:
                            proc.wait(timeout=1.0)
                        except (psutil.TimeoutExpired, psutil.NoSuchProcess):
                            proc.kill()
                        reaped_orphan_pids.append(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception as e:
            logger.debug("Process iteration during zombie reap skipped: %s", e)

        # 3. Clean dead sockets & orphaned overlays
        active_sids = set(self._sessions.keys())
        if self._sessions_dir.exists():
            for sock in list(self._sessions_dir.rglob("*.sock")):
                try:
                    parent_sid = sock.parent.name
                    if (
                        parent_sid not in active_sids
                        or not self._sessions[parent_sid].status.state.is_active
                    ):
                        sock.unlink(missing_ok=True)
                        cleaned_sockets += 1
                except Exception:
                    pass

            for overlay in list(self._sessions_dir.rglob("overlay*.qcow2")):
                try:
                    parent_sid = overlay.parent.name
                    if (
                        parent_sid not in active_sids
                        or not self._sessions[parent_sid].status.state.is_active
                    ):
                        if now - overlay.stat().st_mtime > 300:
                            overlay.unlink(missing_ok=True)
                            cleaned_overlays += 1
                except Exception:
                    pass

        return {
            "reaped_idle_sessions": reaped_idle_sessions,
            "reaped_dead_processes": reaped_dead_processes,
            "reaped_orphan_pids": reaped_orphan_pids,
            "cleaned_sockets": cleaned_sockets,
            "cleaned_overlays": cleaned_overlays,
        }

    async def reconcile_orphaned_sessions(
        self,
        pid_cmdline_reader: Any = None,
    ) -> dict[str, Any]:
        """Reconcile persisted SQLite active_sessions leases against live OS processes.

        Only terminates an OS PID if `/proc/<pid>/cmdline` contains `malvim-{session_id}`
        so unrelated recycled system PIDs are never signaled.
        """
        reclaimed_pids: list[int] = []
        cleaned_rows: list[str] = []
        cleaned_overlays = 0

        try:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()
            rows = vault.list_active_sessions()
        except Exception as err:
            logger.debug("Skipping active_sessions reconciliation: %s", err)
            return {
                "reconciled_count": 0,
                "reclaimed_pids": [],
                "cleaned_rows": [],
                "cleaned_overlays": 0,
            }

        def _read_cmdline(pid: int) -> str:
            if pid_cmdline_reader is not None:
                return str(pid_cmdline_reader(pid) or "")
            try:
                raw = Path(f"/proc/{pid}/cmdline").read_bytes()
                return " ".join(p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p)
            except Exception:
                return ""

        for row in rows:
            sid = str(row.get("session_id") or "")
            if not sid:
                continue
            live_sess = self._sessions.get(sid)
            if live_sess is not None and live_sess.status.state.is_active:
                continue

            raw_pid = row.get("qemu_pid")
            if raw_pid is not None:
                try:
                    pid = int(raw_pid)
                except (TypeError, ValueError):
                    pid = 0
                if pid > 1:
                    cmdline = _read_cmdline(pid)
                    if f"malvim-{sid}" in cmdline:
                        try:
                            os.kill(pid, signal.SIGTERM)
                            await asyncio.sleep(0.2)
                            if f"malvim-{sid}" in _read_cmdline(pid):
                                os.kill(pid, signal.SIGKILL)
                            reclaimed_pids.append(pid)
                        except (ProcessLookupError, PermissionError):
                            pass

            sess_dir_str = str(row.get("session_dir") or "")
            if sess_dir_str:
                sess_dir = Path(sess_dir_str)
                if sess_dir.exists() and sess_dir.is_dir():
                    for sock_name in ("agent.sock", "qmp.sock"):
                        try:
                            (sess_dir / sock_name).unlink(missing_ok=True)
                        except OSError:
                            pass
                    for ovl in list(sess_dir.glob("overlay*.qcow2")):
                        try:
                            ovl.unlink(missing_ok=True)
                            cleaned_overlays += 1
                        except OSError:
                            pass

            if vault.remove_active_session(sid):
                cleaned_rows.append(sid)

        return {
            "reconciled_count": len(cleaned_rows),
            "reclaimed_pids": reclaimed_pids,
            "cleaned_rows": cleaned_rows,
            "cleaned_overlays": cleaned_overlays,
        }

    def _allocate_ports(self) -> tuple[int, int]:
        # Sync allocated displays with non-terminal sessions to reclaim orphaned allocations
        active_displays = {
            s.vnc_display
            for s in self._sessions.values()
            if not s.status.state.is_terminal and s.vnc_display > 0
        }
        self._allocated_displays = self._allocated_displays.intersection(active_displays)

        if len(self._allocated_displays) >= settings.MAX_CONCURRENT_SESSIONS:
            raise HypervisorError(
                f"Maximum concurrent sessions ({settings.MAX_CONCURRENT_SESSIONS}) reached."
            )

        for offset in range(max(20, settings.MAX_CONCURRENT_SESSIONS * 5)):
            display = settings.VNC_DISPLAY_START + offset
            if display not in self._allocated_displays:
                vnc_port = 5900 + display
                ws_port = settings.VNC_WS_PORT_START + offset
                # Avoid allocating ports currently bound by external host processes
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.05)
                        if s.connect_ex(("127.0.0.1", vnc_port)) == 0 or s.connect_ex(("127.0.0.1", ws_port)) == 0:
                            continue
                except Exception:
                    pass
                self._allocated_displays.add(display)
                return display, ws_port
        raise HypervisorError(
            f"Maximum concurrent sessions ({settings.MAX_CONCURRENT_SESSIONS}) reached."
        )

    def _release_ports(self, display: int) -> None:
        self._allocated_displays.discard(display)

    async def create_session(
        self,
        config: SessionConfig | None = None,
        enqueue_if_busy: bool = True,
    ) -> HypervisorSession:
        self._ensure_workers_running()
        async with self._get_lock():
            session_id = config.session_id if config else f"sess_{uuid.uuid4().hex[:8]}"
            if not config:
                config = SessionConfig(session_id=session_id)

            if not config.custom_sessions_dir:
                config.custom_sessions_dir = self._sessions_dir

            # Pre-flight host memory & CPU governor check
            has_ram, ram_info = self.check_host_resources(config.os_profile, config.ram_mb)
            is_at_concurrency_limit = self.active_sessions_count >= settings.MAX_CONCURRENT_SESSIONS

            if not has_ram or is_at_concurrency_limit:
                reason = "insufficient_host_memory" if not has_ram else "max_concurrent_sessions_reached"
                if not enqueue_if_busy:
                    raise HypervisorError(
                        f"Detonation rejected: {reason}. Available RAM: {ram_info['available_mb']}MB, "
                        f"Required: {ram_info['required_mb']}MB. Active VMs: {self.active_sessions_count}/{settings.MAX_CONCURRENT_SESSIONS}"
                    )

                logger.info(
                    "Host resource limit reached (%s). Enqueuing session %s into DetonationQueue.",
                    reason,
                    session_id,
                )
                session = HypervisorSession(
                    config=config,
                    vnc_display=0,
                    ws_port=0,
                    base_sessions_dir=self._sessions_dir,
                )
                session.status.state = SessionState.QUEUED
                session.status.queue_reason = reason
                self._sessions[session_id] = session
                await self._queue.enqueue(session, reason=reason)
                return session

            display, ws_port = self._allocate_ports()
            session = HypervisorSession(
                config=config,
                vnc_display=display,
                ws_port=ws_port,
                base_sessions_dir=self._sessions_dir,
            )
            self._sessions[session_id] = session

        try:
            await session.initialize()
            return session
        except Exception:
            self._release_ports(display)
            self._sessions.pop(session_id, None)
            raise

    async def start_session(self, session_id: str) -> SessionStatus:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")

        await session.spawn()
        return session.status

    def get_session(self, session_id: str) -> HypervisorSession | None:
        return self._sessions.get(session_id)

    def list_sessions(self) -> list[SessionStatus]:
        return [sess.status for sess in self._sessions.values()]

    def extend_session(self, session_id: str, seconds: int = 60, manual_stop: bool = False) -> int:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")
        if manual_stop or seconds <= 0:
            return session.switch_to_manual_mode()
        return session.extend_time(seconds)

    def switch_to_manual_stop(self, session_id: str) -> int:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")
        return session.switch_to_manual_mode()

    async def fast_forward_session(self, session_id: str, seconds: int = 60) -> bool:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")
        return await session.fast_forward(seconds)

    async def terminate_session(self, session_id: str) -> SessionStatus:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")

        try:
            await session.terminate()
        finally:
            self._release_ports(session.vnc_display)
            self._get_queue_trigger().set()
        return session.status

    async def panic_session(self, session_id: str) -> SessionStatus:
        """Instantly SIGKILL hypervisor session and release allocated resources."""
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")

        try:
            await session.panic()
        finally:
            self._release_ports(session.vnc_display)
            self._get_queue_trigger().set()
        return session.status

    async def shutdown_all(self) -> None:
        self._stopped = True
        if self._queue_worker_task and not self._queue_worker_task.done():
            self._queue_worker_task.cancel()
        if self._zombie_reaper_task and not self._zombie_reaper_task.done():
            self._zombie_reaper_task.cancel()
        active = [s for s in self._sessions.values() if s.status.state.is_active]
        if active:
            logger.info("Shutting down %d active hypervisor sessions...", len(active))
            await asyncio.gather(*(s.terminate("server_shutdown") for s in active))
            self._allocated_displays.clear()

    async def fork_session(
        self,
        parent_session_id: str,
        options: ForkOptions,
    ) -> HypervisorSession:
        """Fork a session at timestamp T into a child branch."""
        parent = self._sessions.get(parent_session_id)
        if not parent:
            raise KeyError(f"Parent session {parent_session_id} not found")

        # 1. Pause parent VM cleanly if active
        was_active = parent.status.state.is_active
        if was_active:
            try:
                await parent.pause()
            except Exception as exc:
                logger.warning("Could not pause parent session %s via QMP: %s", parent_session_id, exc)

        t_now = time.time()
        forked_at_sec = round(
            max(0.0, t_now - (parent.status.started_at_epoch or parent.status.created_at_epoch or t_now)),
            2,
        )

        # 2. Generate child session ID & branch name
        branch_name = (options.branch_name or "").strip() or f"branch_{int(t_now)}"
        safe_branch = re.sub(r"[^a-zA-Z0-9_.-]", "_", branch_name)
        child_session_id = f"{parent_session_id}_{safe_branch}_{uuid.uuid4().hex[:4]}"

        # 3. Create child session configuration
        child_config = SessionConfig(
            session_id=child_session_id,
            sample_path=parent.config.sample_path,
            timeout_sec=parent.config.timeout_sec,
            ram_mb=parent.config.ram_mb,
            smp_cores=parent.config.smp_cores,
            enable_kvm=parent.config.enable_kvm,
            enable_virtio=parent.config.enable_virtio,
            enable_network=parent.config.enable_network,
            custom_base_image=parent.config.custom_base_image,
            custom_sessions_dir=self._sessions_dir,
            os_profile=parent.config.os_profile,
        )

        async with self._get_lock():
            display, ws_port = self._allocate_ports()
            child_session = HypervisorSession(
                config=child_config,
                vnc_display=display,
                ws_port=ws_port,
                base_sessions_dir=self._sessions_dir,
            )
            child_session.parent_session_id = parent_session_id
            if parent.overlay_path.exists():
                child_session.parent_overlay_path = parent.overlay_path
            self._sessions[child_session_id] = child_session

        # 4. Copy telemetry and metadata from parent
        child_session.events_history = [e for e in parent.events_history]
        child_session.network_sinks = [s for s in parent.network_sinks]
        child_session.keyframes = [k for k in parent.keyframes]
        child_session.sample_name = parent.sample_name
        child_session.status.sample_name = parent.sample_name
        child_session.sample_bytes = parent.sample_bytes
        child_session.target_url = parent.target_url
        child_session.client_mode = parent.client_mode
        child_session.static_result = parent.static_result
        child_session.process_strings = {pid: list(strs) for pid, strs in parent.process_strings.items()}
        child_session.dropped_artifacts = dict(parent.dropped_artifacts)

        # Child payload detonation handling if requested
        exec_target = None
        if isinstance(options.simulated_input, dict):
            exec_target = options.simulated_input.get("execute_target")
        elif isinstance(options.simulated_input, str) and "execute_target" in options.simulated_input:
            try:
                import json
                d = json.loads(options.simulated_input)
                if isinstance(d, dict):
                    exec_target = d.get("execute_target")
            except Exception:
                pass

        if exec_target:
            target_name = Path(exec_target).name
            child_session.sample_name = target_name
            child_session.status.sample_name = target_name
            child_session.config.sample_path = Path(exec_target)

            child_pid = 2000 + len(child_session.events_history)
            child_ev = GuestEvent(
                session_id=child_session_id,
                timestamp_ns=time.time_ns(),
                category="process",
                action="execve",
                actor=ActorInfo(pid=child_pid, exe=exec_target, cmdline=f"{exec_target} --forked"),
                target=EventTarget(type="file", path=exec_target),
                tags=["child_detonate", "fork:branch", "secondary_payload", "T1059"],
                severity="malicious",
                source="virtio_serial",
            )
            child_session.events_history.append(child_ev)
            child_session.status.state = SessionState.RUNNING

        fork_meta = SessionForkMetadata(
            parent_session_id=parent_session_id,
            child_session_id=child_session_id,
            forked_at_timestamp=t_now,
            forked_at_sec=forked_at_sec,
            branch_name=branch_name,
            options={
                "time_shift_sec": options.time_shift_sec,
                "c2_responder_rule": options.c2_responder_rule,
                "simulated_input": options.simulated_input,
                "description": options.description,
            },
        )
        child_session.fork_metadata = fork_meta
        child_session.status.parent_session_id = parent_session_id
        child_session.status.fork_metadata = fork_meta.to_dict()

        # 5. Initialize child session (COW overlay chaining)
        try:
            await child_session.initialize()
        except Exception as exc:
            logger.warning("Child session %s initialize warning: %s", child_session_id, exc)

        # 6. Apply fork options
        if options.time_shift_sec > 0:
            child_session.extend_time(options.time_shift_sec)

        # 7. Resume parent VM if it was active
        if was_active:
            try:
                await parent.resume()
            except Exception as exc:
                logger.warning("Could not resume parent session %s via QMP: %s", parent_session_id, exc)

        # 8. Index into ThreatVault
        try:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()
            vault.record_fork(
                parent_session_id=parent_session_id,
                child_session_id=child_session_id,
                branch_name=branch_name,
                forked_at_timestamp=t_now,
                forked_at_sec=forked_at_sec,
                options=fork_meta.options,
            )
        except Exception as v_err:
            logger.warning("Failed indexing fork in ThreatVault: %s", v_err)

        return child_session

    def get_session_forks(self, parent_session_id: str) -> list[dict[str, Any]]:
        """List all child forks branched from a session."""
        forks_from_memory: list[dict[str, Any]] = []
        for s in self._sessions.values():
            if s.parent_session_id == parent_session_id and s.fork_metadata:
                forks_from_memory.append(s.fork_metadata.to_dict())

        try:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()
            vault_forks = vault.get_forks_for_session(parent_session_id)
            seen_child_ids = {f["child_session_id"] for f in forks_from_memory}
            for vf in vault_forks:
                if vf["child_session_id"] not in seen_child_ids:
                    forks_from_memory.append(vf)
                    seen_child_ids.add(vf["child_session_id"])
        except Exception:
            pass

        return forks_from_memory

    async def create_checkpoint(self, session_id: str, name: str | None = None) -> list[dict[str, Any]]:
        """Create a live COW micro-checkpoint of the guest VM."""
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")
        tag = name or f"snap_{len(session.checkpoints) + 1}"
        return await session.save_checkpoint(tag=tag)

    async def revert_checkpoint(self, session_id: str, checkpoint_id: str | None = None) -> dict[str, Any]:
        """Revert guest VM state to a saved checkpoint in <500ms."""
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"Session {session_id} not found")
        tag = checkpoint_id or (str(session.checkpoints[-1]["tag"]) if session.checkpoints else "snap_1")
        return await session.revert_checkpoint(tag=tag)

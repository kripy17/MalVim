"""MalVim Hypervisor Models and Lifecycle State Definitions."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal


class SessionState(str, Enum):
    """Lifecycle state machine stages for a dynamic analysis VM session."""

    QUEUED = "queued"
    INITIALIZING = "initializing"
    SPAWNING = "spawning"
    RUNNING = "running"
    INTERACTING = "interacting"
    EXTENDING = "extending"
    TERMINATING = "terminating"
    POSTPROCESSING = "postprocessing"
    COMPLETED = "completed"
    FAILED = "failed"
    TERMINATED = "terminated"

    @property
    def is_active(self) -> bool:
        """Return True if the hypervisor process is alive and active."""
        return self in (
            SessionState.SPAWNING,
            SessionState.RUNNING,
            SessionState.INTERACTING,
            SessionState.EXTENDING,
        )

    @property
    def is_terminal(self) -> bool:
        """Return True if the session has reached an end state."""
        return self in (SessionState.COMPLETED, SessionState.FAILED, SessionState.TERMINATED)


class OSProfile(str, Enum):
    """Guest operating system environment profiles."""

    LINUX_ALPINE = "linux_alpine"
    LINUX_UBUNTU = "linux_ubuntu"
    LINUX_ARM64 = "linux_arm64"
    LINUX_ARM = "linux_arm"
    LINUX_MIPS = "linux_mips"
    LINUX_MIPSEL = "linux_mipsel"
    LINUX_X86 = "linux_x86"
    WINDOWS_10 = "windows_10"
    WINDOWS_11 = "windows_11"


def recommended_ram_mb_for_profile(os_profile: OSProfile | str) -> int:
    """Return recommended VM RAM allocation in MB based on target OS profile.

    Alpine Linux requires minimal memory (512 MB), Ubuntu runs comfortably on 1024 MB,
    Windows 10/11 guests require 2048 MB, and embedded/ARM architectures default to 1024 MB.
    """
    if isinstance(os_profile, OSProfile):
        prof = os_profile.value.lower()
    else:
        prof = str(os_profile).lower()

    if "alpine" in prof:
        return 512
    elif "ubuntu" in prof:
        return 1024
    elif "win" in prof:
        return 2048
    else:
        return 1024


@dataclass
class SessionConfig:
    """Configuration requested for launching a guest VM."""

    session_id: str
    sample_path: Path | None = None
    timeout_sec: int = 300
    manual_stop: bool = False
    ram_mb: int | None = None
    smp_cores: int = 2
    enable_kvm: bool = True
    enable_virtio: bool = True
    enable_network: bool = True
    custom_base_image: Path | None = None
    custom_sessions_dir: Path | None = None
    os_profile: OSProfile = OSProfile.LINUX_ALPINE
    record_replay_mode: str = "disabled"
    replay_file: Path | None = None
    trace_mode: Literal["strace", "tracerless"] = "strace"
    network_mode: Literal["airgapped", "controlled_egress", "offline"] = "airgapped"

    def __post_init__(self) -> None:
        if self.ram_mb is None or self.ram_mb <= 0:
            self.ram_mb = recommended_ram_mb_for_profile(self.os_profile)
        if self.trace_mode not in ("strace", "tracerless"):
            self.trace_mode = "strace"
        if not self.enable_network:
            self.network_mode = "offline"
        elif self.network_mode == "offline":
            self.enable_network = False
        elif self.network_mode not in ("airgapped", "controlled_egress", "offline"):
            self.network_mode = "airgapped"


@dataclass
class ForkOptions:
    """Options for branching a live detonation session into a child fork."""

    branch_name: str
    time_shift_sec: int = 0
    c2_responder_rule: dict[str, Any] | None = None
    simulated_input: str | dict[str, Any] = ""
    description: str = ""


@dataclass
class SessionForkMetadata:
    """Lineage and provenance metadata for a child session fork."""

    parent_session_id: str
    child_session_id: str
    forked_at_timestamp: float
    forked_at_sec: float
    branch_name: str
    options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_session_id": self.parent_session_id,
            "child_session_id": self.child_session_id,
            "forked_at_timestamp": self.forked_at_timestamp,
            "forked_at_sec": round(self.forked_at_sec, 2),
            "branch_name": self.branch_name,
            "options": self.options,
        }


@dataclass
class SessionStatus:
    """Live state, resource allocations, and metrics for a session."""

    session_id: str
    state: SessionState = SessionState.QUEUED
    session_dir: Path = field(default_factory=Path)
    overlay_path: Path = field(default_factory=Path)
    agent_socket_path: Path = field(default_factory=Path)
    pcap_path: Path = field(default_factory=Path)
    serial_log_path: Path = field(default_factory=Path)
    vnc_display: int = 0
    vnc_port: int = 0
    ws_port: int = 0
    ssh_port: int = 0
    rdp_port: int = 0
    qemu_pid: int | None = None
    time_remaining_sec: int = 300
    duration_sec: int = 300
    is_manual_stop: bool = False
    created_at_epoch: float = field(default_factory=time.time)
    started_at_epoch: float | None = None
    terminated_at_epoch: float | None = None
    overlay_creation_time_ms: float = 0.0
    error_message: str | None = None
    os_profile: OSProfile = OSProfile.LINUX_ALPINE
    blind_spots: list[dict[str, str]] = field(default_factory=list)
    is_paused: bool = False
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    parent_session_id: str | None = None
    fork_metadata: dict[str, Any] | None = None
    sample_name: str | None = None
    trace_mode: str = "strace"
    network_mode: str = "airgapped"
    queue_position: int = 0
    queue_reason: str | None = None

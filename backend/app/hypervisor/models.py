"""MalVim Hypervisor Models and Lifecycle State Definitions."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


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
    WINDOWS_10 = "windows_10"
    WINDOWS_11 = "windows_11"


@dataclass
class SessionConfig:
    """Configuration requested for launching a guest VM."""

    session_id: str
    sample_path: Path | None = None
    timeout_sec: int = 120
    ram_mb: int = 2048
    smp_cores: int = 2
    enable_kvm: bool = True
    enable_virtio: bool = True
    enable_network: bool = True
    custom_base_image: Path | None = None
    custom_sessions_dir: Path | None = None
    os_profile: OSProfile = OSProfile.LINUX_ALPINE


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
    qemu_pid: int | None = None
    time_remaining_sec: int = 120
    duration_sec: int = 120
    created_at_epoch: float = field(default_factory=time.time)
    started_at_epoch: float | None = None
    terminated_at_epoch: float | None = None
    overlay_creation_time_ms: float = 0.0
    error_message: str | None = None
    os_profile: OSProfile = OSProfile.LINUX_ALPINE
    blind_spots: list[dict[str, str]] = field(default_factory=list)
    is_paused: bool = False
    checkpoints: list[dict[str, Any]] = field(default_factory=list)

"""Deterministic QEMU Record/Replay (rr) Harness for OpenWare (MalVim).

Provides support for experimental instruction-level deterministic execution
using QEMU's `-icount shift=auto,rr=record|replay,rrfile=<path>`.

Notice:
KVM hardware virtualization does not support instruction-level record/replay.
When record/replay mode is active, TCG software emulation mode is strictly enforced,
and `-enable-kvm` is stripped.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("malvim.hypervisor.qemu_replay")


@dataclass
class QemuRecordReplayConfig:
    """Configuration for QEMU instruction-level deterministic record and replay."""

    mode: str = "disabled"  # "disabled" | "record" | "replay"
    replay_file: Path | None = None

    def is_active(self) -> bool:
        """Return True if either record or replay mode is enabled."""
        return self.mode.lower() in ("record", "replay")

    def is_tcg_enforced(self) -> bool:
        """Return True if TCG software emulation mode must be enforced (disabling KVM)."""
        return self.is_active()

    def build_qemu_args(
        self,
        mode: str | None = None,
        replay_file: Path | str | None = None,
    ) -> list[str]:
        """Construct deterministic QEMU invocation flags for record/replay."""
        active_mode = (mode or self.mode).lower().strip()
        target_file = Path(replay_file) if replay_file else self.replay_file

        if active_mode not in ("record", "replay"):
            return []

        if not target_file:
            target_file = Path("replay.bin")

        # Ensure parent directory exists for recording output
        if active_mode == "record":
            target_file.parent.mkdir(parents=True, exist_ok=True)

        resolved_path = str(target_file.resolve())
        args = [
            "-icount",
            f"shift=auto,rr={active_mode},rrfile={resolved_path}",
        ]
        logger.info("Constructed QEMU record/replay args (%s): %s", active_mode, " ".join(args))
        return args

    @staticmethod
    def enforce_tcg_args(qemu_args: list[str]) -> list[str]:
        """Sanitize QEMU command arguments to remove hardware KVM acceleration flags."""
        sanitized: list[str] = []
        skip_next = False

        for i, arg in enumerate(qemu_args):
            if skip_next:
                skip_next = False
                continue

            if arg == "-enable-kvm":
                continue

            # If -cpu host was specified, replace with standard TCG cpu
            if arg == "-cpu" and i + 1 < len(qemu_args) and "host" in qemu_args[i + 1]:
                sanitized.append("-cpu")
                sanitized.append("qemu64")
                skip_next = True
                continue

            sanitized.append(arg)

        return sanitized

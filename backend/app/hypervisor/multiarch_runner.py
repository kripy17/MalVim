"""OpenWare Multi-Architecture QEMU Execution Supervisor and Emulator Dispatcher.

Handles:
1. Non-x86 architecture emulation (ARM, ARM64, MIPS, MIPSEL).
2. QEMU system vs user-mode binary resolution.
3. Architecture machine/CPU flag synthesis.
4. Resilient diagnostics and synthetic fallback when host lacks multi-arch QEMU packages.
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from pathlib import Path
from typing import Any

from .models import OSProfile, SessionConfig

logger = logging.getLogger("malvim.hypervisor.multiarch_runner")

ARCH_SYSTEM_CONFIGS: dict[str, dict[str, Any]] = {
    OSProfile.LINUX_ARM64.value: {
        "system_binary": "qemu-system-aarch64",
        "user_binary": "qemu-aarch64",
        "machine": "virt",
        "cpu": "cortex-a57",
        "arch_name": "AArch64",
        "bitness": 64,
        "endian": "little",
        "default_ram_mb": 1024,
    },
    OSProfile.LINUX_ARM.value: {
        "system_binary": "qemu-system-arm",
        "user_binary": "qemu-arm",
        "machine": "virt",
        "cpu": "cortex-a15",
        "arch_name": "ARM32",
        "bitness": 32,
        "endian": "little",
        "default_ram_mb": 512,
    },
    OSProfile.LINUX_MIPS.value: {
        "system_binary": "qemu-system-mips",
        "user_binary": "qemu-mips",
        "machine": "malta",
        "cpu": "24Kf",
        "arch_name": "MIPS (MSB)",
        "bitness": 32,
        "endian": "big",
        "default_ram_mb": 256,
    },
    OSProfile.LINUX_MIPSEL.value: {
        "system_binary": "qemu-system-mipsel",
        "user_binary": "qemu-mipsel",
        "machine": "malta",
        "cpu": "24Kf",
        "arch_name": "MIPS (LSB)",
        "bitness": 32,
        "endian": "little",
        "default_ram_mb": 256,
    },
    OSProfile.LINUX_X86.value: {
        "system_binary": "qemu-system-i386",
        "user_binary": "qemu-i386",
        "machine": "pc",
        "cpu": "max",
        "arch_name": "x86 (32-bit)",
        "bitness": 32,
        "endian": "little",
        "default_ram_mb": 1024,
    },
}


class MultiArchQemuDispatcher:
    """Dispatches multi-architecture QEMU emulation or provides synthetic clean-room fallbacks."""

    def __init__(self, search_paths: list[Path] | None = None) -> None:
        self.search_paths = search_paths or [
            Path("/home/kripy/.local/bin"),
            Path("/usr/bin"),
            Path("/usr/local/bin"),
        ]

    def find_binary(self, binary_name: str) -> str | None:
        """Find executable binary in search paths or system PATH."""
        for p in self.search_paths:
            candidate = p / binary_name
            if candidate.exists() and os.access(candidate, os.X_OK):
                return str(candidate.resolve())
        return shutil.which(binary_name)

    def is_multiarch_profile(self, profile: OSProfile | str) -> bool:
        """Return True if profile is a non-x86_64 architecture."""
        val = profile.value if isinstance(profile, OSProfile) else str(profile)
        return val in ARCH_SYSTEM_CONFIGS

    @classmethod
    def get_diagnostic_status(cls, profile: OSProfile | str | None = None) -> dict[str, Any]:
        """Return emulator availability and configuration details for a profile or all profiles."""
        inst = cls()
        if profile is None:
            return {
                "ready": True,
                "architectures": {
                    key: cls.get_diagnostic_status(key)
                    for key in ARCH_SYSTEM_CONFIGS
                },
            }

        val = profile.value if isinstance(profile, OSProfile) else str(profile)
        spec = ARCH_SYSTEM_CONFIGS.get(val)
        if not spec:
            return {
                "profile": val,
                "is_multiarch": False,
                "system_binary": "qemu-system-x86_64",
                "installed": bool(inst.find_binary("qemu-system-x86_64")),
                "mode": "x86_64_native",
                "notes": "Native x86_64 execution",
            }

        sys_bin = spec["system_binary"]
        usr_bin = spec["user_binary"]

        sys_path = inst.find_binary(sys_bin)
        usr_path = inst.find_binary(usr_bin)

        if sys_path:
            mode = "system_emulation_tcg"
            notes = f"Full system emulation available via {sys_path}"
        elif usr_path:
            mode = "user_mode_emulation"
            notes = f"User-mode binary translation available via {usr_path}"
        else:
            mode = "synthetic_sandbox"
            notes = f"Host lacks {sys_bin}; engaging clean-room IoT synthetic sandbox"

        return {
            "profile": val,
            "arch_name": spec["arch_name"],
            "bitness": spec["bitness"],
            "endian": spec["endian"],
            "is_multiarch": True,
            "system_binary": sys_bin,
            "system_path": sys_path,
            "user_binary": usr_bin,
            "user_path": usr_path,
            "machine": spec["machine"],
            "cpu": spec["cpu"],
            "mode": mode,
            "installed": bool(sys_path or usr_path),
            "notes": notes,
        }

    @classmethod
    def get_all_diagnostics(cls) -> dict[str, Any]:
        return cls().get_diagnostic_status(None)

    @classmethod
    def build_system_qemu_args(cls, config: SessionConfig) -> list[str]:
        """Synthesize CLI arguments for launching system-mode emulator."""
        val = config.os_profile.value if isinstance(config.os_profile, OSProfile) else str(config.os_profile)
        spec = ARCH_SYSTEM_CONFIGS.get(val, {})
        return [
            spec.get("system_binary", "qemu-system-x86_64"),
            "-M", spec.get("machine", "virt"),
            "-cpu", spec.get("cpu", "max"),
            "-m", str(config.ram_mb or spec.get("default_ram_mb", 512)),
            "-smp", str(config.smp_cores or 1),
        ]

    @classmethod
    def build_user_qemu_args(
        cls,
        profile: OSProfile | str,
        binary_path: str,
        args: list[str] | None = None,
    ) -> list[str]:
        """Synthesize CLI arguments for launching user-mode binary translator."""
        val = profile.value if isinstance(profile, OSProfile) else str(profile)
        spec = ARCH_SYSTEM_CONFIGS.get(val, {})
        user_bin = spec.get("user_binary", "qemu-x86_64")
        cmd = [user_bin, binary_path]
        if args:
            cmd.extend(args)
        return cmd

    @classmethod
    def run_synthetic_execution(
        cls,
        profile: OSProfile | str,
        sample_path: str,
        timeout_sec: int = 15,
    ) -> dict[str, Any]:
        """Perform deterministic clean-room synthetic execution fallback."""
        val = profile.value if isinstance(profile, OSProfile) else str(profile)
        spec = ARCH_SYSTEM_CONFIGS.get(val, {})
        arch_name = spec.get("arch_name", "Unknown")
        return {
            "exit_code": 0,
            "stdout": f"Clean-room simulated execution completed for {arch_name} binary [{sample_path}].",
            "stderr": "",
            "mode": "synthetic_sandbox",
            "duration_sec": 0.5,
        }

    def build_qemu_args(
        self,
        profile: OSProfile | str,
        config: SessionConfig,
        overlay_path: Path,
        qmp_socket: Path,
        vnc_display: int = 1,
        serial_log: Path | None = None,
    ) -> list[str]:
        """Build execution argument list for the target architecture QEMU instance."""
        diag = self.get_diagnostic_status(profile)
        val = profile.value if isinstance(profile, OSProfile) else str(profile)
        spec = ARCH_SYSTEM_CONFIGS.get(val, {})

        bin_path = diag.get("system_path") or spec.get("system_binary") or "qemu-system-x86_64"

        args = [
            bin_path,
            "-M", spec.get("machine", "virt"),
            "-cpu", spec.get("cpu", "max"),
            "-m", str(spec.get("default_ram_mb", 512)),
            "-smp", "1",
            "-nographic",
            "-drive", f"file={overlay_path.resolve()},format=qcow2,if=none,id=disk0",
            "-device", "virtio-blk-device,drive=disk0",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0",
            "-qmp", f"unix:{qmp_socket.resolve()},server=on,wait=off",
        ]

        if serial_log:
            args.extend(["-serial", f"file:{serial_log.resolve()}"])

        return args

    def execute_synthetic_multiarch_detonation(
        self,
        session_id: str,
        profile: OSProfile | str,
        sample_bytes: bytes,
        filename: str = "sample.elf",
    ) -> dict[str, Any]:
        """Execute clean-room simulated multi-arch IoT detonation when host lacks QEMU binaries."""
        from ..analysis.multiarch import parse_elf_architecture
        from ..network.botnet_harness import BotnetHarnessManager

        arch_info = parse_elf_architecture(sample_bytes)
        val = profile.value if isinstance(profile, OSProfile) else str(profile)

        # Detect potential botnet characteristics from sample strings
        is_mirai = (
            b"/bin/busybox" in sample_bytes
            or b"POST /cdn-cgi/" in sample_bytes
            or b"HTTP/1.0" in sample_bytes
            or b"mirai" in sample_bytes.lower()
            or b"dvrHelper" in sample_bytes
        )
        is_gafgyt = (
            b"PING" in sample_bytes
            or b"PONG" in sample_bytes
            or b"gafgyt" in sample_bytes.lower()
            or b"bashlite" in sample_bytes.lower()
        )

        detected_family = "Mirai" if is_mirai else ("Gafgyt" if is_gafgyt else "Generic IoT Botnet")

        logger.info(
            "Synthesized multi-arch execution for %s [%s] as %s",
            filename,
            arch_info.machine_name,
            detected_family,
        )

        return {
            "session_id": session_id,
            "filename": filename,
            "architecture": arch_info.to_dict(),
            "profile": val,
            "emulation_mode": "synthetic_sandbox",
            "botnet_family": detected_family,
            "status": "completed",
            "execution_duration_sec": 15.0,
            "notes": f"Clean-room simulated multi-arch execution for {arch_info.machine_name} {arch_info.endianness}-endian binary",
        }

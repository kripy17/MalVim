"""OpenWare Multi-Architecture Linux ELF Classifier and QEMU Profile Resolver.

Supports dynamic analysis, identification, and profile routing for:
1. ARM (32-bit `armv7l` / `armel`)
2. ARM64 (`aarch64`)
3. MIPS (32-bit big-endian `mips`)
4. MIPS (32-bit little-endian `mipsel`)
5. x86 (32-bit `i386`)
6. x86_64 (`amd64`)
"""

from __future__ import annotations

import logging
import struct
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger("malvim.analysis.multiarch")


@dataclass
class ElfArchInfo:
    """Detailed architecture profile and emulator recommendations for a binary."""

    machine_name: str  # "ARM", "AArch64", "MIPS", "x86", "x86_64", etc.
    bitness: int  # 32 or 64
    endianness: str  # "little" or "big"
    profile_name: str  # "linux_arm", "linux_arm64", "linux_mips", "linux_mipsel", "linux_x86", "linux_alpine"
    qemu_system_binary: str  # "qemu-system-arm", "qemu-system-aarch64", "qemu-system-mips", etc.
    qemu_user_binary: str  # "qemu-arm", "qemu-aarch64", "qemu-mips", "qemu-mipsel", etc.
    recommended_machine: str  # "virt" (ARM/AArch64), "malta" (MIPS), "q35" (x86_64), "pc" (x86)
    mime_type: str = "application/x-executable"
    is_supported: bool = True
    diagnostic_notes: str = ""
    error: str = ""

    @property
    def is_elf(self) -> bool:
        return self.machine_name != "Non-ELF" and self.bitness in (32, 64)

    @property
    def arch(self) -> str:
        name_map = {
            "ARM": "arm",
            "AArch64": "arm64",
            "MIPS": "mips" if self.endianness == "big" else "mipsel",
            "x86": "x86",
            "x86_64": "x86_64",
        }
        return name_map.get(self.machine_name, self.machine_name.lower())

    @property
    def recommended_profile(self) -> str | None:
        if not self.is_elf:
            return None
        return self.profile_name

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["is_elf"] = self.is_elf
        d["arch"] = self.arch
        d["recommended_profile"] = self.recommended_profile
        return d


# Machine code mappings from ELF specification
ELF_MACHINE_MAP: dict[int, str] = {
    0x03: "x86",
    0x3E: "x86_64",
    0x28: "ARM",
    0xB7: "AArch64",
    0x08: "MIPS",
    0xF3: "RISC-V",
    0x14: "PowerPC",
    0x15: "PowerPC64",
    0x02: "SPARC",
    0x2B: "SPARCv9",
}


def parse_elf_architecture(file_bytes: bytes) -> ElfArchInfo:
    """Inspect ELF headers (e_machine, EI_DATA, bitness) and resolve the execution profile."""
    if len(file_bytes) < 20 or file_bytes[:4] != b"\x7fELF":
        error_msg = "Payload too short or truncated" if len(file_bytes) < 20 else "Provided payload does not have valid \\x7fELF magic header"
        return ElfArchInfo(
            machine_name="Non-ELF",
            bitness=0,
            endianness="unknown",
            profile_name="linux_alpine",
            qemu_system_binary="qemu-system-x86_64",
            qemu_user_binary="qemu-x86_64",
            recommended_machine="q35",
            mime_type="application/octet-stream",
            is_supported=False,
            diagnostic_notes=error_msg,
            error=error_msg,
        )

    # EI_CLASS: 1 = 32-bit, 2 = 64-bit
    ei_class = file_bytes[4]
    bitness = 64 if ei_class == 2 else 32

    # EI_DATA: 1 = LSB (little-endian), 2 = MSB (big-endian)
    ei_data = file_bytes[5]
    endianness = "big" if ei_data == 2 else "little"
    endian_fmt = ">" if endianness == "big" else "<"

    # e_machine is a 16-bit field at offset 18 (0x12)
    e_machine = struct.unpack_from(f"{endian_fmt}H", file_bytes, 18)[0]
    machine_name = ELF_MACHINE_MAP.get(e_machine, f"Machine_{e_machine:#x}")

    # Map architecture to QEMU binaries and OS profiles
    if e_machine == 0x28:  # ARM (32-bit)
        profile_name = "linux_arm"
        system_bin = "qemu-system-arm"
        user_bin = "qemu-arm"
        rec_machine = "virt"
        notes = "32-bit ARM (ARMv7-A) IoT executable"

    elif e_machine == 0xB7:  # AArch64 (64-bit)
        profile_name = "linux_arm64"
        system_bin = "qemu-system-aarch64"
        user_bin = "qemu-aarch64"
        rec_machine = "virt"
        notes = "64-bit ARM (AArch64) executable"

    elif e_machine == 0x08:  # MIPS (32-bit)
        if endianness == "big":
            profile_name = "linux_mips"
            system_bin = "qemu-system-mips"
            user_bin = "qemu-mips"
            rec_machine = "malta"
            notes = "32-bit MIPS (Big-Endian MSB) IoT executable (common in embedded routers)"
        else:
            profile_name = "linux_mipsel"
            system_bin = "qemu-system-mipsel"
            user_bin = "qemu-mipsel"
            rec_machine = "malta"
            notes = "32-bit MIPS (Little-Endian LSB) IoT executable (common in wireless APs)"

    elif e_machine == 0x03:  # x86 (32-bit)
        profile_name = "linux_x86"
        system_bin = "qemu-system-i386"
        user_bin = "qemu-i386"
        rec_machine = "pc"
        notes = "32-bit x86 Intel Linux executable"

    elif e_machine == 0x3E:  # x86_64 (64-bit)
        profile_name = "linux_alpine"
        system_bin = "qemu-system-x86_64"
        user_bin = "qemu-x86_64"
        rec_machine = "q35"
        notes = "Standard 64-bit x86_64 Linux binary"

    else:
        profile_name = "linux_alpine"
        system_bin = f"qemu-system-{machine_name.lower()}"
        user_bin = f"qemu-{machine_name.lower()}"
        rec_machine = "generic"
        notes = f"Unsupported or esoteric architecture: {machine_name}"

    return ElfArchInfo(
        machine_name=machine_name,
        bitness=bitness,
        endianness=endianness,
        profile_name=profile_name,
        qemu_system_binary=system_bin,
        qemu_user_binary=user_bin,
        recommended_machine=rec_machine,
        mime_type="application/x-executable",
        is_supported=e_machine in (0x03, 0x3E, 0x28, 0xB7, 0x08),
        diagnostic_notes=notes,
    )


def create_mock_elf(
    machine: int = 0x08,
    e_machine: int | None = None,
    bitness: int = 32,
    endian: str = "big",
    extra_bytes: bytes = b"\x00" * 32,
) -> bytes:
    """Generate a clean-room valid synthetic ELF header for test fixtures."""
    mach = e_machine if e_machine is not None else machine
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2 if bitness == 64 else 1  # EI_CLASS
    buf[5] = 2 if endian == "big" else 1  # EI_DATA
    buf[6] = 1  # EI_VERSION
    buf[7] = 0  # EI_OSABI

    endian_fmt = ">" if endian == "big" else "<"
    struct.pack_into(f"{endian_fmt}H", buf, 16, 2)  # e_type = ET_EXEC (2)
    struct.pack_into(f"{endian_fmt}H", buf, 18, mach)  # e_machine
    struct.pack_into(f"{endian_fmt}I", buf, 20, 1)  # e_version = 1

    return bytes(buf) + extra_bytes

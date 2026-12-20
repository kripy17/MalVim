"""MalVim Guest Memory Dump Capture and Synthetic Memory Artifact Generator.

Provides:
1. QMP `dump-guest-memory` execution against live QEMU/KVM virtual machines.
2. Synthetic physical memory dump generation for clean-room testing and offline analysis.
3. Memory dump cataloging and directory management.
"""

from __future__ import annotations

import logging
import math
import os
import struct
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .models import SessionStatus

logger = logging.getLogger("malvim.hypervisor.memory_dump")


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy for a byte sequence (0.0 - 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


async def capture_guest_memory_dump(
    session: Any,
    output_filename: str = "",
    paging: bool = False,
    timeout: float = 30.0,
) -> tuple[Path, float]:
    """Capture a raw/ELF physical memory dump from a running guest VM via QMP.

    Args:
        session: HypervisorSession instance.
        output_filename: Optional custom filename. Defaults to dump_t<timestamp>.raw.
        paging: If True, guest paging tables are walked to format dump (usually False).
        timeout: Timeout in seconds for QMP command completion.

    Returns:
        tuple of (Path to captured dump, timestamp_epoch).
    """
    memory_dir = session.session_dir / "memory"
    memory_dir.mkdir(parents=True, exist_ok=True)

    timestamp = time.time()
    filename = output_filename.strip() or f"dump_t{int(timestamp)}.raw"
    target_path = memory_dir / filename

    if not session.status.state.is_active:
        from .session_manager import HypervisorError
        raise HypervisorError(
            f"Cannot dump memory for session {session.session_id}: VM state is {session.status.state.value}"
        )

    # Issue QMP dump-guest-memory
    arguments = {
        "paging": paging,
        "protocol": f"file:{target_path.resolve()}",
    }
    logger.info("Executing QMP dump-guest-memory for session %s to %s", session.session_id, target_path)
    await session._send_qmp("dump-guest-memory", arguments=arguments, timeout=timeout)

    if not target_path.exists():
        from .session_manager import HypervisorError
        raise HypervisorError(f"QMP dump-guest-memory succeeded but file was not created: {target_path}")

    return target_path, timestamp


def list_memory_dumps(session_dir: Path) -> list[dict[str, Any]]:
    """List all memory dumps available for a session directory (`memory/*.raw` and `dumps/*.bin`)."""
    dumps: list[dict[str, Any]] = []

    memory_dir = session_dir / "memory"
    if memory_dir.exists() and memory_dir.is_dir():
        for f in memory_dir.glob("*.raw"):
            if not f.is_file():
                continue
            stat = f.stat()
            source = "qmp_phys"
            try:
                with open(f, "rb") as fh:
                    if b"MALVIM_GUEST_RAM_V1" in fh.read(128):
                        source = "synthetic"
            except Exception:
                pass
            dumps.append({
                "filename": f.name,
                "relative_path": f"memory/{f.name}",
                "source": source,
                "path": str(f.resolve()),
                "size_bytes": stat.st_size,
                "created_at": stat.st_mtime,
            })

    dumps_dir = session_dir / "dumps"
    if dumps_dir.exists() and dumps_dir.is_dir():
        for f in dumps_dir.glob("*.bin"):
            if not f.is_file():
                continue
            stat = f.stat()
            dumps.append({
                "filename": f.name,
                "relative_path": f"dumps/{f.name}",
                "source": "guest_proc_mem",
                "path": str(f.resolve()),
                "size_bytes": stat.st_size,
                "created_at": stat.st_mtime,
            })

    dumps.sort(key=lambda d: float(d.get("created_at") or 0.0))
    return dumps


def generate_mock_memory_dump(
    target_path: Path,
    inject_hidden_proc: bool = True,
    inject_malfind: bool = True,
    inject_sockets: bool = True,
    inject_ssdt: bool = True,
    entropy_surge: bool = False,
) -> Path:
    """Generate a structured synthetic guest physical memory dump for testing.

    Embeds:
    - Standard ELF64 Core header & memory structures.
    - Active process descriptors (System, services.exe, explorer.exe, svchost.exe).
    - DKOM unlinked process descriptor if inject_hidden_proc is True.
    - Unbacked executable PAGE_EXECUTE_READWRITE VAD region (malfind) if inject_malfind is True.
    - Injected shellcode / NOP sleds / embedded PE markers.
    - Injected socket descriptors for netscan if inject_sockets is True.
    - SSDT syscall table with external hooked entry if inject_ssdt is True.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)

    buf = bytearray(256 * 1024)  # 256 KB synthetic memory space

    # 1. Write ELF64 header
    # e_ident: \x7fELF (64-bit, little-endian, version 1, SYSV)
    elf_ident = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    buf[0 : len(elf_ident)] = elf_ident
    # e_type (CORE = 4), e_machine (x86_64 = 62), e_version = 1
    struct.pack_into("<HHI", buf, 16, 4, 62, 1)

    # 2. Write Magic Marker for OpenWare Forensic Engine
    magic_marker = b"MALVIM_GUEST_RAM_V1\x00"
    buf[64 : 64 + len(magic_marker)] = magic_marker

    # 3. Active Process Table (simulated EPROCESS structures linked in active list)
    # Process descriptor format:
    # [PID: 4B, PPID: 4B, ImageFileName: 16B, ActiveListFlag: 1B, Reserved: 7B]
    active_procs = [
        (4, 0, b"System\x00"),
        (388, 4, b"smss.exe\x00"),
        (468, 388, b"csrss.exe\x00"),
        (536, 388, b"wininit.exe\x00"),
        (640, 536, b"services.exe\x00"),
        (652, 536, b"lsass.exe\x00"),
        (892, 640, b"svchost.exe\x00"),
        (2140, 640, b"explorer.exe\x00"),
        (3280, 2140, b"cmd.exe\x00"),
    ]

    proc_base = 0x1000
    for i, (pid, ppid, name) in enumerate(active_procs):
        offset = proc_base + (i * 32)
        name_padded = name.ljust(16, b"\x00")
        struct.pack_into("<II16sB7s", buf, offset, pid, ppid, name_padded, 1, b"\x00" * 7)

    # 4. Hidden DKOM Process (unlinked from active list: ActiveListFlag = 0)
    if inject_hidden_proc:
        hidden_offset = 0x2000
        hidden_pid = 4812
        hidden_ppid = 892
        hidden_name = b"unlinked_rat.exe\x00".ljust(16, b"\x00")
        struct.pack_into("<II16sB7s", buf, hidden_offset, hidden_pid, hidden_ppid, hidden_name, 0, b"\x00" * 7)

    # 5. Malfind Unbacked Executable VAD Region
    if inject_malfind:
        # VAD Descriptor: [PID: 4B, StartAddr: 8B, EndAddr: 8B, Protection: 4B, Tag: 4B]
        vad_offset = 0x4000
        # Vad Tag: VadS, Protection: 0x40 (PAGE_EXECUTE_READWRITE)
        struct.pack_into("<IQQ4s4s", buf, vad_offset, 4812, 0x7FF7A0000, 0x7FF7A8000, b"PAGE_EXECUTE_READWRITE"[:4], b"VadS")

        # Payload inside unbacked region:
        payload_offset = 0x5000
        # Shellcode sequence: NOP sled, XOR RAX, RAX, PUSH RBP, MOV RBP, RSP, INT3, CALL
        shellcode = bytearray([
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x48, 0x31, 0xC0,             # xor rax, rax
            0x48, 0x89, 0xC3,             # mov rbx, rax
            0x55,                         # push rbp
            0x48, 0x89, 0xE5,             # mov rbp, rsp
            0x48, 0x83, 0xEC, 0x20,       # sub rsp, 32
            0xCC,                         # int3
            0xE8, 0x00, 0x00, 0x00, 0x00, # call next instruction
            0x58,                         # pop rax
            0xC3,                         # ret
        ])

        # Add suspicious injected strings / embedded MZ header
        embedded_pe = (
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
            b"powershell.exe -ExecutionPolicy Bypass -NoProfile -enc aQBlAHgA "
            b"http://198.51.100.23:4444/beacon "
            b"vssadmin delete shadows /all /quiet "
        )
        shellcode.extend(embedded_pe)

        if entropy_surge:
            # Add high-entropy packed bytes to simulate unpacked ransomware / cryptor
            import os as _os
            random_bytes = _os.urandom(2048)
            shellcode.extend(random_bytes)

        buf[payload_offset : payload_offset + len(shellcode)] = shellcode

    # 6. Network Socket Entries (netscan)
    if inject_sockets:
        sock_offset = 0x8000
        # Socket Descriptor: [PID: 4B, Protocol: 4B, LocalIP: 16B, LocalPort: 2B, RemoteIP: 16B, RemotePort: 2B, State: 12B]
        sock_data = struct.pack(
            "<I4s16sH16sH12s",
            4812,
            b"TCP\x00",
            b"192.168.1.105\x00".ljust(16, b"\x00"),
            49821,
            b"198.51.100.23\x00".ljust(16, b"\x00"),
            4444,
            b"ESTABLISHED\x00".ljust(12, b"\x00"),
        )
        buf[sock_offset : sock_offset + len(sock_data)] = sock_data

    # 7. SSDT Hooks (hooked syscall table)
    if inject_ssdt:
        ssdt_offset = 0xA000
        # SSDT Entry: [TableIndex: 4B, SyscallName: 32B, OriginalAddr: 8B, HookedAddr: 8B, Module: 16B]
        hook_entry = struct.pack(
            "<I32sQQ16s",
            41,  # NtCreateUserProcess
            b"NtCreateUserProcess\x00".ljust(32, b"\x00"),
            0xFFFFF80004120000,
            0xFFFFF8007A820100,  # Hooked into unbacked/pool memory
            b"unbacked_pool\x00".ljust(16, b"\x00"),
        )
        buf[ssdt_offset : ssdt_offset + len(hook_entry)] = hook_entry

    with open(target_path, "wb") as f:
        f.write(buf)

    logger.info("Generated synthetic mock memory dump at %s (%d bytes)", target_path, len(buf))
    return target_path

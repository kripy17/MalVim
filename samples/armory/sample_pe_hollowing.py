#!/usr/bin/env python3
"""Safe Synthetic Malware Armory: PE Process Hollowing & Reflective Injection Emulation.

Role: Automated test payload for OpenWare PE Memory Un-Hollower ("Carve-to-EXE").
Behavior: Allocates RWX memory and maps an unaligned in-memory PE header sequence.
Safety: Benign memory allocation. Never executes foreign shellcode or alters host binaries.
"""

from __future__ import annotations

import mmap
import os
import struct
import sys
import time


def build_synthetic_memory_mapped_pe() -> bytes:
    """Construct a minimal valid PE in memory-mapped virtual alignment form."""
    # DOS Header
    dos_header = bytearray(0x40)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew = 0x80

    # DOS Stub (0x80 - 0x40 = 64 bytes)
    dos_stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21" + b"\x00" * 50

    # NT Signature
    nt_sig = b"PE\x00\x00"

    # File Header (20 bytes)
    # Machine = 0x8664 (x64), Sections = 2, SizeOfOptionalHeader = 0xF0, Characteristics = 0x22
    file_hdr = struct.pack("<HHIIIHH", 0x8664, 2, 0x66000000, 0, 0, 0xF0, 0x22)

    # Optional Header (PE32+ 0x20B, 240 bytes)
    opt_hdr = bytearray(0xF0)
    struct.pack_into("<H", opt_hdr, 0, 0x20B)  # Magic = PE32+
    struct.pack_into("<I", opt_hdr, 16, 0x1000)  # AddressOfEntryPoint = 0x1000
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)  # ImageBase = 0x140000000
    struct.pack_into("<I", opt_hdr, 32, 0x1000)  # SectionAlignment = 0x1000 (4KB)
    struct.pack_into("<I", opt_hdr, 36, 0x200)  # FileAlignment = 0x200 (512B)
    struct.pack_into("<I", opt_hdr, 56, 0x4000)  # SizeOfImage = 0x4000
    struct.pack_into("<I", opt_hdr, 60, 0x400)  # SizeOfHeaders = 0x400

    # Section Headers (40 bytes each)
    # Section 1: .text (VirtualAddress=0x1000, VirtualSize=0x800, RawSize=0, RawPointer=0 in memory dump)
    sec1 = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x800,  # VirtualSize
        0x1000,  # VirtualAddress
        0x0,  # SizeOfRawData (unmapped in raw memory dump)
        0x0,  # PointerToRawData
        0, 0, 0, 0,
        0x60000020,  # Characteristics: CODE | EXECUTE | READ
    )

    # Section 2: .data (VirtualAddress=0x2000, VirtualSize=0x600, RawSize=0, RawPointer=0)
    sec2 = struct.pack(
        "<8sIIIIIIHHI",
        b".data\x00\x00\x00",
        0x600,
        0x2000,
        0x0,
        0x0,
        0, 0, 0, 0,
        0xC0000040,  # Characteristics: DATA | READ | WRITE
    )

    # Assemble headers (up to 0x1000)
    headers = dos_header + dos_stub + nt_sig + file_hdr + opt_hdr + sec1 + sec2
    headers_padded = headers.ljust(0x1000, b"\x00")

    # In memory, .text is at offset 0x1000
    text_code = (b"\x90\x48\x31\xc0\xc3" * 50).ljust(0x1000, b"\xcc")

    # In memory, .data is at offset 0x2000
    data_content = b"AsyncRAT_Mutex_6B7A\x00Port=6606\x00Host=103.224.182.251\x00".ljust(0x1000, b"\x00")

    return bytes(headers_padded + text_code + data_content)


def allocate_and_hold_rwx_pe(hold_sec: float = 0.5) -> dict[str, Any]:
    """Allocate virtual memory buffer, map unaligned PE image, and hold in RAM."""
    pe_bytes = build_synthetic_memory_mapped_pe()
    print(f"[*] [Armory:PEHollowing] Synthesized {len(pe_bytes)} bytes of virtual-aligned PE payload.")

    # Cross-platform anonymous memory allocation
    mm = mmap.mmap(-1, len(pe_bytes), flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    mm.write(pe_bytes)
    mm.seek(0)

    print("[*] [Armory:PEHollowing] Mapped unaligned PE image into RWX memory region.")
    print(f"[*] [Armory:PEHollowing] PID {os.getpid()} holding mapped payload for {hold_sec}s...")

    if hold_sec > 0:
        time.sleep(hold_sec)

    return {
        "status": "allocated",
        "pid": os.getpid(),
        "size_bytes": len(pe_bytes),
        "pe_signature_offset": 0x80,
        "is_pe": pe_bytes[:2] == b"MZ" and pe_bytes[0x80:0x84] == b"PE\x00\x00",
    }


if __name__ == "__main__":
    t = float(sys.argv[1]) if len(sys.argv) > 1 else 0.5
    allocate_and_hold_rwx_pe(hold_sec=t)
    sys.exit(0)

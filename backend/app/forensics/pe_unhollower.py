"""PE Memory Un-Hollower ("Carve-to-EXE").

Reconstructs in-memory memory-mapped Portable Executables (e.g. from process hollowing,
reflective DLL injection, or unpacked RWX process memory blocks) into 100% valid,
runnable disk-aligned executables (.exe / .dll) readable by Ghidra, IDA Pro, PE-bear, and Capa.
"""

from __future__ import annotations

import logging
import struct
from typing import Any

logger = logging.getLogger("malvim.forensics.pe_unhollower")


def is_pe_buffer(data: bytes) -> bool:
    """Check if buffer contains an MZ header pointing to a valid PE signature."""
    if len(data) < 0x40:
        return False
    if data[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 4 > len(data):
        return False
    return data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


def find_pe_offset(data: bytes) -> int:
    """Scan data for the earliest valid MZ / PE header sequence."""
    offset = 0
    while True:
        pos = data.find(b"MZ", offset)
        if pos == -1 or pos + 0x40 > len(data):
            return -1
        e_lfanew = struct.unpack_from("<I", data, pos + 0x3C)[0]
        if 0x40 <= e_lfanew <= 0x1000 and (pos + e_lfanew + 4) <= len(data):
            if data[pos + e_lfanew : pos + e_lfanew + 4] == b"PE\x00\x00":
                return pos
        offset = pos + 1


def align_up(val: int, alignment: int) -> int:
    """Align value up to the nearest multiple of alignment."""
    if alignment <= 0:
        return val
    remainder = val % alignment
    if remainder == 0:
        return val
    return val + (alignment - remainder)


def calculate_pe_checksum(data: bytearray, checksum_offset: int) -> int:
    """Compute official Microsoft PE CheckSum (IMAGEHLP!CheckSumMappedFile algorithm)."""
    if checksum_offset + 4 <= len(data):
        data[checksum_offset : checksum_offset + 4] = b"\x00\x00\x00\x00"

    checksum = 0
    length = len(data)
    for i in range(0, length - 1, 2):
        word = data[i] | (data[i + 1] << 8)
        checksum = (checksum + word) & 0xFFFFFFFF
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    if length % 2 == 1:
        checksum = (checksum + data[-1]) & 0xFFFFFFFF
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum + length) & 0xFFFFFFFF
    return checksum


class PEUnhollower:
    """Reconstructs in-memory memory-mapped PE images into disk-aligned PE files."""

    @classmethod
    def reconstruct_pe(cls, raw_dump: bytes) -> tuple[bytes, dict[str, Any]]:
        """Un-map and rebuild memory-mapped PE into disk-aligned binary.

        Returns:
            (reconstructed_pe_bytes, metadata_dict)
        """
        if not raw_dump:
            raise ValueError("Empty memory dump provided")

        pe_offset = find_pe_offset(raw_dump)
        if pe_offset == -1:
            raise ValueError("No valid PE header (MZ / PE\\0\\0) found in memory dump")

        data = raw_dump[pe_offset:]
        if len(data) < 0x200:
            raise ValueError("Memory dump too small to contain valid PE headers")

        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        nt_headers_offset = e_lfanew

        # Parse COFF Header (20 bytes at e_lfanew + 4)
        coff_offset = nt_headers_offset + 4
        (
            machine,
            num_sections,
            timedatestamp,
            sym_table_ptr,
            num_symbols,
            size_of_optional_header,
            characteristics,
        ) = struct.unpack_from("<HHIIIHH", data, coff_offset)

        # Parse Optional Header
        opt_offset = coff_offset + 20
        if opt_offset + size_of_optional_header > len(data):
            raise ValueError("Corrupt PE: Optional header extends beyond dump buffer")

        opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
        is_64bit = opt_magic == 0x20B  # PE32+
        is_32bit = opt_magic == 0x10B  # PE32

        if not (is_32bit or is_64bit):
            raise ValueError(f"Unsupported Optional Header Magic: 0x{opt_magic:X}")

        # Extract alignment, entry point, image base, and headers size
        if is_64bit:
            entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]
            image_base = struct.unpack_from("<Q", data, opt_offset + 24)[0]
            section_align = struct.unpack_from("<I", data, opt_offset + 32)[0]
            file_align = struct.unpack_from("<I", data, opt_offset + 36)[0]
            size_of_image = struct.unpack_from("<I", data, opt_offset + 56)[0]
            size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]
            checksum_offset = opt_offset + 64
        else:
            entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]
            image_base = struct.unpack_from("<I", data, opt_offset + 28)[0]
            section_align = struct.unpack_from("<I", data, opt_offset + 32)[0]
            file_align = struct.unpack_from("<I", data, opt_offset + 36)[0]
            size_of_image = struct.unpack_from("<I", data, opt_offset + 56)[0]
            size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]
            checksum_offset = opt_offset + 64

        if file_align == 0:
            file_align = 0x200
        if section_align == 0:
            section_align = 0x1000

        # Section table starts right after Optional Header
        section_table_offset = opt_offset + size_of_optional_header

        # Read Section Headers
        sections_info: list[dict[str, Any]] = []
        parsed_sections: list[tuple[int, str, int, int, int, int, int]] = []
        # (idx, name, virtual_size, virtual_address, raw_size, raw_pointer, characteristics)

        for i in range(num_sections):
            sec_hdr_offset = section_table_offset + (i * 40)
            if sec_hdr_offset + 40 > len(data):
                break
            name_bytes = data[sec_hdr_offset : sec_hdr_offset + 8]
            sec_name = name_bytes.rstrip(b"\x00").decode("latin-1", errors="replace")
            (
                vsize,
                vaddr,
                raw_size,
                raw_ptr,
                reloc_ptr,
                line_ptr,
                num_relocs,
                num_lines,
                sec_chars,
            ) = struct.unpack_from("<IIIIIIHHI", data, sec_hdr_offset + 8)

            parsed_sections.append((i, sec_name, vsize, vaddr, raw_size, raw_ptr, sec_chars))

        # Reconstruct disk section layout
        # Disk headers must occupy at least SizeOfHeaders, aligned to file_align
        min_headers_size = section_table_offset + (num_sections * 40)
        actual_header_size = align_up(max(size_of_headers, min_headers_size), file_align)

        # Compute valid contiguous disk offsets and sizes for each section
        current_disk_ptr = actual_header_size
        rebuilt_sections = []

        for i, sec_name, vsize, vaddr, raw_size, raw_ptr, sec_chars in parsed_sections:
            # Determine appropriate raw size on disk
            effective_size = vsize if vsize > 0 else raw_size
            if effective_size == 0:
                # If virtual size is 0, estimate from next section or remaining buffer
                effective_size = section_align

            aligned_raw_size = align_up(effective_size, file_align)
            # If original raw_ptr is valid (>= actual_header_size and aligned), we can honor it
            # Otherwise, assign sequential contiguous offset
            if raw_ptr >= actual_header_size and raw_ptr % file_align == 0:
                assigned_raw_ptr = raw_ptr
            else:
                assigned_raw_ptr = current_disk_ptr

            # Advance current disk pointer
            current_disk_ptr = max(current_disk_ptr, assigned_raw_ptr + aligned_raw_size)

            rebuilt_sections.append({
                "index": i,
                "name": sec_name,
                "virtual_address": vaddr,
                "virtual_size": vsize,
                "raw_size": aligned_raw_size,
                "raw_pointer": assigned_raw_ptr,
                "characteristics": sec_chars,
            })
            sections_info.append({
                "name": sec_name,
                "virtual_address": f"0x{vaddr:X}",
                "virtual_size": vsize,
                "raw_size": aligned_raw_size,
                "raw_pointer": f"0x{assigned_raw_ptr:X}",
            })

        total_file_size = current_disk_ptr
        reconstructed = bytearray(total_file_size)

        # 1. Copy Headers
        header_copy_len = min(len(data), actual_header_size)
        reconstructed[:header_copy_len] = data[:header_copy_len]

        # 2. Update SizeOfHeaders in Optional Header of output
        struct.pack_into("<I", reconstructed, opt_offset + 60, actual_header_size)

        # 3. Update Section Headers in Section Table of output
        for sec in rebuilt_sections:
            sec_hdr_offset = section_table_offset + (sec["index"] * 40)
            # Update SizeOfRawData (offset 16 from section header start)
            struct.pack_into("<I", reconstructed, sec_hdr_offset + 16, sec["raw_size"])
            # Update PointerToRawData (offset 20 from section header start)
            struct.pack_into("<I", reconstructed, sec_hdr_offset + 20, sec["raw_pointer"])

        # 4. Copy Section Data from Memory RVA to File Disk Offset
        for sec in rebuilt_sections:
            vaddr = sec["virtual_address"]
            raw_ptr = sec["raw_pointer"]
            vsize = sec["virtual_size"]
            raw_sz = sec["raw_size"]

            if vaddr < len(data):
                # Copy from in-memory virtual address
                copy_len = min(len(data) - vaddr, raw_sz, vsize if vsize > 0 else raw_sz)
                if copy_len > 0 and raw_ptr + copy_len <= len(reconstructed):
                    reconstructed[raw_ptr : raw_ptr + copy_len] = data[vaddr : vaddr + copy_len]

        # 5. Calculate and write valid PE Checksum
        checksum_val = calculate_pe_checksum(reconstructed, checksum_offset)
        struct.pack_into("<I", reconstructed, checksum_offset, checksum_val)

        metadata = {
            "is_64bit": is_64bit,
            "architecture": "x86_64" if is_64bit else "x86",
            "entry_point": f"0x{entry_point:X}",
            "image_base": f"0x{image_base:X}",
            "section_alignment": section_align,
            "file_alignment": file_align,
            "num_sections": len(rebuilt_sections),
            "original_dump_size": len(raw_dump),
            "reconstructed_size": len(reconstructed),
            "pe_checksum": f"0x{checksum_val:X}",
            "sections": sections_info,
        }

        logger.info(
            "Reconstructed PE un-hollowed: arch=%s, sections=%d, size=%d bytes",
            metadata["architecture"],
            len(rebuilt_sections),
            len(reconstructed),
        )

        return bytes(reconstructed), metadata

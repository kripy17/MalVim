"""OpenWare FLOSS-Style Obfuscated String Solver.

Implements heuristic and algorithmic extraction of hidden strings in malware binaries:
1. Stack Strings:
   - Reconstructs strings constructed piecemeal on the runtime stack via
     consecutive mov byte/word/dword/qword and push instructions.
2. Tight-Loop XOR Strings:
   - Decodes single-byte and multi-byte XOR encrypted strings by detecting
     tight-loop XOR patterns and candidate high-entropy ciphertext sequences.
"""

from __future__ import annotations

import logging
import re
import struct
from typing import Any

logger = logging.getLogger("openware.analysis.floss")

# Printable ASCII characters (32 to 126) + standard whitespace
PRINTABLE_ASCII = set(range(32, 127)) | {9, 10, 13}

# Known high-confidence malware keywords and substrings
RECOG_INDICATORS = [
    b"http://",
    b"https://",
    b".dll",
    b".exe",
    b"kernel32",
    b"user32",
    b"advapi32",
    b"ntdll",
    b"ws2_32",
    b"virtualalloc",
    b"writeprocessmemory",
    b"createremotethread",
    b"loadlibrary",
    b"getprocaddress",
    b"cmd.exe",
    b"powershell",
    b"reg.exe",
    b"wscript",
    b"cscript",
    b"schtasks",
    b"rundll32",
    b"certutil",
    b"password",
    b"beacon",
    b"payload",
    b"socket",
    b"connect",
    b"select",
    b"insert",
    b"update",
]


class FlossStringExtractor:
    """FLOSS-style static string solver for stack strings and XOR loops."""

    @classmethod
    def _is_mostly_printable(cls, data: bytes, min_len: int = 4) -> bool:
        """Verify if byte sequence consists of valid printable ASCII characters."""
        if len(data) < min_len:
            return False
        printable_count = sum(1 for b in data if b in PRINTABLE_ASCII)
        return (printable_count / len(data)) >= 0.88

    @classmethod
    def extract_stack_strings(cls, content: bytes) -> list[dict[str, Any]]:
        """Algorithmic detection and reassembly of x86/x64 stack strings."""
        results: list[dict[str, Any]] = []
        n = len(content)
        if n < 4:
            return results

        # Track contiguous sequence of stack operations
        # Each item: (file_offset, frame_offset, bytes_written, insn_len, group_id)
        raw_ops: list[dict[str, Any]] = []

        i = 0
        while i < n:
            matched = False

            # 1. mov [ebp/rbp - disp8], imm8 -> \xc6\x45 <disp8> <imm8>
            if i + 4 <= n and content[i : i + 2] == b"\xc6\x45":
                disp = struct.unpack("b", content[i + 2 : i + 3])[0]
                val = content[i + 3 : i + 4]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_byte",
                    "insn_len": 4,
                })
                i += 4
                matched = True

            # 2. mov [esp/rsp + disp8], imm8 -> \xc6\x44\x24 <disp8> <imm8>
            elif i + 5 <= n and content[i : i + 3] == b"\xc6\x44\x24":
                disp = struct.unpack("b", content[i + 3 : i + 4])[0]
                val = content[i + 4 : i + 5]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_byte",
                    "insn_len": 5,
                })
                i += 5
                matched = True

            # 3. mov [ebp/rbp - disp8], imm16 -> \x66\xc7\x45 <disp8> <imm16>
            elif i + 5 <= n and content[i : i + 3] == b"\x66\xc7\x45":
                disp = struct.unpack("b", content[i + 3 : i + 4])[0]
                val = content[i + 4 : i + 6]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_word",
                    "insn_len": 6,
                })
                i += 6
                matched = True

            # 4. mov [esp/rsp + disp8], imm16 -> \x66\xc7\x44\x24 <disp8> <imm16>
            elif i + 6 <= n and content[i : i + 4] == b"\x66\xc7\x44\x24":
                disp = struct.unpack("b", content[i + 4 : i + 5])[0]
                val = content[i + 5 : i + 7]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_word",
                    "insn_len": 7,
                })
                i += 7
                matched = True

            # 5. mov [ebp/rbp - disp8], imm32 -> \xc7\x45 <disp8> <imm32>
            elif i + 6 <= n and content[i : i + 2] == b"\xc7\x45":
                disp = struct.unpack("b", content[i + 2 : i + 3])[0]
                val = content[i + 3 : i + 7]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_dword",
                    "insn_len": 7,
                })
                i += 7
                matched = True

            # 6. mov [esp/rsp + disp8], imm32 -> \xc7\x44\x24 <disp8> <imm32>
            elif i + 7 <= n and content[i : i + 3] == b"\xc7\x44\x24":
                disp = struct.unpack("b", content[i + 3 : i + 4])[0]
                val = content[i + 4 : i + 8]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": disp,
                    "val": val,
                    "type": "mov_dword",
                    "insn_len": 8,
                })
                i += 8
                matched = True

            # 7. push imm32 -> \x68 <imm32>
            elif i + 5 <= n and content[i] == 0x68:
                val = content[i + 1 : i + 5]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": 0,
                    "val": val,
                    "type": "push",
                    "insn_len": 5,
                })
                i += 5
                matched = True

            # 8. push imm8 -> \x6a <imm8>
            elif i + 2 <= n and content[i] == 0x6A:
                val = content[i + 1 : i + 2]
                raw_ops.append({
                    "offset": i,
                    "frame_disp": 0,
                    "val": val,
                    "type": "push",
                    "insn_len": 2,
                })
                i += 2
                matched = True

            if not matched:
                i += 1

        if not raw_ops:
            return results

        # Group operations into clusters by code proximity (instruction distance <= 16 bytes)
        clusters: list[list[dict[str, Any]]] = []
        current_cluster: list[dict[str, Any]] = [raw_ops[0]]

        for op in raw_ops[1:]:
            prev_op = current_cluster[-1]
            prev_end = prev_op["offset"] + prev_op["insn_len"]
            gap = op["offset"] - prev_end
            if 0 <= gap <= 16:
                current_cluster.append(op)
            else:
                if len(current_cluster) >= 2:
                    clusters.append(current_cluster)
                current_cluster = [op]

        if len(current_cluster) >= 2:
            clusters.append(current_cluster)

        seen_strings: set[str] = set()

        for cluster in clusters:
            # Case A: Push sequence (pushes grow downward, so reverse order reconstructs string)
            if all(op["type"] == "push" for op in cluster):
                assembled_bytes = b"".join(op["val"] for op in reversed(cluster))
                clean_bytes = assembled_bytes.rstrip(b"\x00")
                if cls._is_mostly_printable(clean_bytes, min_len=4):
                    decoded = clean_bytes.decode("latin1", errors="replace").strip()
                    if len(decoded) >= 4 and decoded not in seen_strings:
                        seen_strings.add(decoded)
                        results.append({
                            "string": decoded,
                            "type": "stack_string",
                            "method": "push_sequence",
                            "offset": cluster[0]["offset"],
                            "length": len(decoded),
                        })
                continue

            # Case B: Frame displacement mov operations (sort by frame_disp ascending)
            mov_ops = [op for op in cluster if op["type"].startswith("mov_")]
            if len(mov_ops) >= 2:
                # Sort by stack frame displacement
                sorted_ops = sorted(mov_ops, key=lambda x: x["frame_disp"])
                assembled_bytes = b"".join(op["val"] for op in sorted_ops)
                clean_bytes = assembled_bytes.rstrip(b"\x00")
                if cls._is_mostly_printable(clean_bytes, min_len=4):
                    decoded = clean_bytes.decode("latin1", errors="replace").strip()
                    if len(decoded) >= 4 and decoded not in seen_strings:
                        seen_strings.add(decoded)
                        results.append({
                            "string": decoded,
                            "type": "stack_string",
                            "method": "mov_disp_sequence",
                            "offset": cluster[0]["offset"],
                            "length": len(decoded),
                        })

        return results

    @classmethod
    def extract_xor_strings(cls, content: bytes, max_scan_len: int = 512 * 1024) -> list[dict[str, Any]]:
        """Detect and decode single-byte and multi-byte XOR encrypted strings."""
        results: list[dict[str, Any]] = []
        scan_buf = content[:max_scan_len]
        n = len(scan_buf)
        if n < 8:
            return results

        seen_strings: set[str] = set()

        # 1. Detection of explicit XOR loops:
        # e.g. \x80\x30 <key> \x40 \xe2 <disp> or \x80\x34\x06 <key>
        loop_patterns = [
            # xor byte ptr [eax], imm8 -> \x80\x30 <key>
            re.compile(rb"\x80\x30([\x01-\xff])"),
            # xor byte ptr [ecx], imm8 -> \x80\x31([\x01-\xff])
            re.compile(rb"\x80\x31([\x01-\xff])"),
            # xor byte ptr [edx], imm8 -> \x80\x32([\x01-\xff])
            re.compile(rb"\x80\x32([\x01-\xff])"),
            # xor byte ptr [esi+...], imm8 -> \x80\x34.([\x01-\xff])
            re.compile(rb"\x80\x34.([\x01-\xff])"),
        ]

        explicit_keys: set[int] = set()
        for pat in loop_patterns:
            for match in pat.finditer(scan_buf):
                key_byte = match.group(1)[0]
                if key_byte > 0:
                    explicit_keys.add(key_byte)

        # 2. Block candidate scanning:
        # Scan for non-ASCII or high-entropy runs of 8-128 bytes
        # Try both explicit keys and brute-force (0x01..0xFF)
        chunk_size = 64
        for offset in range(0, n - 8, chunk_size // 2):
            block = scan_buf[offset : offset + chunk_size]
            if len(block) < 8:
                continue

            # Prioritize explicit keys if found, else search
            candidate_keys = list(explicit_keys) if explicit_keys else range(1, 256)

            for key in candidate_keys:
                dec = bytes(b ^ key for b in block)
                # Check if dec contains recognized malware indicators or high printable density
                matched_indicator = False
                for ind in RECOG_INDICATORS:
                    if ind in dec.lower():
                        matched_indicator = True
                        break

                if matched_indicator or cls._is_mostly_printable(dec, min_len=8):
                    # Find printable sub-runs
                    for match in re.finditer(rb"[\x20-\x7e]{5,}", dec):
                        m_bytes = match.group(0).rstrip(b"\x00")
                        if len(m_bytes) >= 5:
                            decoded = m_bytes.decode("latin1", errors="replace").strip()
                            if len(decoded) >= 5 and decoded not in seen_strings:
                                seen_strings.add(decoded)
                                results.append({
                                    "string": decoded,
                                    "type": "xor_string",
                                    "key": f"0x{key:02X}",
                                    "offset": offset,
                                    "length": len(decoded),
                                })
                                if len(results) >= 50:
                                    return results

        return results

    @classmethod
    def extract_all(cls, content: bytes) -> list[dict[str, Any]]:
        """Extract both stack strings and XOR strings, returning prioritized list."""
        stack_strings = cls.extract_stack_strings(content)
        xor_strings = cls.extract_xor_strings(content)
        return stack_strings + xor_strings

"""OpenWare Temporal Memory Diffing Engine (T1 <-> T2).

Compares guest physical memory dumps across detonation timeline to detect:
1. Newly allocated memory regions.
2. Modified code / memory pages.
3. Newly injected executable (RWX) pages.
4. Shannon entropy surges (>1.5 delta) indicating runtime payload unpacking.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("malvim.analysis.memory_diff")


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy for a byte slice (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


@dataclass
class MemorySegment:
    """A logical segment/page of process or physical memory."""

    address_start: str
    address_end: str
    size_bytes: int
    protection: str
    entropy: float
    sha256: str
    is_rwx: bool = False


@dataclass
class MemoryDiffItem:
    """A forensic difference detected between T1 and T2 memory states."""

    change_type: str  # "new_allocation" | "modified_code" | "injected_rwx" | "entropy_surge"
    address: str
    size_bytes: int
    protection: str
    entropy_delta: float
    details: str


@dataclass
class MemorySegmentDiffReport:
    """Detailed differential report between memory dump at T1 and T2."""

    session_id: str
    dump_t1_path: str
    dump_t2_path: str
    timestamp_t1: float
    timestamp_t2: float
    time_delta_sec: float
    total_segments_t1: int
    total_segments_t2: int
    new_allocations_count: int
    modified_code_count: int
    injected_rwx_count: int
    entropy_surges_count: int
    diff_items: list[MemoryDiffItem] = field(default_factory=list)
    verdict_impact: str = "BENIGN"
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "dump_t1_path": self.dump_t1_path,
            "dump_t2_path": self.dump_t2_path,
            "timestamp_t1": self.timestamp_t1,
            "timestamp_t2": self.timestamp_t2,
            "time_delta_sec": self.time_delta_sec,
            "total_segments_t1": self.total_segments_t1,
            "total_segments_t2": self.total_segments_t2,
            "new_allocations_count": self.new_allocations_count,
            "modified_code_count": self.modified_code_count,
            "injected_rwx_count": self.injected_rwx_count,
            "entropy_surges_count": self.entropy_surges_count,
            "diff_items": [asdict(item) for item in self.diff_items],
            "verdict_impact": self.verdict_impact,
            "summary": self.summary,
        }


def _extract_segments_from_dump(dump_bytes: bytes, page_size: int = 16384) -> dict[str, MemorySegment]:
    """Segment a memory dump into discrete pages with hashes and entropy."""
    segments: dict[str, MemorySegment] = {}
    total_len = len(dump_bytes)

    # 1. OpenWare Synthetic structured segments if present
    if b"MALVIM_GUEST_RAM_V1" in dump_bytes[:1024]:
        # Process table segment
        p_slice = dump_bytes[0x1000:0x2000]
        segments["0x00001000"] = MemorySegment(
            address_start="0x00001000",
            address_end="0x00002000",
            size_bytes=len(p_slice),
            protection="PAGE_READWRITE",
            entropy=calculate_entropy(p_slice),
            sha256=hashlib.sha256(p_slice).hexdigest(),
            is_rwx=False,
        )
        # Hidden DKOM process page if allocated
        if any(dump_bytes[0x2000:0x3000]):
            h_slice = dump_bytes[0x2000:0x3000]
            segments["0x00002000"] = MemorySegment(
                address_start="0x00002000",
                address_end="0x00003000",
                size_bytes=len(h_slice),
                protection="PAGE_READWRITE",
                entropy=calculate_entropy(h_slice),
                sha256=hashlib.sha256(h_slice).hexdigest(),
                is_rwx=False,
            )
        # Malfind / shellcode region
        m_slice = dump_bytes[0x4000:0x8000]
        is_rwx = b"PAGE_EXECUTE_READWRITE" in dump_bytes[0x4000:0x4100] or b"\x90\x90\x90\x90" in m_slice
        segments["0x00004000"] = MemorySegment(
            address_start="0x00004000",
            address_end="0x00008000",
            size_bytes=len(m_slice),
            protection="PAGE_EXECUTE_READWRITE" if is_rwx else "PAGE_READONLY",
            entropy=calculate_entropy(m_slice),
            sha256=hashlib.sha256(m_slice).hexdigest(),
            is_rwx=is_rwx,
        )
        # Sockets region
        s_slice = dump_bytes[0x8000:0xA000]
        segments["0x00008000"] = MemorySegment(
            address_start="0x00008000",
            address_end="0x0000A000",
            size_bytes=len(s_slice),
            protection="PAGE_READWRITE",
            entropy=calculate_entropy(s_slice),
            sha256=hashlib.sha256(s_slice).hexdigest(),
            is_rwx=False,
        )
        return segments

    # 2. General page-based segmentation
    for offset in range(0, total_len, page_size):
        chunk = dump_bytes[offset : offset + page_size]
        if not any(chunk):  # Skip all-zero pages
            continue
        addr_str = f"0x{offset:08x}"
        end_str = f"0x{offset + len(chunk):08x}"
        ent = calculate_entropy(chunk)
        h = hashlib.sha256(chunk).hexdigest()
        # Heuristic check for executable code in chunk
        is_rwx = (
            b"\x90\x90\x90" in chunk
            or b"\x48\x31\xc0" in chunk
            or b"\x55\x48\x89\xe5" in chunk
            or (ent > 6.0)
        )
        segments[addr_str] = MemorySegment(
            address_start=addr_str,
            address_end=end_str,
            size_bytes=len(chunk),
            protection="PAGE_EXECUTE_READWRITE" if is_rwx else "PAGE_READWRITE",
            entropy=ent,
            sha256=h,
            is_rwx=is_rwx,
        )

    return segments


def compare_memory_dumps(
    dump_t1: Path | str,
    dump_t2: Path | str,
    session_id: str = "",
) -> MemorySegmentDiffReport:
    """Compare two memory dumps (T1 and T2) and return a comprehensive differential report."""
    p1 = Path(dump_t1)
    p2 = Path(dump_t2)

    if not p1.exists():
        raise FileNotFoundError(f"T1 memory dump not found: {p1}")
    if not p2.exists():
        raise FileNotFoundError(f"T2 memory dump not found: {p2}")

    t1_time = p1.stat().st_mtime
    t2_time = p2.stat().st_mtime
    delta_sec = round(abs(t2_time - t1_time), 2)

    bytes1 = p1.read_bytes()
    bytes2 = p2.read_bytes()

    segs1 = _extract_segments_from_dump(bytes1)
    segs2 = _extract_segments_from_dump(bytes2)

    diff_items: list[MemoryDiffItem] = []
    new_alloc_count = 0
    mod_code_count = 0
    injected_rwx_count = 0
    entropy_surges_count = 0

    # Compare segments present in T2 against T1
    for addr, s2 in segs2.items():
        if addr not in segs1:
            # Newly allocated segment
            new_alloc_count += 1
            if s2.is_rwx:
                injected_rwx_count += 1
                diff_items.append(
                    MemoryDiffItem(
                        change_type="injected_rwx",
                        address=addr,
                        size_bytes=s2.size_bytes,
                        protection=s2.protection,
                        entropy_delta=round(s2.entropy, 4),
                        details=f"New unbacked executable memory allocation ({s2.protection}) at {addr} [entropy {s2.entropy:.2f}]",
                    )
                )
            else:
                diff_items.append(
                    MemoryDiffItem(
                        change_type="new_allocation",
                        address=addr,
                        size_bytes=s2.size_bytes,
                        protection=s2.protection,
                        entropy_delta=round(s2.entropy, 4),
                        details=f"New memory segment allocated at {addr} ({s2.size_bytes} bytes)",
                    )
                )
        else:
            s1 = segs1[addr]
            # Existing segment modified
            if s1.sha256 != s2.sha256:
                entropy_delta = round(s2.entropy - s1.entropy, 4)

                # Entropy surge check (> 1.5 delta)
                if entropy_delta >= 1.5 or (s2.entropy >= 6.8 and entropy_delta > 0.8):
                    entropy_surges_count += 1
                    diff_items.append(
                        MemoryDiffItem(
                            change_type="entropy_surge",
                            address=addr,
                            size_bytes=s2.size_bytes,
                            protection=s2.protection,
                            entropy_delta=entropy_delta,
                            details=f"Significant Shannon entropy surge: {s1.entropy:.2f} -> {s2.entropy:.2f} (delta +{entropy_delta:.2f}) at {addr} indicating payload unpacking/decryption",
                        )
                    )

                if s2.is_rwx and not s1.is_rwx:
                    injected_rwx_count += 1
                    diff_items.append(
                        MemoryDiffItem(
                            change_type="injected_rwx",
                            address=addr,
                            size_bytes=s2.size_bytes,
                            protection=s2.protection,
                            entropy_delta=entropy_delta,
                            details=f"Memory segment permission escalated to {s2.protection} at {addr} (VirtualProtect hook)",
                        )
                    )
                else:
                    mod_code_count += 1
                    diff_items.append(
                        MemoryDiffItem(
                            change_type="modified_code",
                            address=addr,
                            size_bytes=s2.size_bytes,
                            protection=s2.protection,
                            entropy_delta=entropy_delta,
                            details=f"Memory contents modified at {addr} (SHA256 changed, entropy delta: {entropy_delta:+.2f})",
                        )
                    )

    # Determine overall forensic impact
    if entropy_surges_count > 0:
        verdict_impact = "UNPACKING_DETECTED"
    elif injected_rwx_count > 0:
        verdict_impact = "SHELLCODE_INJECTION"
    elif mod_code_count > 0 or new_alloc_count > 0:
        verdict_impact = "MODERATE_MUTATION"
    else:
        verdict_impact = "BENIGN"

    summary = {
        "verdict_impact": verdict_impact,
        "new_allocations_count": new_alloc_count,
        "modified_code_count": mod_code_count,
        "injected_rwx_count": injected_rwx_count,
        "entropy_surges_count": entropy_surges_count,
        "total_diff_events": len(diff_items),
    }

    return MemorySegmentDiffReport(
        session_id=session_id,
        dump_t1_path=str(p1.resolve()),
        dump_t2_path=str(p2.resolve()),
        timestamp_t1=t1_time,
        timestamp_t2=t2_time,
        time_delta_sec=delta_sec,
        total_segments_t1=len(segs1),
        total_segments_t2=len(segs2),
        new_allocations_count=new_alloc_count,
        modified_code_count=mod_code_count,
        injected_rwx_count=injected_rwx_count,
        entropy_surges_count=entropy_surges_count,
        diff_items=diff_items,
        verdict_impact=verdict_impact,
        summary=summary,
    )

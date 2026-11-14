"""Clean-room pure-Python Compound File Binary Format (CFBF / OLE2) parser.

Enables reading OLE streams from Microsoft Office 97-2003 documents (.doc, .xls, .ppt),
Outlook items (.msg), and VBA project storage without external dependencies.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC


@dataclass
class OLEDirEntry:
    """A directory entry in an OLE Compound File."""

    index: int
    name: str
    entry_type: int  # 0: empty, 1: storage (dir), 2: stream (file), 5: root
    clsid: bytes
    start_sector: int
    size: int
    child_id: int
    left_id: int
    right_id: int


class OLECompoundFile:
    """Pure-Python parser for OLE Compound File Binary Format (MS-CFB)."""

    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != OLE_MAGIC:
            raise ValueError("Not a valid OLE / CFBF compound file")

        self.data = data
        self.sector_shift = struct.unpack_from("<H", data, 30)[0]
        self.mini_sector_shift = struct.unpack_from("<H", data, 32)[0]
        self.sector_size = 1 << self.sector_shift
        self.mini_sector_size = 1 << self.mini_sector_shift

        self.num_fat_sectors = struct.unpack_from("<I", data, 44)[0]
        self.first_dir_sector = struct.unpack_from("<I", data, 48)[0]
        self.mini_stream_cutoff = struct.unpack_from("<I", data, 56)[0]
        self.first_mini_fat_sector = struct.unpack_from("<I", data, 60)[0]
        self.num_mini_fat_sectors = struct.unpack_from("<I", data, 64)[0]
        self.first_difat_sector = struct.unpack_from("<I", data, 68)[0]
        self.num_difat_sectors = struct.unpack_from("<I", data, 72)[0]

        self.fat: list[int] = []
        self.mini_fat: list[int] = []
        self.dir_entries: list[OLEDirEntry] = []
        self.mini_stream_data: bytes = b""

        self._read_fat()
        self._read_mini_fat()
        self._read_directory()
        self._init_mini_stream()

    def _get_sector_offset(self, sector_index: int) -> int:
        """Offset in self.data of a given sector index."""
        return (sector_index + 1) * self.sector_size

    def _read_fat(self) -> None:
        """Read the full FAT table via DIFAT."""
        difat_sectors: list[int] = []
        # First 109 entries are in the header at offset 76
        for i in range(min(109, 109)):
            val = struct.unpack_from("<I", self.data, 76 + i * 4)[0]
            if val < ENDOFCHAIN and val < len(self.data) // self.sector_size:
                difat_sectors.append(val)

        # Additional DIFAT sectors if any
        current_difat = self.first_difat_sector
        while current_difat < ENDOFCHAIN and len(difat_sectors) < self.num_fat_sectors:
            offset = self._get_sector_offset(current_difat)
            if offset + self.sector_size > len(self.data):
                break
            sec_data = self.data[offset : offset + self.sector_size]
            entries_per_sec = (self.sector_size // 4) - 1
            for j in range(entries_per_sec):
                fat_sec = struct.unpack_from("<I", sec_data, j * 4)[0]
                if fat_sec < ENDOFCHAIN:
                    difat_sectors.append(fat_sec)
            current_difat = struct.unpack_from("<I", sec_data, entries_per_sec * 4)[0]

        # Read FAT sectors
        entries_per_sector = self.sector_size // 4
        for fat_sec in difat_sectors[: self.num_fat_sectors]:
            offset = self._get_sector_offset(fat_sec)
            if offset + self.sector_size > len(self.data):
                break
            sec_data = self.data[offset : offset + self.sector_size]
            for k in range(entries_per_sector):
                entry = struct.unpack_from("<I", sec_data, k * 4)[0]
                self.fat.append(entry)

    def _read_chain(self, start_sector: int, fat: list[int]) -> list[int]:
        """Traverse a sector chain using FAT."""
        chain: list[int] = []
        cur = start_sector
        visited: set[int] = set()
        while cur < ENDOFCHAIN and cur not in visited:
            if cur >= len(fat):
                break
            visited.add(cur)
            chain.append(cur)
            cur = fat[cur]
        return chain

    def _read_mini_fat(self) -> None:
        """Read Mini FAT table using main FAT chain."""
        if self.first_mini_fat_sector >= ENDOFCHAIN:
            return
        chain = self._read_chain(self.first_mini_fat_sector, self.fat)
        entries_per_sector = self.sector_size // 4
        for sec in chain[: self.num_mini_fat_sectors]:
            offset = self._get_sector_offset(sec)
            if offset + self.sector_size > len(self.data):
                break
            sec_data = self.data[offset : offset + self.sector_size]
            for k in range(entries_per_sector):
                self.mini_fat.append(struct.unpack_from("<I", sec_data, k * 4)[0])

    def _read_directory(self) -> None:
        """Read directory entries from directory sector chain."""
        if self.first_dir_sector >= ENDOFCHAIN:
            return
        chain = self._read_chain(self.first_dir_sector, self.fat)
        dir_data = bytearray()
        for sec in chain:
            offset = self._get_sector_offset(sec)
            if offset + self.sector_size <= len(self.data):
                dir_data.extend(self.data[offset : offset + self.sector_size])

        num_entries = len(dir_data) // 128
        for i in range(num_entries):
            entry_bytes = dir_data[i * 128 : (i + 1) * 128]
            name_len = struct.unpack_from("<H", entry_bytes, 64)[0]
            if name_len > 2 and name_len <= 64:
                # name_len is bytes including null terminator in UTF-16LE
                raw_name = entry_bytes[: name_len - 2].decode("utf-16le", errors="replace")
            else:
                raw_name = ""

            entry_type = entry_bytes[66]
            left_id = struct.unpack_from("<I", entry_bytes, 68)[0]
            right_id = struct.unpack_from("<I", entry_bytes, 72)[0]
            child_id = struct.unpack_from("<I", entry_bytes, 76)[0]
            clsid = entry_bytes[80:96]
            start_sector = struct.unpack_from("<I", entry_bytes, 116)[0]
            size = struct.unpack_from("<Q", entry_bytes, 120)[0]

            self.dir_entries.append(
                OLEDirEntry(
                    index=i,
                    name=raw_name,
                    entry_type=entry_type,
                    clsid=clsid,
                    start_sector=start_sector,
                    size=size,
                    child_id=child_id,
                    left_id=left_id,
                    right_id=right_id,
                )
            )

    def _init_mini_stream(self) -> None:
        """Extract the root entry's stream data (which holds mini stream sectors)."""
        if not self.dir_entries:
            return
        root = self.dir_entries[0]
        if root.entry_type == 5 and root.size > 0:
            chain = self._read_chain(root.start_sector, self.fat)
            buf = bytearray()
            for sec in chain:
                offset = self._get_sector_offset(sec)
                if offset + self.sector_size <= len(self.data):
                    buf.extend(self.data[offset : offset + self.sector_size])
            self.mini_stream_data = bytes(buf[: root.size])

    def list_streams(self) -> list[str]:
        """List names of all stream entries in the compound file."""
        return [e.name for e in self.dir_entries if e.entry_type == 2 and e.name]

    def read_stream(self, name: str) -> bytes:
        """Read data for a stream with the specified entry name."""
        for entry in self.dir_entries:
            if entry.name == name and entry.entry_type == 2:
                return self.read_entry(entry)
        raise KeyError(f"Stream {name!r} not found in OLE compound file")

    def read_entry(self, entry: OLEDirEntry) -> bytes:
        """Read raw bytes of a directory entry."""
        if entry.entry_type != 2 and entry.entry_type != 5:
            return b""
        size = entry.size
        if size == 0:
            return b""

        # Mini stream check
        if size < self.mini_stream_cutoff and self.mini_stream_data and self.mini_fat:
            chain = self._read_chain(entry.start_sector, self.mini_fat)
            buf = bytearray()
            for msec in chain:
                m_offset = msec * self.mini_sector_size
                if m_offset + self.mini_sector_size <= len(self.mini_stream_data):
                    buf.extend(self.mini_stream_data[m_offset : m_offset + self.mini_sector_size])
            return bytes(buf[:size])

        # Regular stream check
        chain = self._read_chain(entry.start_sector, self.fat)
        buf = bytearray()
        for sec in chain:
            offset = self._get_sector_offset(sec)
            if offset + self.sector_size <= len(self.data):
                buf.extend(self.data[offset : offset + self.sector_size])
        return bytes(buf[:size])

    def find_streams_by_pattern(self, pattern: str) -> list[tuple[str, bytes]]:
        """Find streams whose names match or contain a pattern."""
        results = []
        for entry in self.dir_entries:
            if entry.entry_type == 2 and pattern.lower() in entry.name.lower():
                try:
                    data = self.read_entry(entry)
                    results.append((entry.name, data))
                except Exception:
                    pass
        return results

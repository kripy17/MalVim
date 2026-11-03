"""Cobalt Strike Beacon & RAT Configuration Parser.

Implements the Didier Stevens (1768) pattern parser to extract configuration blocks
from Cobalt Strike beacons and related RATs in memory dumps, PE sections, and dropped binaries.
Supports standard XOR encoding schemes (0x2E for v3, 0x69 for v4).
"""

from __future__ import annotations

import logging
import struct
from typing import Any

logger = logging.getLogger("malvim.analysis.rat_decoders")

# Standard Cobalt Strike Beacon Configuration Settings
COBALT_STRIKE_SETTINGS = {
    1: ("beacon_type", "short"),
    2: ("port", "short"),
    3: ("sleep_time_ms", "int"),
    4: ("max_get_size", "int"),
    5: ("jitter_percent", "short"),
    6: ("max_dns_size", "short"),
    7: ("public_key", "bytes"),
    8: ("c2_server", "string"),
    9: ("user_agent", "string"),
    10: ("http_post_uri", "string"),
    11: ("http_get_uri", "string"),
    12: ("c2_host_header", "string"),
    13: ("spawnto", "string"),
    14: ("spawn_to_x86", "string"),
    15: ("post_ex_spawnto", "string"),
    26: ("http_get_verb", "string"),
    27: ("http_post_verb", "string"),
    28: ("http_sub_verb", "string"),
    29: ("spawn_to_x64", "string"),
    37: ("watermark", "int"),
    38: ("cleanup_flag", "short"),
    39: ("cfg_caution", "short"),
    40: ("kill_date", "int"),
    54: ("c2_profile_proto", "short"),
}


class CobaltStrikeBeaconParser:
    """Didier Stevens 1768-style Cobalt Strike Beacon parser."""

    SUPPORTED_XOR_KEYS = (0x2E, 0x69)

    @classmethod
    def scan_and_parse(cls, data: bytes) -> dict[str, Any] | None:
        """Scan data for Cobalt Strike beacon configuration block and parse settings."""
        if len(data) < 256:
            return None

        # Search with standard keys 0x2E and 0x69
        for xor_key in cls.SUPPORTED_XOR_KEYS:
            pos = cls._find_config_offset(data, xor_key)
            if pos is not None:
                config = cls._parse_at_offset(data, pos, xor_key)
                if config and ("c2_server" in config or "port" in config or "watermark" in config):
                    return config

        # Fallback: scan for any single-byte XOR key if signature patterns appear
        return None

    @classmethod
    def _find_config_offset(cls, data: bytes, xor_key: int) -> int | None:
        """Scan for beacon setting index 1 (beacon_type) sequence: big-endian [0, 1, 0, 1] or [0, 1, 0, 2]."""
        seq1 = bytes([0 ^ xor_key, 1 ^ xor_key, 0 ^ xor_key, 1 ^ xor_key])
        seq2 = bytes([0 ^ xor_key, 1 ^ xor_key, 0 ^ xor_key, 2 ^ xor_key])
        pos = data.find(seq1)
        if pos != -1:
            return pos
        pos = data.find(seq2)
        if pos != -1:
            return pos
        return None

    @classmethod
    def _parse_at_offset(cls, data: bytes, offset: int, xor_key: int, block_size: int = 4096) -> dict[str, Any] | None:
        """Extract block, decrypt with XOR key, and unpack TLV settings."""
        end_offset = min(len(data), offset + block_size)
        raw_block = data[offset:end_offset]
        decrypted = bytes([b ^ xor_key for b in raw_block])

        settings: dict[str, Any] = {}
        idx = 0
        while idx + 6 <= len(decrypted):
            setting_type, val_type, val_len = struct.unpack_from(">HHH", decrypted, idx)
            idx += 6

            if setting_type == 0 or idx + val_len > len(decrypted):
                break

            val_bytes = decrypted[idx : idx + val_len]
            idx += val_len

            if setting_type in COBALT_STRIKE_SETTINGS:
                name, kind = COBALT_STRIKE_SETTINGS[setting_type]
                if kind == "string":
                    # Null-terminated string decoded as latin1/utf-8
                    str_val = val_bytes.split(b"\x00", 1)[0].decode("latin1", "ignore").strip()
                    if str_val:
                        settings[name] = str_val
                elif kind == "short" and len(val_bytes) >= 2:
                    settings[name] = struct.unpack(">H", val_bytes[:2])[0]
                elif kind == "int" and len(val_bytes) >= 4:
                    settings[name] = struct.unpack(">I", val_bytes[:4])[0]
                elif kind == "bytes":
                    settings[name] = val_bytes.hex()

        if not settings:
            return None

        # Normalize and structure result
        c2_server = settings.get("c2_server", "")
        port = settings.get("port", 443)
        c2_servers = [s.strip() for s in c2_server.split(",") if s.strip()] if c2_server else []

        c2_endpoint = f"{c2_server}:{port}" if c2_server and ":" not in c2_server else c2_server

        return {
            "family": "CobaltStrike",
            "version": "v3" if xor_key == 0x2E else "v4",
            "xor_mask": f"0x{xor_key:02X}",
            "c2_server": c2_server,
            "c2_servers": c2_servers,
            "c2_endpoint": c2_endpoint,
            "port": port,
            "sleep_time_ms": settings.get("sleep_time_ms", 60000),
            "jitter_percent": settings.get("jitter_percent", 0),
            "watermark": settings.get("watermark", 0),
            "public_key": settings.get("public_key", ""),
            "user_agent": settings.get("user_agent", ""),
            "http_post_uri": settings.get("http_post_uri", ""),
            "http_get_uri": settings.get("http_get_uri", ""),
            "spawn_to_x86": settings.get("spawn_to_x86", ""),
            "spawn_to_x64": settings.get("spawn_to_x64", ""),
            "all_settings": settings,
        }


def parse_cobalt_strike_beacon(data: bytes) -> dict[str, Any] | None:
    """Convenience helper to extract Cobalt Strike Beacon configuration from raw bytes."""
    return CobaltStrikeBeaconParser.scan_and_parse(data)

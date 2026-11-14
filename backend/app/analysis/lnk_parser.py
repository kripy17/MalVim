"""MalVim MS-SHLLINK Windows Shortcut (.LNK) Forensic Parser.

Pure-Python binary parser for the MS-SHLLINK file format:
- Extracts target path, arguments, working directory, icon location, and show commands
- Parses ExtraData blocks for Tracker NetBIOS machine names and Droid GUIDs
- Detects obfuscated LOLBin execution (PowerShell, mshta, cmd.exe, rundll32, cscript)
- Identifies whitespace padding tricks, hidden window execution, and icon spoofing
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.analysis.lnk_parser")

LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
TRACKER_BLOCK_SIG = 0xA0000003
ENV_VAR_BLOCK_SIG = 0xA0000001

SUSPICIOUS_TARGET_KEYWORDS = [
    "powershell",
    "pwsh",
    "cmd.exe",
    "mshta",
    "rundll32",
    "cscript",
    "wscript",
    "certutil",
    "bitsadmin",
    "curl",
    "wget",
    "regsvr32",
    "reg.exe",
    "schtasks",
    "wmic",
    "bash.exe",
    "conhost",
]

SHOW_COMMAND_MAP = {
    1: "SW_SHOWNORMAL (Normal)",
    3: "SW_SHOWMAXIMIZED (Maximized)",
    7: "SW_SHOWMINNOACTIVE (Minimized / Hidden)",
}


@dataclass
class LnkAnalysisResult:
    """Forensic findings extracted from an MS-SHLLINK shortcut."""

    target_path: str
    command_line_args: str
    working_dir: str
    icon_location: str
    icon_index: int
    show_command: str
    machine_id: str
    droid_volume_id: str
    droid_file_id: str
    is_suspicious: bool
    suspicious_indicators: list[str] = field(default_factory=list)
    threat_tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_string_data(data: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    """Read CountCharacters length-prefixed string from data at offset."""
    if offset + 2 > len(data):
        return "", offset
    count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if count == 0:
        return "", offset

    if is_unicode:
        byte_len = count * 2
        if offset + byte_len > len(data):
            byte_len = len(data) - offset
        val = data[offset : offset + byte_len].decode("utf-16le", errors="replace").rstrip("\x00")
        return val, offset + (count * 2)
    else:
        byte_len = count
        if offset + byte_len > len(data):
            byte_len = len(data) - offset
        val = data[offset : offset + byte_len].decode("latin-1", errors="replace").rstrip("\x00")
        return val, offset + count


def parse_lnk_bytes(data: bytes) -> LnkAnalysisResult:
    """Parse raw bytes of an MS-SHLLINK file into LnkAnalysisResult."""
    if len(data) < 76:
        raise ValueError(f"Data too short for LNK header ({len(data)} < 76 bytes)")

    header_size = struct.unpack_from("<I", data, 0)[0]
    clsid = data[4:20]
    if header_size != 76 or clsid != LNK_CLSID:
        # Check if magic exists at offset 0
        if header_size != 76:
            raise ValueError(f"Invalid LNK header size: {header_size} (expected 76)")
        if clsid != LNK_CLSID:
            raise ValueError("Invalid LNK CLSID signature")

    flags = struct.unpack_from("<I", data, 20)[0]
    has_target_id_list = bool(flags & 0x0001)
    has_link_info = bool(flags & 0x0002)
    has_name = bool(flags & 0x0004)
    has_rel_path = bool(flags & 0x0008)
    has_working_dir = bool(flags & 0x0010)
    has_arguments = bool(flags & 0x0020)
    has_icon_loc = bool(flags & 0x0040)
    is_unicode = bool(flags & 0x0080)

    icon_index = struct.unpack_from("<I", data, 56)[0]
    show_command_code = struct.unpack_from("<I", data, 60)[0]
    show_command_str = SHOW_COMMAND_MAP.get(show_command_code, f"Unknown ({show_command_code})")

    offset = 76

    # 1. LinkTargetIDList structure
    if has_target_id_list and offset + 2 <= len(data):
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size

    # 2. LinkInfo structure
    local_base_path = ""
    if has_link_info and offset + 4 <= len(data):
        link_info_size = struct.unpack_from("<I", data, offset)[0]
        if link_info_size >= 28 and offset + link_info_size <= len(data):
            link_info_bytes = data[offset : offset + link_info_size]
            local_base_path_offset = struct.unpack_from("<I", link_info_bytes, 16)[0]
            if 0 < local_base_path_offset < link_info_size:
                raw_path = link_info_bytes[local_base_path_offset:].split(b"\x00")[0]
                local_base_path = raw_path.decode("latin-1", errors="replace")
        offset += link_info_size

    # 3. StringData structures
    name_str = ""
    rel_path_str = ""
    working_dir_str = ""
    arguments_str = ""
    icon_location_str = ""

    if has_name and offset < len(data):
        name_str, offset = _read_string_data(data, offset, is_unicode)

    if has_rel_path and offset < len(data):
        rel_path_str, offset = _read_string_data(data, offset, is_unicode)

    if has_working_dir and offset < len(data):
        working_dir_str, offset = _read_string_data(data, offset, is_unicode)

    if has_arguments and offset < len(data):
        arguments_str, offset = _read_string_data(data, offset, is_unicode)

    if has_icon_loc and offset < len(data):
        icon_location_str, offset = _read_string_data(data, offset, is_unicode)

    # 4. ExtraData blocks (Tracker Block, Environment Variable Block)
    machine_id = ""
    droid_volume_id = ""
    droid_file_id = ""
    env_target_path = ""

    while offset + 4 <= len(data):
        block_size = struct.unpack_from("<I", data, offset)[0]
        if block_size < 4:
            break
        if offset + block_size > len(data):
            break

        block_sig = struct.unpack_from("<I", data, offset + 4)[0]
        block_data = data[offset : offset + block_size]

        if block_sig == TRACKER_BLOCK_SIG and block_size >= 0x60:
            raw_machine = block_data[16:32].split(b"\x00")[0]
            machine_id = raw_machine.decode("latin-1", errors="replace").strip()
            # Droid GUIDs
            droid_volume_id = block_data[32:48].hex()
            droid_file_id = block_data[48:64].hex()
        elif block_sig == ENV_VAR_BLOCK_SIG and block_size >= 0x108:
            raw_env = block_data[8:268].split(b"\x00")[0]
            env_target_path = raw_env.decode("latin-1", errors="replace").strip()

        offset += block_size

    target_path = local_base_path or rel_path_str or env_target_path or name_str

    # 5. Threat Intelligence & Suspicious Pattern Detection
    indicators: list[str] = []
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    score = 0

    full_cmd = (target_path + " " + arguments_str).lower()

    # LOLBins detection
    for kw in SUSPICIOUS_TARGET_KEYWORDS:
        if kw in full_cmd:
            indicators.append(f"Suspicious command/interpreter keyword detected: '{kw}'")
            score += 25
            threat_tags.append(f"LNK.LOLBin.{kw.replace('.exe', '')}")
            if kw in ("powershell", "pwsh") and "T1059.001" not in mitre_techniques:
                mitre_techniques.append("T1059.001")
            elif kw == "cmd.exe" and "T1059.003" not in mitre_techniques:
                mitre_techniques.append("T1059.003")

    # Base64 encoded commands
    if any(sub in full_cmd for sub in ("-enc", "-encodedcommand", "frombase64string", "downloadstring", "downloadfile", "iex")):
        indicators.append("Obfuscated or encoded command execution parameter observed (-enc / DownloadString / IEX)")
        threat_tags.append("LNK.EncodedExecution")
        score += 30
        if "T1059.001" not in mitre_techniques:
            mitre_techniques.append("T1059.001")

    # Hidden / Minimized window
    if show_command_code == 7:
        indicators.append("Shortcut configured to launch in Minimized/Hidden window (SW_SHOWMINNOACTIVE)")
        threat_tags.append("LNK.HiddenWindow")
        score += 20
        if "T1564.001" not in mitre_techniques:
            mitre_techniques.append("T1564.001")

    # Whitespace padding detection (> 30 spaces)
    if " " * 30 in arguments_str or " " * 30 in target_path:
        indicators.append("Excessive whitespace padding detected to conceal malicious command line in shortcut GUI")
        threat_tags.append("LNK.WhitespacePadding")
        score += 25
        if "T1036.005" not in mitre_techniques:
            mitre_techniques.append("T1036.005")

    # Icon spoofing (e.g. icon is PDF or Word or Folder, but target is executable)
    if icon_location_str:
        icon_lower = icon_location_str.lower()
        if any(doc in icon_lower for doc in ("shell32.dll", "imageres.dll", "word", "excel", "pdf", "acrobat")) and any(
            t in full_cmd for t in ("powershell", "cmd.exe", "mshta", "rundll32", ".bat", ".vbs")
        ):
            indicators.append(f"Icon spoofing detected: Innocent icon source ({icon_location_str}) paired with executable target")
            threat_tags.append("LNK.IconSpoofing")
            score += 25
            if "T1036" not in mitre_techniques:
                mitre_techniques.append("T1036")

    if score > 0:
        if "T1204.002" not in mitre_techniques:
            mitre_techniques.append("T1204.002")

    is_suspicious = score >= 25

    return LnkAnalysisResult(
        target_path=target_path,
        command_line_args=arguments_str,
        working_dir=working_dir_str,
        icon_location=icon_location_str,
        icon_index=icon_index,
        show_command=show_command_str,
        machine_id=machine_id,
        droid_volume_id=droid_volume_id,
        droid_file_id=droid_file_id,
        is_suspicious=is_suspicious,
        suspicious_indicators=indicators,
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        score=min(100, score),
    )

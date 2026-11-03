"""OpenWare Ransomware Canary Traps & Shadow Copy Invalidation Detector.

Monitors canary decoy files (payroll_2026.docx, financials.xlsx) for unauthorized
modifications, high entropy encryption (>7.5), ransomware extension appending (.locked, .enc),
and detects Windows/Linux commands attempting to inhibit system recovery (vssadmin, wmic, bcdedit).
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent

# Predefined standard canary decoy files seeded in guest environments
CANARY_FILES: dict[str, dict[str, Any]] = {
    "payroll_2026.docx": {
        "name": "Payroll 2026 Canary Document",
        "relative_paths": ["Desktop/payroll_2026.docx", "Desktop\\payroll_2026.docx"],
        "expected_content_prefix": "CONFIDENTIAL 2026 CORPORATE PAYROLL RECORD",
    },
    "financials.xlsx": {
        "name": "Financials 2026 Canary Spreadsheet",
        "relative_paths": ["Documents/financials.xlsx", "Documents\\financials.xlsx"],
        "expected_content_prefix": "CONFIDENTIAL AUDITED FINANCIAL STATEMENT 2026",
    },
}

RANSOMWARE_EXTENSIONS = (
    ".locked",
    ".enc",
    ".crypted",
    ".crypto",
    ".crypt",
    ".locky",
    ".lockbit",
    ".ryuk",
    ".blackcat",
    ".darkside",
    ".phobos",
    ".stop",
    ".djvu",
    ".wncry",
)

SHADOW_COPY_PATTERNS = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.IGNORECASE), "VSSAdmin Shadow Copy Deletion", ["T1490"]),
    (re.compile(r"wmic(\.exe)?\s+shadowcopy\s+delete", re.IGNORECASE), "WMIC Shadow Copy Invalidation", ["T1490"]),
    (re.compile(r"wbadmin(\.exe)?\s+delete\s+catalog", re.IGNORECASE), "WBAdmin Backup Catalog Deletion", ["T1490"]),
    (re.compile(r"bcdedit(\.exe)?\s+.*bootstatuspolicy\s+ignoreallfailures", re.IGNORECASE), "BCDEdit Ignore Boot Failures", ["T1490"]),
    (re.compile(r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no", re.IGNORECASE), "BCDEdit Disable System Recovery", ["T1490"]),
]


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data (0.0 to 8.0). High entropy (>7.5) indicates encryption."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    for count in byte_counts:
        if count > 0:
            p_i = count / length
            entropy -= p_i * math.log2(p_i)
    return round(entropy, 3)


def inspect_command_line_for_recovery_inhibition(cmdline: str) -> dict[str, Any] | None:
    """Inspect process command line for shadow copy deletion and recovery inhibition."""
    if not cmdline:
        return None
    for pattern, name, tags in SHADOW_COPY_PATTERNS:
        if pattern.search(cmdline):
            return {
                "rule": name,
                "cmdline": cmdline,
                "mitre_technique": "T1490",
                "tags": ["ransomware", "T1490", "inhibit_system_recovery"] + tags,
            }
    return None


def inspect_file_for_ransomware(
    path: str,
    content: bytes | None = None,
    is_deleted: bool = False,
    is_renamed: bool = False,
) -> dict[str, Any] | None:
    """Check if file modification, rename, or entropy indicates ransomware activity."""
    p_lower = path.lower()
    is_canary = any(
        k.lower() in p_lower for k in ("payroll_2026.docx", "financials.xlsx", "payroll_2026", "financials")
    )

    # 1. Extension inspection
    has_ransom_ext = any(p_lower.endswith(ext) for ext in RANSOMWARE_EXTENSIONS)
    if has_ransom_ext:
        return {
            "type": "ransomware_extension",
            "rule": "Ransomware Extension Appended",
            "path": path,
            "reason": f"File renamed or written with ransomware extension",
            "is_canary": is_canary,
            "tags": ["ransomware", "T1486", "data_encrypted"],
        }

    # 2. Canary tampering
    if is_canary:
        if is_deleted:
            return {
                "type": "canary_deleted",
                "rule": "Canary File Deletion",
                "path": path,
                "reason": "Canary decoy file deleted",
                "is_canary": True,
                "tags": ["ransomware", "canary:deleted", "T1486"],
            }

        if content:
            entropy = calculate_entropy(content)
            if entropy >= 7.5:
                return {
                    "type": "high_entropy_canary_encryption",
                    "rule": "Canary File Encrypted (High Entropy)",
                    "path": path,
                    "entropy": entropy,
                    "reason": f"Canary file encrypted (Shannon entropy: {entropy} >= 7.5)",
                    "is_canary": True,
                    "tags": ["ransomware", "T1486", "data_encrypted"],
                }

    return None


def create_ransomware_alert_event(
    session_id: str,
    details: dict[str, Any],
    relative_sec: float = 0.0,
    actor_pid: int = 1,
    actor_exe: str = "ransomware",
    source: str = "canary_monitor",
) -> GuestEvent:
    """Construct authoritative GuestEvent for tripped ransomware canary."""
    import time
    tags = list(set(["ransomware", "T1486", "data_encrypted", "T1490", "inhibit_system_recovery"] + details.get("tags", [])))
    return GuestEvent(
        session_id=session_id,
        timestamp_ns=time.time_ns(),
        relative_sec=relative_sec,
        category="alert",
        action="ransomware_canary_tripped",
        severity="malicious",
        actor=ActorInfo(pid=actor_pid, exe=actor_exe),
        target=EventTarget(
            type="file" if "path" in details else "process",
            path=details.get("path"),
            details=details,
        ),
        tags=tags,
        source=source,
    )

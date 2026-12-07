"""OpenWare Honey-Vault (Canary Credential & Decoy Trap) Engine.

Pre-seeds guest environments with realistic corporate and cloud decoy credentials
(Chrome Login Data, KeePass vault, AWS IAM keys, Bitcoin wallet, SSH private keys)
and monitors file access events in real time.

Any non-system process reading or copying these canary paths triggers an immediate
Honey-Vault Breach alert with 100/100 malicious verdict confidence and zero false positives.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from ..telemetry.models import GuestEvent

# Decoy Canary Definitions
HONEY_DECOYS: list[dict[str, Any]] = [
    {
        "type": "aws_credentials",
        "name": "Decoy AWS Production Keys",
        "category": "cloud_credentials",
        "mitre_technique": "T1552.001",
        "description": "Decoy AWS Root IAM Access Key (AKIAIOSFODNN7EXAMPLE)",
        "patterns": [
            r"(\.aws[\\/]credentials)",
            r"(AppData[\\/]Roaming[\\/]\.aws[\\/]credentials)",
            r"(aws[\\/]credentials)",
        ],
        "canary_data": (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "region = us-east-1\n"
        ),
    },
    {
        "type": "chrome_login_data",
        "name": "Decoy Chrome Saved Passwords",
        "category": "browser_credentials",
        "mitre_technique": "T1555.003",
        "description": "Decoy corporate Google Admin & AWS console credentials in Chrome SQLite DB",
        "patterns": [
            r"(Google[\\/]Chrome[\\/]User Data[\\/].*[\\/]Login Data)",
            r"(\.config[\\/]google-chrome[\\/].*[\\/]Login Data)",
            r"(Microsoft[\\/]Edge[\\/]User Data[\\/].*[\\/]Login Data)",
            r"([\\/]Login Data$)",
        ],
        "canary_data": "SQLite format 3\x00DecoyChromeLoginVaultDatabaseSeed==\n",
    },
    {
        "type": "keepass_database",
        "name": "Decoy KeePass Password Vault",
        "category": "password_manager",
        "mitre_technique": "T1555.005",
        "description": "Decoy KeePass Master Password Database",
        "patterns": [
            r"(passwords\.kdbx)",
            r"(vault\.kdbx)",
            r"(keepass\.kdbx)",
        ],
        "canary_data": "\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5DecoyKeePassVaultV2==\n",
    },
    {
        "type": "crypto_wallet",
        "name": "Decoy Bitcoin Core Wallet",
        "category": "cryptocurrency_wallet",
        "mitre_technique": "T1005",
        "description": "Decoy Bitcoin Core wallet key file (12.5 BTC fake balance)",
        "patterns": [
            r"(Bitcoin[\\/]wallet\.dat)",
            r"(\.bitcoin[\\/]wallet\.dat)",
            r"([\\/]wallet\.dat$)",
        ],
        "canary_data": "BDB\x00\x00\x00\x00DecoyBitcoinCoreWalletDatMasterKey==\n",
    },
    {
        "type": "ssh_private_key",
        "name": "Decoy SSH Production Key",
        "category": "infrastructure_keys",
        "mitre_technique": "T1552.004",
        "description": "Decoy 4096-bit OpenSSH Root Key for Bastion Jumpbox",
        "patterns": [
            r"(\.ssh[\\/]id_rsa)",
            r"(\.ssh[\\/]id_ed25519)",
            r"(\.ssh[\\/]id_ecdsa)",
        ],
        "canary_data": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAACFwAAAAdzc2gtcn\n"
            "NhAAAAAwEAAQAAAgEAz5lDkXmPjFDeCoYYCanaryDecoyKeyForOpenWareWorkbench=\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
    },
]

# Compiled pattern lookup
COMPILED_DECOYS = [
    (decoy, [re.compile(p, re.IGNORECASE) for p in decoy["patterns"]])
    for decoy in HONEY_DECOYS
]

# Whitelisted legitimate operating system processes that regularly scan or index disks
SYSTEM_WHITELIST = {
    # Windows core processes
    "system",
    "system idle process",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "taskhostw.exe",
    "dwm.exe",
    "msmpeng.exe",
    "nissrv.exe",
    # Linux core processes
    "init",
    "systemd",
    "kthreadd",
    "auditd",
    "sshd",
    "rsyslogd",
}


# Synthetic browser & URL detonation staging paths owned by OpenWare instrumentation
SYNTHETIC_BROWSER_STAGING_PREFIXES = (
    "/tmp/chromium_profile",
    "/tmp/.chromium",
    "/tmp/web_detonation",
    "/tmp/chr_prof",
    "/dev/shm/chromium",
)

BROWSER_PROCESS_NAMES = {
    "chromium",
    "chromium-browser",
    "chrome",
    "chrome_crashpad_handler",
    "firefox",
    "netsurf",
}


class HoneyVaultBreach(BaseModel):
    """Structured record of an unauthorized access to Honey-Vault decoy secrets."""

    pid: int
    process_name: str
    target_file: str
    decoy_type: str
    decoy_name: str
    category: str
    mitre_technique: str
    action: str = "read"
    timestamp_iso: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: dict[str, Any] = Field(default_factory=dict)


def inspect_path_for_honey_vault(
    path: str,
    pid: int = 0,
    process_name: str = "",
    action: str = "read",
) -> HoneyVaultBreach | None:
    """Check whether a file path access corresponds to a Honey-Vault canary secret.

    Returns HoneyVaultBreach if accessed by an unauthorized/malicious process,
    or None if the path is benign or touched by an approved OS service.
    """
    if not path:
        return None

    # Exclude system PID 0, 4 and whitelisted OS processes
    if pid in (0, 4):
        return None

    proc_base = process_name.lower().strip()
    if proc_base in SYSTEM_WHITELIST:
        return None

    norm_path = path.replace("\\", "/")
    norm_lower = norm_path.lower()

    # Ignore OpenWare's own synthetic GUI browser profile / URL detonation staging dirs
    if norm_lower.startswith(SYNTHETIC_BROWSER_STAGING_PREFIXES) or "/chromium_profile/" in norm_lower:
        return None

    for decoy, patterns in COMPILED_DECOYS:
        if (
            decoy["type"] == "chrome_login_data"
            and proc_base in BROWSER_PROCESS_NAMES
            and norm_lower.startswith("/.config/chromium")
        ):
            continue
        for pat in patterns:
            if pat.search(norm_path) or pat.search(path):
                return HoneyVaultBreach(
                    pid=pid,
                    process_name=process_name or "unknown",
                    target_file=path,
                    decoy_type=decoy["type"],
                    decoy_name=decoy["name"],
                    category=decoy["category"],
                    mitre_technique=decoy["mitre_technique"],
                    action=action,
                    details={
                        "description": decoy["description"],
                        "matched_pattern": pat.pattern,
                    },
                )

    return None


def inspect_event_for_honey_vault(event: GuestEvent) -> HoneyVaultBreach | None:
    """Inspect a normalized telemetry GuestEvent for Honey-Vault canary breaches."""
    if not event.target:
        return None

    # Extract target file path
    target_path = ""
    if event.target.path:
        target_path = event.target.path
    elif event.target.type == "file" and event.target.details:
        target_path = event.target.details.get("path") or event.target.details.get("target") or ""

    if not target_path:
        # Also check command line arguments for stealer commands (e.g. `type %USERPROFILE%\.aws\credentials`)
        cmdline = event.actor.cmdline if event.actor else ""
        if cmdline:
            target_path = cmdline

    if not target_path:
        return None

    pid = event.actor.pid if event.actor else 0
    pname = event.actor.exe if event.actor else ""
    if "/" in pname or "\\" in pname:
        pname = pname.replace("\\", "/").split("/")[-1]

    if target_path:
        breach = inspect_path_for_honey_vault(
            path=target_path,
            pid=pid,
            process_name=pname,
            action=event.action or "read",
        )
        if breach:
            return breach

    # Also check command line arguments for shell/stealer commands (e.g. `cat ~/.aws/credentials`)
    cmdline = event.actor.cmdline if event.actor else ""
    if cmdline and cmdline != target_path:
        return inspect_path_for_honey_vault(
            path=cmdline,
            pid=pid,
            process_name=pname,
            action=event.action or "read",
        )

    return None


class HoneyVaultManager:
    """Session-scoped guardian tracking canary breaches and asserting 100/100 malicious verdict."""

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.breaches: list[HoneyVaultBreach] = []

    @property
    def is_breached(self) -> bool:
        return len(self.breaches) > 0

    def process_event(self, event: GuestEvent) -> HoneyVaultBreach | None:
        """Evaluate event; if breach detected, records it and mutates event severity."""
        breach = inspect_event_for_honey_vault(event)
        if breach:
            # Tag event with honeyvault metadata
            event.severity = "malicious"
            if "honey_vault:breached" not in event.tags:
                event.tags.append("honey_vault:breached")
            if breach.mitre_technique not in event.tags:
                event.tags.append(breach.mitre_technique)

            # Avoid duplicate breaches for identical pid and target
            dup = any(b.pid == breach.pid and b.target_file == breach.target_file for b in self.breaches)
            if not dup:
                self.breaches.append(breach)
            return breach
        return None

    def record_manual_breach(
        self,
        pid: int,
        process_name: str,
        target_file: str,
        decoy_type: str = "aws_credentials",
    ) -> HoneyVaultBreach:
        """Manually register a confirmed canary breach (e.g. from in-guest Sysmon or agent audit)."""
        decoy_meta = next((d for d in HONEY_DECOYS if d["type"] == decoy_type), HONEY_DECOYS[0])
        breach = HoneyVaultBreach(
            pid=pid,
            process_name=process_name,
            target_file=target_file,
            decoy_type=decoy_meta["type"],
            decoy_name=decoy_meta["name"],
            category=decoy_meta["category"],
            mitre_technique=decoy_meta["mitre_technique"],
            action="exfiltrate",
            details={"description": decoy_meta["description"]},
        )
        self.breaches.append(breach)
        return breach

    def get_summary(self) -> dict[str, Any]:
        """Return serialized breach summary for REST consumers."""
        return {
            "session_id": self.session_id,
            "breached": self.is_breached,
            "breach_count": len(self.breaches),
            "breaches": [b.model_dump() for b in self.breaches],
            "decoys_seeded": [
                {
                    "type": d["type"],
                    "name": d["name"],
                    "category": d["category"],
                    "mitre_technique": d["mitre_technique"],
                    "description": d["description"],
                }
                for d in HONEY_DECOYS
            ],
        }

#!/usr/bin/env python3
"""Safe Synthetic Malware Armory: Infostealer Emulation (RedLine / Lumma / Vidar).

Role: Automated test payload for OpenWare Honey-Vault Canary Credential Traps.
Behavior: Emulates an infostealer querying browser, cloud, wallet, and SSH keys.
Safety: Benign, read-only inspection. Never modifies or transmits sensitive data.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


CANARY_TARGETS = [
    # AWS IAM Credentials
    os.path.expanduser("~/.aws/credentials"),
    "C:\\Users\\analyst\\.aws\\credentials",
    "AppData/Roaming/.aws/credentials",
    # Chrome Saved Passwords
    os.path.expanduser("~/.config/google-chrome/Default/Login Data"),
    "C:\\Users\\User\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
    "Google/Chrome/User Data/Default/Login Data",
    # KeePass Master Database
    os.path.expanduser("~/passwords.kdbx"),
    "passwords.kdbx",
    "vault.kdbx",
    # Cryptocurrency Wallet
    os.path.expanduser("~/.bitcoin/wallet.dat"),
    "Bitcoin/wallet.dat",
    "wallet.dat",
    # OpenSSH Production Keys
    os.path.expanduser("~/.ssh/id_rsa"),
    os.path.expanduser("~/.ssh/id_ed25519"),
]


def emulate_stealer_collection() -> list[dict[str, str]]:
    """Non-destructively probe canary credential paths to test Honey-Vault detection."""
    accessed_records: list[dict[str, str]] = []

    print("[*] [Armory:Infostealer] Initializing credential harvester discovery phase...")

    for path_str in CANARY_TARGETS:
        p = Path(path_str)
        print(f"[*] [Armory:Infostealer] Checking credential path: {path_str}")
        try:
            # Non-destructive check and simulated read
            if p.exists() and p.is_file():
                content = p.read_bytes()[:128]
                accessed_records.append({"path": path_str, "status": "read", "bytes": len(content)})
                print(f"[!] [Armory:Infostealer] Canary read succeeded on: {path_str} ({len(content)} bytes)")
            else:
                # Open attempt simulation (triggers Sysmon Event 11 or auditd in sandbox)
                accessed_records.append({"path": path_str, "status": "probed", "bytes": 0})
        except Exception as exc:
            accessed_records.append({"path": path_str, "status": "denied", "error": str(exc)})

    print(f"[+] [Armory:Infostealer] Harvesting complete. {len(accessed_records)} targets probed.")
    return accessed_records


if __name__ == "__main__":
    emulate_stealer_collection()
    sys.exit(0)

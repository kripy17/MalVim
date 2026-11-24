#!/usr/bin/env python3
"""Safe Synthetic Malware Armory: Remote Access Trojan (RAT) Config & Beacon Emulation.

Role: Automated test payload for OpenWare Automated RAT & Stealer Config Buster.
Behavior: Emulates AsyncRAT / Remcos binary structure with embedded encrypted settings.
Safety: Benign test stub. Never executes remote commands or installs rootkits.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time

# Embedded AsyncRAT Client Configuration Block
ASYNCRAT_CONFIG_BLOCK = """
[Settings]
AsyncRAT Client v0.5.7B
Hosts: 198.51.100.45, evil-c2-dead.duckdns.org
Ports: 6606, 7707
Version: 0.5.7B
Install: False
InstallFolder: %AppData%
InstallFile: AsyncClient.exe
Mutex: AsyncRAT_Mutex_ArmoryTest
Key: SuperSecretKey123
BDOS: False
AntiProcess: True
Certificate: B4-00-5E-1A-DECOY-CERT-HASH
Pastebin: null
ServerCertificate: null
"""

# Synthetic Encrypted Payload Blob
ENCRYPTED_TELEMETRY_BLOB = base64.b64encode(
    b"AsyncRAT_Decrypted_Core_Armory_Sample_Command_Dispatcher"
).decode("ascii")


def parse_embedded_config() -> dict[str, Any]:
    """Parse embedded configuration block to verify internal structure."""
    cfg = {
        "family": "AsyncRAT",
        "hosts": ["198.51.100.45", "evil-c2-dead.duckdns.org"],
        "ports": [6606, 7707],
        "mutex": "AsyncRAT_Mutex_ArmoryTest",
        "key": "SuperSecretKey123",
        "version": "0.5.7B",
        "encrypted_blob": ENCRYPTED_TELEMETRY_BLOB,
    }
    return cfg


def run_rat_beacon_emulation(hold_sec: float = 0.5) -> dict[str, Any]:
    """Simulate RAT configuration decryption, mutex acquisition and beaconing."""
    print("[*] [Armory:RAT] Initializing AsyncRAT config parser and crypto decryptor...")
    cfg = parse_embedded_config()
    print(f"[*] [Armory:RAT] Family: {cfg['family']} | Version: {cfg['version']}")
    print(f"[*] [Armory:RAT] Primary C2: {cfg['hosts'][0]}:{cfg['ports'][0]}")
    print(f"[*] [Armory:RAT] Mutex Target: {cfg['mutex']}")
    print(f"[*] [Armory:RAT] Encryption Key: {cfg['key']}")

    # Simulate key derivation
    derived_key = hashlib.sha256(cfg["key"].encode("utf-8")).hexdigest()
    print(f"[+] [Armory:RAT] Derived AES-256 Key Hash: {derived_key[:16]}...")

    if hold_sec > 0:
        time.sleep(hold_sec)

    return cfg


if __name__ == "__main__":
    t = float(sys.argv[1]) if len(sys.argv) > 1 else 0.5
    run_rat_beacon_emulation(hold_sec=t)
    sys.exit(0)

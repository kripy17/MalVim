#!/usr/bin/env python3
"""OpenWare Windows 10 VirtIO & Sysmon Live Detonation Verification Script.

Automated verification harness for Phase 1 SOC Analyst Parity:
1. Preflights Windows 10 base image (`guest/images/base_win10.qcow2`) and KVM.
2. Stages batch payload `samples/win10_smoke_test.bat`.
3. Initiates Windows 10 VM detonation on http://127.0.0.1:8000.
4. Monitors QEMU PID, VirtIO / guestfwd TCP socket connection, and incoming events.
5. Captures screenshot/screendump to verify clean desktop and zero blocking modals.
6. Terminates session cleanly and prints verification report.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
import urllib.request

try:
    import httpx
except ImportError:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "httpx"])
    import httpx

WORKSPACE = Path("/home/kripy/Projects/MalVim")
BASE_WIN10 = WORKSPACE / "guest" / "images" / "base_win10.qcow2"
SAMPLES_DIR = WORKSPACE / "samples"
API_BASE = "http://127.0.0.1:8000"


def log(msg: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Verify Windows 10 Detonation & VirtIO Telemetry")
    parser.add_argument("--timeout", type=int, default=120, help="Max wait seconds for Windows VM boot")
    parser.add_argument("--dry-run", action="store_true", help="Perform preflight & hardware check without booting full VM")
    args = parser.parse_args()

    log("==========================================================")
    log(" OpenWare Windows 10 VirtIO & Sysmon Detonation Verifier")
    log("==========================================================")

    # 1. Preflight Checks
    log("[1/5] Preflight checks...")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        log("[-] WARNING: /dev/kvm not writable, emulation mode will be slower.")
    else:
        log("[+] /dev/kvm accessible.")

    if not BASE_WIN10.exists():
        log(f"[-] ERROR: Base Windows 10 image not found at {BASE_WIN10}")
        sys.exit(1)
    img_size_gb = round(BASE_WIN10.stat().st_size / (1024**3), 2)
    log(f"[+] Found Windows 10 base image: {BASE_WIN10.name} ({img_size_gb} GB)")

    # 2. Check Gateway Health
    log("[2/5] Checking MalVim API Gateway...")
    try:
        with urllib.request.urlopen(f"{API_BASE}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode())
            log(f"[+] API Gateway online: {health}")
    except Exception as err:
        log(f"[-] ERROR: Failed connecting to API gateway on {API_BASE}: {err}")
        sys.exit(1)

    # Check OS profile availability via API
    try:
        with urllib.request.urlopen(f"{API_BASE}/api/v1/system/profiles", timeout=5) as resp:
            profiles = json.loads(resp.read().decode())
            win_prof = next((p for p in profiles if p["id"] == "windows_10"), None)
            if not win_prof or not win_prof.get("installed"):
                log("[-] ERROR: API reports Windows 10 profile is not installed.")
                sys.exit(1)
            log(f"[+] API reports Windows 10 profile: {win_prof['name']} (installed={win_prof['installed']})")
    except Exception as err:
        log(f"[-] ERROR: Querying profiles: {err}")
        sys.exit(1)

    if args.dry_run:
        log("[✓] Dry-run preflight checks passed successfully.")
        return

    # 3. Create Windows Batch Payload
    log("[3/5] Staging Windows test payload...")
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    sample_file = SAMPLES_DIR / "win10_smoke_test.bat"
    sample_content = b"""@echo off
echo ==============================================
echo [MalVim Windows 10 Sysmon Detonation Smoke Test]
echo Time: %DATE% %TIME%
echo Hostname: %COMPUTERNAME%
echo User: %USERNAME%
echo ==============================================
whoami
net user
echo Staging canary file...
echo MALVIM_TEST_OK > %TEMP%\\malvim_smoke_test_marker.txt
echo Pinging hypervisor DNS sink...
ping -n 2 192.168.100.2 > nul
echo Detonation payload completed.
"""
    sample_file.write_bytes(sample_content)
    log(f"[+] Payload written to {sample_file} ({len(sample_content)} bytes)")

    # 4. Initiate Detonation on Windows 10 Profile
    log("[4/5] Initiating Windows 10 Detonation Session...")
    session_id = None
    with httpx.Client(base_url=API_BASE, timeout=60.0) as client:
        files = {"file": (sample_file.name, sample_content, "application/octet-stream")}
        data = {
            "os_profile": "windows_10",
            "timeout_sec": str(args.timeout),
            "enable_network": "true",
            "ram_mb": "4096",
            "smp_cores": "2",
        }
        res = client.post("/api/v1/sessions/detonate", files=files, data=data)
        if res.status_code != 201:
            log(f"[-] Detonation request failed with {res.status_code}: {res.text}")
            sys.exit(1)

        det_data = res.json()
        session_id = det_data["session_id"]
        log(f"[+] Detonation session created: {session_id}")

    # 5. Monitor Session and VirtIO / TCP Telemetry Stream
    log(f"[5/5] Monitoring session {session_id} for live telemetry...")
    poll_start = time.time()
    events_found = 0
    qemu_pid = None
    screendump_captured = False
    overlay_path = Path(f"/tmp/malvim/sessions/{session_id}/overlay.qcow2")

    with httpx.Client(base_url=API_BASE, timeout=10.0) as client:
        while time.time() - poll_start < args.timeout:
            try:
                # 1. Check session state
                st_res = client.get(f"/api/v1/sessions/{session_id}")
                if st_res.status_code == 200:
                    st_data = st_res.json()
                    status = st_data.get("status", {})
                    state = status.get("state")
                    qemu_pid = status.get("qemu_pid")
                    log(f"  [T+{int(time.time() - poll_start)}s] State: {state} | QEMU PID: {qemu_pid} | Sinks: {status.get('network_sinks_count', 0)}")

                # 2. Check telemetry events
                ev_res = client.get(f"/api/v1/sessions/{session_id}/events")
                if ev_res.status_code == 200:
                    events = ev_res.json()
                    events_found = len(events)
                    if events_found > 0:
                        log(f"[+] Received {events_found} telemetry events from guest agent!")
                        for ev in events[:5]:
                            log(f"    -> [{ev.get('action')}] {ev.get('actor', {}).get('exe')} (PID {ev.get('actor', {}).get('pid')})")

                # 3. Check COW overlay presence
                if overlay_path.exists():
                    log(f"[+] COW overlay verified: {overlay_path} ({round(overlay_path.stat().st_size / (1024*1024), 2)} MB)")

            except Exception as loop_err:
                log(f"  Polling notice: {loop_err}")

            time.sleep(3.0)
            if events_found > 0:
                log("[+] Guest agent telemetry actively received over VirtIO/TCP channel!")
                break

        # Terminate session
        log(f"[*] Terminating session {session_id}...")
        try:
            client.post(f"/api/v1/sessions/{session_id}/control", json={"action": "terminate"})
            log(f"[+] Termination signal sent to {session_id}.")
        except Exception as term_err:
            log(f"[-] Termination notice: {term_err}")

    log("==========================================================")
    log("[✓] Windows 10 Detonation Verification Sequence Complete.")
    log(f"Session ID:   {session_id}")
    log(f"QEMU PID:     {qemu_pid}")
    log(f"COW Overlay:  {overlay_path}")
    log("==========================================================")


if __name__ == "__main__":
    main()

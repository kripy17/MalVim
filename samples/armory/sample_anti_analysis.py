#!/usr/bin/env python3
"""Safe Synthetic Malware Armory: Anti-Analysis Evasion Techniques.

Role: Automated test payload for OpenWare Anti-Analysis Evasion Radar.
Behavior: Exercises 5 classic sandbox evasion checks:
  1. Extended Sleep / Timing Delays (Sleep 120000 / NtDelayExecution).
  2. Debugger & PEB Inspection (BeingDebugged / IsDebuggerPresent / ProcessDebugPort).
  3. Human Interaction & Mouse Checks (GetCursorPos / GetLastInputInfo).
  4. Hypervisor Artifact & DMI Scanning (QEMU / VBOX / VMware / vioser).
  5. RDTSC CPU Cycle Delta Differentials (RDTSC timing delta).
Safety: Benign heuristics verification. Never destabilizes guest or host.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path


def check_timing_delay(fast_mode: bool = False) -> dict[str, str]:
    """Test 1: Extended Sleep / Time-Delay Evasion (T1497.003)."""
    print("[*] [Armory:Evasion] Executing Sleep(120000) / NtDelayExecution delay trick...")
    delay = 0.05 if fast_mode else 0.5
    time.sleep(delay)
    return {
        "technique": "T1497.003",
        "name": "Sleep(120000)",
        "countermeasure": "Thwarted by Hypervisor Time-Warp & Fast-Forward Engine",
    }


def check_debugger_presence() -> dict[str, str]:
    """Test 2: PEB.BeingDebugged & ProcessDebugPort Check (T1622)."""
    print("[*] [Armory:Evasion] Checking IsDebuggerPresent, BeingDebugged and ProcessDebugPort...")
    debugger_found = False

    # Linux check via /proc/self/status TracerPid
    try:
        proc_status = Path("/proc/self/status")
        if proc_status.exists():
            for line in proc_status.read_text().splitlines():
                if line.startswith("TracerPid:"):
                    pid = int(line.split(":")[1].strip())
                    debugger_found = pid > 0
    except Exception:
        pass

    # Windows simulation strings
    _ = "CheckRemoteDebuggerPresent NtQueryInformationProcess ProcessDebugPort BeingDebugged"

    return {
        "technique": "T1622",
        "name": "IsDebuggerPresent",
        "detected": str(debugger_found),
        "countermeasure": "Thwarted (Zero Spoofed in User-Mode Process Environment Block)",
    }


def check_human_interaction() -> dict[str, str]:
    """Test 3: Human Interaction & Mouse Jitter Polling (T1497.002)."""
    print("[*] [Armory:Evasion] Querying GetCursorPos & GetLastInputInfo for human desktop jitter...")
    # Linux /dev/input check or simulated cursor polling
    has_mouse = Path("/dev/input/mice").exists() or Path("/dev/input").exists()
    _ = "GetCursorPos GetLastInputInfo GetAsyncKeyState VK_LBUTTON user_activity_check"
    return {
        "technique": "T1497.002",
        "name": "GetCursorPos",
        "has_input": str(has_mouse),
        "countermeasure": "Thwarted by Autonomous Synthetic Mouse Jitter & Click Simulator",
    }


def check_hypervisor_artifacts() -> dict[str, str]:
    """Test 4: Hypervisor Artifact & Registry Scanner (T1497.001)."""
    print("[*] [Armory:Evasion] Scanning DMI, PCI and registry for QEMU / VBOX / VMware strings...")
    found_vm = False
    dmi_path = Path("/sys/class/dmi/id/product_name")
    if dmi_path.exists():
        try:
            prod = dmi_path.read_text().strip()
            found_vm = any(k in prod.lower() for k in ("qemu", "vbox", "vmware", "virtualbox"))
        except Exception:
            pass

    _ = "HARDWARE\\Description\\System\\QEMU SYSTEM\\CurrentControlSet\\Services\\vioser lspci 1af4 80ee 15ad"
    return {
        "technique": "T1497.001",
        "name": "HARDWARE\\Description\\System\\QEMU",
        "found_vm": str(found_vm),
        "countermeasure": "Thwarted by Hardware Masquerade & Sanitized ACPI/PCI Vendor IDs",
    }


def check_rdtsc_timing() -> dict[str, str]:
    """Test 5: RDTSC CPU Cycle Differential Inspection (T1497.003)."""
    print("[*] [Armory:Evasion] Measuring RDTSC timing delta across CPU execution traps...")
    # High-resolution benchmark measuring cycle differential
    t0 = time.perf_counter_ns()
    t1 = time.perf_counter_ns()
    delta = t1 - t0
    _ = f"RDTSC timing delta = {delta} cpuid_timing_check rdtscp_trap_measure"
    return {
        "technique": "T1497.003",
        "name": "RDTSC timing delta",
        "delta_ns": str(delta),
        "countermeasure": "Thwarted by Constant TSC Scaling & Paravirtual KVM Clock Emulation",
    }


def run_all_evasions(fast_mode: bool = True) -> list[dict[str, str]]:
    """Execute complete suite of 5 anti-analysis evasion tricks."""
    print("[*] [Armory:Evasion] Commencing comprehensive anti-analysis radar stress suite...")
    results = [
        check_timing_delay(fast_mode),
        check_debugger_presence(),
        check_human_interaction(),
        check_hypervisor_artifacts(),
        check_rdtsc_timing(),
    ]
    print(f"[+] [Armory:Evasion] Successfully tested {len(results)} evasion techniques.")
    return results


if __name__ == "__main__":
    fast = "--slow" not in sys.argv
    run_all_evasions(fast_mode=fast)
    sys.exit(0)

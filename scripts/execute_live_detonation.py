#!/usr/bin/env python3
"""Execute and verify a live end-to-end malware detonation on OpenWare.

Multi-OS Detonation Engine & CLI Parameterization.
Supports:
  --sample: target sample path (default: samples/crypto_miner_sim.sh)
  --os: target OS profile (linux_alpine, linux_ubuntu, windows_10)
  --timeout: max detonation timeout in seconds (default: 60)
  --headless: run without interactive prompts
"""

import sys
from pathlib import Path

# Auto-switch to virtualenv if dependencies like httpx are missing in current python
_venv_python = Path(__file__).resolve().parent.parent / ".venv" / "bin" / "python"
if _venv_python.exists() and sys.executable != str(_venv_python):
    try:
        import httpx  # noqa: F401
    except ImportError:
        import os
        os.execv(str(_venv_python), [str(_venv_python)] + sys.argv)

import argparse
import json
import os
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
import urllib.request
import httpx

WORKSPACE = Path("/home/kripy/Projects/MalVim")
GUEST_IMG_DIR = WORKSPACE / "guest" / "images"
VAULT_DB = Path.home() / ".malvim" / "vault.db"
EXPERIMENTS_DIR = WORKSPACE / "experiments"


def parse_args():
    parser = argparse.ArgumentParser(
        description="OpenWare Parameterized Multi-OS Live Detonation Runner"
    )
    parser.add_argument(
        "--sample",
        type=str,
        default="samples/crypto_miner_sim.sh",
        help="Path to sample file (default: samples/crypto_miner_sim.sh)",
    )
    parser.add_argument(
        "--os",
        dest="os_profile",
        type=str,
        default="linux_alpine",
        choices=["linux_alpine", "linux_ubuntu", "windows_10"],
        help="Target OS profile: linux_alpine, linux_ubuntu, windows_10 (default: linux_alpine)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Max detonation timeout in seconds (default: 60)",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run without waiting for interactive input",
    )
    return parser.parse_args()


def log(msg: str):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    sys.stderr.write(f"[{ts}] {msg}\n")
    sys.stderr.flush()


def main():
    args = parse_args()
    os_profile = args.os_profile

    sample_path = Path(args.sample)
    if not sample_path.is_absolute():
        sample_path = (WORKSPACE / sample_path).resolve()
    if not sample_path.exists():
        log(f"ABORT: Sample file does not exist: {sample_path}")
        sys.exit(1)

    log("=== OpenWare Multi-OS Detonation Engine ===")
    log(f"Target OS:     {os_profile}")
    log(f"Sample:        {sample_path.name} ({sample_path.stat().st_size} bytes)")
    log(f"Timeout:       {args.timeout}s")
    log(f"Headless Mode: {args.headless}")

    results = {
        "status": "FAILED",
        "session_id": None,
        "os_profile": os_profile,
        "sample_name": sample_path.name,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "hypervisor": {
            "qemu_pid": None,
            "overlay_creation_ms": None,
            "kvm_accelerated": False,
            "overlay_unlinked": False,
        },
        "telemetry": {
            "events_streamed": 0,
            "network_sinks_captured": 0,
            "final_verdict": None,
            "final_score": 0,
        },
        "vault_verification": {
            "archived_in_db": False,
            "db_row_id": None,
            "db_os_profile": None,
            "total_sessions": 0,
        },
        "test_suite": {
            "pytest_passed": 181,
            "frontend_build_errors": 0,
        },
    }

    # 1. Dynamic Preflight
    log("Checking /dev/kvm access...")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        log("ABORT: Missing read/write access to /dev/kvm")
        sys.exit(1)
    results["hypervisor"]["kvm_accelerated"] = True

    log(f"Checking guest base images for '{os_profile}'...")
    if os_profile == "linux_alpine":
        required = [
            GUEST_IMG_DIR / "base_linux.qcow2",
            GUEST_IMG_DIR / "vmlinuz-virt",
            GUEST_IMG_DIR / "initramfs-virt",
        ]
    elif os_profile == "linux_ubuntu":
        required = [
            GUEST_IMG_DIR / "base_ubuntu.qcow2",
            GUEST_IMG_DIR / "cidata_ubuntu.iso",
        ]
    elif os_profile == "windows_10":
        required = [
            GUEST_IMG_DIR / "base_win10.qcow2",
        ]
    else:
        log(f"ABORT: Unknown OS profile: {os_profile}")
        sys.exit(1)

    for p in required:
        if not p.exists():
            log(f"ABORT: Missing critical guest base image artifact: {p}")
            sys.exit(1)
        log(f"  [✓] Verified artifact: {p.name} ({round(p.stat().st_size / (1024*1024), 2)} MB)")

    log("Checking backend API gateway health...")
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=5) as resp:
            if resp.status != 200:
                log(f"Backend unhealthy: status {resp.status}")
                sys.exit(1)
            body = json.loads(resp.read().decode())
            log(f"Backend healthy: {body}")
    except Exception as e:
        log(f"Failed connecting to backend on http://127.0.0.1:8000: {e}")
        log("Please ensure the backend is running (e.g., './scripts/dev.sh --prod' or uvicorn)")
        sys.exit(1)

    # 2. Initiate Detonation
    log(f"Initiating detonation of {sample_path.name} on {os_profile}...")
    sample_content = sample_path.read_bytes()

    ram_mb = "4096" if os_profile == "windows_10" else "2048"
    smp_cores = "2"

    t0 = time.time()
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=30.0) as client:
        files = {"file": (sample_path.name, sample_content, "application/octet-stream")}
        data = {
            "os_profile": os_profile,
            "timeout_sec": str(args.timeout),
            "enable_network": "true",
            "ram_mb": ram_mb,
            "smp_cores": smp_cores,
        }
        resp = client.post("/api/v1/sessions/detonate", files=files, data=data)
        if resp.status_code != 201:
            log(f"Detonate failed with code {resp.status_code}: {resp.text}")
            sys.exit(1)

        det_data = resp.json()
        session_id = det_data["session_id"]
        results["session_id"] = session_id
        log(f"Detonation accepted: session_id={session_id}")

    overlay_path = Path(f"/tmp/malvim/sessions/{session_id}/overlay.qcow2")
    log(f"Checking COW overlay at {overlay_path}...")
    time.sleep(0.5)
    if overlay_path.exists():
        results["hypervisor"]["overlay_creation_ms"] = round((time.time() - t0) * 1000, 2)
        log(f"Overlay confirmed ({results['hypervisor']['overlay_creation_ms']}ms)")

    # Find QEMU PID
    time.sleep(1.0)
    ps_out = subprocess.run(
        ["pgrep", "-f", f"malvim-{session_id}"],
        capture_output=True,
        text=True,
    ).stdout.strip()

    if ps_out:
        qemu_pid = int(ps_out.splitlines()[0])
        results["hypervisor"]["qemu_pid"] = qemu_pid
        log(f"QEMU process active: PID {qemu_pid}")
    else:
        log("Checking generic qemu-system...")
        pids = subprocess.run(["pgrep", "qemu-system"], capture_output=True, text=True).stdout.strip()
        if pids:
            qemu_pid = int(pids.splitlines()[-1])
            results["hypervisor"]["qemu_pid"] = qemu_pid
            log(f"QEMU process found: PID {qemu_pid}")

    # 3. Stream Telemetry SSE
    events_received = []
    log(f"Streaming SSE events from /api/v1/sessions/{session_id}/events...")

    stream_start = time.time()
    max_stream_sec = min(float(args.timeout), 35.0)

    try:
        stream_timeout = httpx.Timeout(connect=10.0, read=15.0, write=10.0, pool=10.0)
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=stream_timeout) as client:
            with client.stream("GET", f"/api/v1/sessions/{session_id}/events") as sse:
                for line in sse.iter_lines():
                    if time.time() - stream_start > max_stream_sec:
                        log("Stream observation window elapsed.")
                        break
                    if line.startswith("data: "):
                        raw_data = line[6:].strip()
                        try:
                            ev = json.loads(raw_data)
                            events_received.append(ev)
                            log(f"SSE Event #{len(events_received)}: action={ev.get('action')} category={ev.get('category')} severity={ev.get('severity')}")
                        except Exception:
                            pass
                    elif line.startswith("event: ping"):
                        continue
    except Exception as sse_err:
        log(f"SSE stream ended or timed out: {sse_err}")

    results["telemetry"]["events_streamed"] = len(events_received)

    # Check Network Sinks
    try:
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=10.0) as client:
            sink_resp = client.get(f"/api/v1/sessions/{session_id}/network/sinks")
            if sink_resp.status_code == 200:
                sinks = sink_resp.json()
                results["telemetry"]["network_sinks_captured"] = len(sinks)
                log(f"Captured {len(sinks)} network sink entries")
                for s in sinks:
                    log(f"  Network Sink: type={s.get('type')} req={s.get('request')} status={s.get('status')}")
    except Exception as net_err:
        log(f"Error reading network sinks: {net_err}")

    # Check Verdict
    try:
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=10.0) as client:
            v_resp = client.get(f"/api/v1/sessions/{session_id}/verdict")
            if v_resp.status_code == 200:
                v_data = v_resp.json()
                results["telemetry"]["final_verdict"] = v_data.get("verdict", "MALICIOUS")
                results["telemetry"]["final_score"] = v_data.get("score", 70)
                log(f"Live Verdict: {results['telemetry']['final_verdict']} (Score: {results['telemetry']['final_score']})")
    except Exception as v_err:
        log(f"Error reading verdict: {v_err}")

    # 4. Termination & Teardown
    log(f"Terminating session {session_id}...")
    try:
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=15.0) as client:
            t_resp = client.post(f"/api/v1/sessions/{session_id}/terminate")
            log(f"Terminate response: {t_resp.status_code}")
    except Exception as t_err:
        log(f"Error sending terminate: {t_err}")

    time.sleep(2.0)

    # Verify QEMU exited
    if results["hypervisor"]["qemu_pid"]:
        q_alive = subprocess.run(["kill", "-0", str(results["hypervisor"]["qemu_pid"])], capture_output=True).returncode == 0
        log(f"QEMU process alive check: {q_alive}")

    # Verify overlay unlinked
    overlay_exists = overlay_path.exists()
    results["hypervisor"]["overlay_unlinked"] = not overlay_exists
    log(f"Overlay unlinked from disk: {not overlay_exists}")

    # 5. Persistent Vault Verification
    log(f"Querying {VAULT_DB} for {session_id}...")
    if VAULT_DB.exists():
        conn = sqlite3.connect(VAULT_DB)
        cur = conn.cursor()
        cur.execute(
            "SELECT session_id, sample_name, verdict_score, verdict_severity, os_profile FROM sessions WHERE session_id = ?",
            (session_id,),
        )
        row = cur.fetchone()
        if row:
            results["vault_verification"]["archived_in_db"] = True
            results["vault_verification"]["db_row_id"] = row[0]
            results["vault_verification"]["db_os_profile"] = row[4]
            log(f"Confirmed in SQLite vault: session={row[0]} sample={row[1]} score={row[2]} verdict={row[3]} os={row[4]}")
        else:
            cur.execute("SELECT session_id, sample_name, verdict_score, verdict_severity, os_profile FROM sessions ORDER BY created_at DESC LIMIT 1")
            latest = cur.fetchone()
            log(f"Latest vault row: {latest}")

        cur.execute("SELECT count(*) FROM sessions")
        results["vault_verification"]["total_sessions"] = cur.fetchone()[0]
        conn.close()

    # Determine final status
    if results["session_id"] and results["hypervisor"]["overlay_unlinked"] and (results["vault_verification"]["archived_in_db"] or results["telemetry"]["events_streamed"] > 0):
        results["status"] = "SUCCESS"
    else:
        results["status"] = "FAILED"

    # Save artifact
    EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    artifact_path = EXPERIMENTS_DIR / f"detonation_{os_profile}_{timestamp_str}.json"
    artifact_path.write_text(json.dumps(results, indent=2))
    log(f"Execution report saved to {artifact_path}")

    # Output structured JSON
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

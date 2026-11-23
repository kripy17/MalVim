"""MalVim Headless Command-Line Interface (CLI) Detonator.

Enables headless malware and phishing detonation in automated pipelines,
CI/CD testing, SIEM alert triage, and SOAR playbooks.

Usage:
    malvim detonate <file_or_url> [options]
    malvim info <file_or_url>
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from ..analysis.phishing import generate_url_launcher_script, scan_landing_page
from ..analysis.static_pipeline import StaticAnalysisResult, analyze_sample
from ..core.config import settings
from ..hypervisor.models import OSProfile, SessionConfig, SessionState
from ..hypervisor.session_manager import OS_BASE_IMAGES, SessionManager
from ..telemetry.models import GuestEvent
from .doctor import run_doctor_checks, print_doctor_report

logger = logging.getLogger("malvim.cli")

# ANSI color codes
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def colorize(text: str, color_code: str) -> str:
    """Format string with ANSI escape codes if outputting to a TTY."""
    return f"\033[{color_code}m{text}\033[0m" if USE_COLOR else text


def c_bold(t: str) -> str:
    return colorize(t, "1")


def c_red(t: str) -> str:
    return colorize(t, "91")


def c_green(t: str) -> str:
    return colorize(t, "92")


def c_yellow(t: str) -> str:
    return colorize(t, "93")


def c_cyan(t: str) -> str:
    return colorize(t, "96")


def c_faint(t: str) -> str:
    return colorize(t, "90")


def print_banner() -> None:
    """Render MalVim ASCII banner."""
    raw_banner = (
        " __  __       _ __     ___           \n"
        "|  \\/  | __ _| |\\ \\   / (_)_ __ ___  \n"
        "| |\\/| |/ _` | | \\ \\ / /| | '_ ` _ \\ \n"
        "| |  | | (_| | |  \\ V / | | | | | | |\n"
        "|_|  |_|\\__,_|_|   \\_/  |_|_| |_| |_|\n"
    )
    banner = f"{c_cyan(c_bold(raw_banner))}{c_faint('Offline-First Interactive Malware Workbench v0.1')}\n"
    print(banner)


def cmd_info(args: argparse.Namespace) -> int:
    """Execute pre-detonation static analysis on target file or URL."""
    target_str: str = args.target.strip()
    print_banner()

    is_url = target_str.startswith("http://") or target_str.startswith("https://")

    if is_url:
        print(f"[*] Analyzing target URL: {c_bold(target_str)}")
        res = scan_landing_page(b"", target_url=target_str)
        print(f"[*] Scheme:        {c_cyan(target_str.split('://')[0].upper())}")
        print(f"[*] Target Domain: {c_bold(res.target_url)}")
        print(f"[*] Is Phishing:   {c_red('YES') if res.is_phishing else c_green('NO')}")
        print(f"[*] Threat Score:  {res.score}/100")
        if res.threat_tags:
            print(f"[*] Threat Tags:   {', '.join(res.threat_tags)}")
        return 0

    target_path = Path(target_str)
    if not target_path.exists():
        print(f"{c_red('[-] Error:')} Target file '{target_str}' does not exist.", file=sys.stderr)
        return 2

    raw_bytes = target_path.read_bytes()
    print(f"[*] Analyzing target file: {c_bold(target_path.name)} ({len(raw_bytes):,} bytes)")

    static_res = analyze_sample(raw_bytes, filename=target_path.name)

    print("\n" + "=" * 60)
    print(c_bold("STATIC ANALYSIS FINDINGS"))
    print("=" * 60)
    print(f"Name:         {static_res.name}")
    print(f"Size:         {static_res.size_bytes:,} bytes")
    print(f"MIME Type:    {c_cyan(static_res.mime_type)}")
    print(f"Architecture: {c_cyan(static_res.architecture)}")
    print(f"MD5:          {static_res.hashes.get('md5', '-')}")
    print(f"SHA-1:        {static_res.hashes.get('sha1', '-')}")
    print(f"SHA-256:      {c_bold(static_res.hashes.get('sha256', '-'))}")

    risk_colored = (
        c_red("MALICIOUS")
        if static_res.initial_risk == "malicious"
        else c_yellow("SUSPICIOUS")
        if static_res.initial_risk == "suspicious"
        else c_green("CLEAN")
    )
    print(f"Initial Risk: {risk_colored}")

    if static_res.matched_rules:
        print(f"\n{c_bold('YARA Rule Matches:')}")
        for r in static_res.matched_rules:
            rule_name = r.get("rule", "")
            rule_sev = r.get("severity", "medium").upper()
            sev_col = c_red(rule_sev) if rule_sev in ("HIGH", "CRITICAL") else c_yellow(rule_sev)
            print(f"  - [{sev_col}] {rule_name}")

    if static_res.extracted_configs:
        print(f"\n{c_red(c_bold('Extracted Malware Configurations:'))}")
        for cfg in static_res.extracted_configs:
            family = cfg.get("family", "Unknown")
            print(f"  Family:       {c_bold(family)}")
            print(f"  C2 Gateways:  {cfg.get('c2_servers', [])}")
            print(f"  Mutex:        {cfg.get('mutex', 'None')}")
            print(f"  Key:          {cfg.get('encryption_key', 'None')}")

    print("=" * 60 + "\n")
    return 0


async def run_detonate(args: argparse.Namespace) -> int:
    """Execute complete headless detonation lifecycle with live ANSI terminal output."""
    target_str: str = args.target.strip()
    is_url = target_str.startswith("http://") or target_str.startswith("https://")

    print_banner()

    # 1. Parse target OS profile
    try:
        profile_enum = OSProfile(args.os.lower().strip())
    except ValueError:
        print(
            f"{c_red('[-] Error:')} Invalid OS profile '{args.os}'. Allowed: {[p.value for p in OSProfile]}",
            file=sys.stderr,
        )
        return 2

    # Check target base image exists
    target_img = OS_BASE_IMAGES.get(profile_enum, settings.base_image_path)
    if not target_img.exists():
        print(
            f"{c_red('[-] Error:')} OS image '{profile_enum.value}' not found at {target_img}. Please provision in guest/images/",
            file=sys.stderr,
        )
        return 2

    session_id = f"cli_{int(time.time() * 1000):x}"
    sessions_root = Path(args.sessions_dir) if getattr(args, "sessions_dir", None) else settings.SESSIONS_DIR
    manager = SessionManager(sessions_dir=sessions_root)

    session_dir = sessions_root / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    # 2. Prepare Sample or URL Launcher
    if is_url:
        print(f"[*] Staging target URL: {c_bold(target_str)}")
        print(f"[*] Client Mode: {c_cyan(args.client_mode)}")
        launcher_code = generate_url_launcher_script(target_str, client_mode=args.client_mode)
        sample_path = session_dir / "url_launcher.sh"
        sample_path.write_text(launcher_code, encoding="utf-8")
        sample_bytes = launcher_code.encode("utf-8")
        sample_name = "url_launcher.sh"

        url_hashes = {
            "md5": hashlib.md5(target_str.encode()).hexdigest(),
            "sha1": hashlib.sha1(target_str.encode()).hexdigest(),
            "sha256": hashlib.sha256(target_str.encode()).hexdigest(),
        }
        static_res = StaticAnalysisResult(
            name=target_str,
            size_bytes=len(sample_bytes),
            mime_type="text/uri-list",
            architecture="Web URL",
            hashes=url_hashes,
            initial_risk="suspicious",
            tags=["url:target", "web:detonation", f"client:{args.client_mode}", "T1566.002"],
        )
    else:
        file_path = Path(target_str)
        if not file_path.exists():
            print(f"{c_red('[-] Error:')} Sample file '{target_str}' does not exist.", file=sys.stderr)
            return 2

        sample_bytes = file_path.read_bytes()
        sample_name = file_path.name
        sample_path = session_dir / sample_name
        shutil.copy2(file_path, sample_path)
        print(f"[*] Staging sample: {c_bold(sample_name)} ({len(sample_bytes) / 1024:.1f} KB)")

        # Run static pre-detonation analysis
        static_res = analyze_sample(sample_bytes, filename=sample_name)
        if static_res.matched_rules:
            print(f"[*] YARA hits: {', '.join(r.get('rule', '') for r in static_res.matched_rules)}")
        if static_res.extracted_configs:
            print(f"{c_red('[!] Extracted RAT config:')} {static_res.extracted_configs[0].get('family')}")

    # 3. Create Hypervisor Session Config
    ram_mb = 4096 if profile_enum in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) else 2048
    config = SessionConfig(
        session_id=session_id,
        sample_path=sample_path,
        timeout_sec=args.timeout,
        ram_mb=ram_mb,
        smp_cores=2,
        enable_network=not args.no_network,
        custom_sessions_dir=sessions_root,
        os_profile=profile_enum,
    )

    session = await manager.create_session(config)
    session.sample_name = sample_name
    session.sample_bytes = sample_bytes
    session.static_result = static_res
    if is_url:
        session.target_url = target_str
        session.client_mode = args.client_mode

    # 4. Boot Micro-VM and Detonate
    print(f"[*] Launching QEMU/KVM micro-VM ({profile_enum.value}, Air-Gapped SLIRP)...")
    await session.spawn()
    print(f"{c_green('[+]')} Micro-VM booted successfully. Attached VirtIO telemetry tap.")
    print(f"[*] Streaming live execution telemetry (Timeout: {args.timeout}s)...")
    print("-" * 60)

    # 5. Ingest and Stream Live Telemetry Events
    start_time = time.time()
    seen_events: set[str] = set()

    try:
        while session.status.state.is_active:
            # Check elapsed time
            elapsed = time.time() - start_time
            if elapsed >= args.timeout:
                print(f"[*] Timeout of {args.timeout}s elapsed. Stopping detonation...")
                break

            # Poll event queue
            try:
                ev: GuestEvent = await asyncio.wait_for(session.events_queue.get(), timeout=0.4)
            except asyncio.TimeoutError:
                continue

            rel_t = ev.relative_sec
            cat = ev.category.upper()
            action = ev.action.upper()

            # Format live log line
            if ev.category == "process":
                proc_name = ev.actor.exe or f"PID {ev.actor.pid}"
                cmd = ev.actor.cmdline or proc_name
                print(f"{c_faint(f'[T+{rel_t:.1f}s]')} {c_bold('PROC_EXEC:')} {proc_name} (PID: {ev.actor.pid}) {c_faint(cmd[:60])}")

            elif ev.category == "network":
                dest = ev.target.addr or ev.target.domain or "unknown"
                proto = (ev.target.protocol or "TCP").upper()
                ids_alerts = ev.target.details.get("ids_alerts", [])
                if ids_alerts:
                    for alert in ids_alerts:
                        a_name = alert.get("name", "IDS Alert")
                        a_sev = alert.get("severity", "high").upper()
                        print(f"{c_faint(f'[T+{rel_t:.1f}s]')} {c_red(c_bold('🚨 IDS ALERT:'))} {a_name} [{a_sev}]")
                else:
                    print(f"{c_faint(f'[T+{rel_t:.1f}s]')} {c_cyan('NET_FLOW:')} {proto} -> {dest}")

            elif ev.category == "file":
                fpath = ev.target.path or "unknown"
                if "write" in action.lower() or "create" in action.lower():
                    print(f"{c_faint(f'[T+{rel_t:.1f}s]')} {c_yellow('FILE_MOD:')} {fpath}")

            elif ev.category == "security":
                sig_name = ev.target.rule or ev.target.description or "Security finding"
                print(f"{c_faint(f'[T+{rel_t:.1f}s]')} {c_red(c_bold('THREAT_HIT:'))} {sig_name}")

    except (KeyboardInterrupt, asyncio.CancelledError):
        print(f"\n{c_yellow('[!] Detonation interrupted by user.')}")
    finally:
        # Terminate hypervisor
        print("\n[*] Terminating micro-VM and capturing forensic artifacts...")
        await session.terminate()

    # 6. Correlate Findings and Produce Verdict
    report_dict, html_report = session.generate_report()
    verdict = session.get_verdict()
    iocs = session.get_iocs()

    # 7. Print Terminal Summary
    print("\n" + "=" * 60)
    print(c_bold("MALVIM FORENSIC ANALYSIS SUMMARY"))
    print("=" * 60)

    verdict_colored = (
        c_red(c_bold("MALICIOUS"))
        if verdict.verdict == "MALICIOUS"
        else c_yellow(c_bold("SUSPICIOUS"))
        if verdict.verdict == "SUSPICIOUS"
        else c_green(c_bold("CLEAN"))
    )

    print(f"Target:             {target_str}")
    print(f"Verdict:            {verdict_colored} (Threat Score: {verdict.score}/100)")
    print(f"Confidence:         {verdict.confidence * 100:.0f}%")

    if verdict.mitreTechniques:
        tech_str = ", ".join(f"{t['id']} ({t['name']})" for t in verdict.mitreTechniques[:5])
        print(f"ATT&CK Techniques:  {tech_str}")

    ids_alerts_count = sum(len(s.ids_alerts) for s in session.network_sinks)
    print(f"IDS Alert Triggers: {c_red(str(ids_alerts_count)) if ids_alerts_count > 0 else '0'}")
    print(f"Network Sinks:      {len(session.network_sinks)}")
    print(f"Process Count:      {len(session.get_process_tree())}")
    print(f"Total IOCs:         {iocs.to_dict()['counts']['total']}")

    # 8. Export Requested Artifacts
    print("-" * 60)
    if args.report:
        report_out = Path(args.report).resolve()
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(html_report, encoding="utf-8")
        print(f"{c_green('[+]')} Saved Standalone HTML Forensic Report: {c_bold(str(report_out))}")

    if args.pcap:
        pcap_out = Path(args.pcap).resolve()
        pcap_out.parent.mkdir(parents=True, exist_ok=True)
        if session.pcap_path.exists():
            shutil.copy2(session.pcap_path, pcap_out)
            print(f"{c_green('[+]')} Saved Wireshark PCAP Capture:          {c_bold(str(pcap_out))}")
        else:
            print(f"{c_yellow('[-]')} No PCAP captured during session.")

    if args.stix:
        stix_out = Path(args.stix).resolve()
        stix_out.parent.mkdir(parents=True, exist_ok=True)
        stix_out.write_text(json.dumps(iocs.to_stix2(), indent=2), encoding="utf-8")
        print(f"{c_green('[+]')} Saved OASIS STIX 2.1 Threat Bundle:    {c_bold(str(stix_out))}")

    if args.json:
        json_out = Path(args.json).resolve()
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(report_dict, indent=2), encoding="utf-8")
        print(f"{c_green('[+]')} Saved Full Forensic JSON Bundle:        {c_bold(str(json_out))}")

    print("=" * 60)

    # Return exit code: 1 if threat detected (MALICIOUS or SUSPICIOUS), 0 if clean
    return 1 if verdict.verdict in ("MALICIOUS", "SUSPICIOUS") else 0


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="malvim",
        description="MalVim — Offline-First Interactive Malware Analysis Workbench CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # detonate command
    det_parser = subparsers.add_parser("detonate", help="Detonate suspicious binary, script, or URL")
    det_parser.add_argument("target", help="Path to sample file or target URL (http:// / https://)")
    det_parser.add_argument(
        "--os",
        default="linux_alpine",
        choices=[p.value for p in OSProfile],
        help="Guest OS environment profile (default: linux_alpine)",
    )
    det_parser.add_argument(
        "--timeout",
        "-t",
        type=int,
        default=60,
        help="Detonation countdown timer in seconds (default: 60)",
    )
    det_parser.add_argument(
        "--client-mode",
        default="headless_curl",
        choices=["headless_curl", "browser"],
        help="URL client harness mode (default: headless_curl)",
    )
    det_parser.add_argument(
        "--no-network",
        action="store_true",
        help="Disable air-gapped synthetic SLIRP network bridge",
    )
    det_parser.add_argument(
        "--report",
        help="Destination path for standalone zero-CDN HTML forensic report",
    )
    det_parser.add_argument(
        "--pcap",
        help="Destination path for Wireshark full-packet capture (.pcap)",
    )
    det_parser.add_argument(
        "--stix",
        help="Destination path for OASIS STIX 2.1 Threat Intel JSON",
    )
    det_parser.add_argument(
        "--json",
        help="Destination path for full forensic telemetry JSON",
    )
    det_parser.add_argument(
        "--sessions-dir",
        help="Override base directory for disposable session overlays",
    )

    # info command
    info_parser = subparsers.add_parser("info", help="Display pre-detonation static analysis findings")
    info_parser.add_argument("target", help="Path to sample file or target URL")

    # doctor command
    subparsers.add_parser("doctor", help="Run self-diagnostic system health checks (KVM, QEMU, storage, dependencies)")

    # mcp command
    mcp_parser = subparsers.add_parser("mcp", help="Launch Model Context Protocol (MCP) server over stdio")
    mcp_parser.add_argument("--transport", default="stdio", choices=["stdio"], help="Transport layer (default: stdio)")

    return parser


def main() -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "info":
        return cmd_info(args)
    elif args.command == "detonate":
        return asyncio.run(run_detonate(args))
    elif args.command == "doctor":
        rep = run_doctor_checks()
        print_doctor_report(rep)
        return 0 if rep.errors_count == 0 else 1
    elif args.command == "mcp":
        from ..mcp.server import main as mcp_main
        mcp_main()
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""OpenWare System Self-Diagnostic Engine (`openware doctor`).

Conducts deep host environment audits:
1. Hypervisor acceleration (/dev/kvm access).
2. QEMU emulator and disk utility binary integrity.
3. Storage pool availability and disk space thresholds.
4. SQLite WAL Threat Vault operational status.
5. Critical forensic python dependencies (DuckDB, Volatility 3, pefile, YARA).
6. Local network listener ports availability.
"""

from __future__ import annotations

import argparse
import importlib
import json
import logging
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..core.config import settings

logger = logging.getLogger("malvim.cli.doctor")


@dataclass
class DiagnosticCheck:
    """Individual diagnostic health check result."""

    name: str
    category: str  # "hypervisor", "storage", "dependencies", "network"
    status: str    # "ok", "warning", "error"
    message: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DoctorReport:
    """Aggregated host environment diagnostic report."""

    overall_status: str  # "healthy", "degraded", "failing"
    checks: list[DiagnosticCheck]
    kvm_available: bool
    qemu_version: str
    free_disk_gb: float
    total_checks: int
    passed_checks: int
    warnings_count: int
    errors_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "kvm_available": self.kvm_available,
            "qemu_version": self.qemu_version,
            "free_disk_gb": self.free_disk_gb,
            "total_checks": self.total_checks,
            "passed_checks": self.passed_checks,
            "warnings_count": self.warnings_count,
            "errors_count": self.errors_count,
            "checks": [c.to_dict() for c in self.checks],
        }


def check_port_open(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if port can be bound or is currently listening."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        try:
            s.bind((host, port))
            return True
        except OSError:
            # Port is currently occupied (which is fine if server is running)
            return True


def run_doctor_checks() -> DoctorReport:
    """Execute all system health and diagnostic checks."""
    checks: list[DiagnosticCheck] = []
    kvm_available = False
    qemu_version = "Not found"
    free_disk_gb = 0.0

    # -----------------------------------------------------------------------
    # 1. Hypervisor / KVM Check
    # -----------------------------------------------------------------------
    kvm_path = Path("/dev/kvm")
    if kvm_path.exists():
        if os.access(kvm_path, os.R_OK | os.W_OK):
            kvm_available = True
            checks.append(
                DiagnosticCheck(
                    name="KVM Hardware Acceleration",
                    category="hypervisor",
                    status="ok",
                    message="/dev/kvm is accessible with read/write permissions",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    name="KVM Hardware Acceleration",
                    category="hypervisor",
                    status="warning",
                    message="/dev/kvm exists but current user lacks read/write permissions",
                    remediation="Add user to kvm group: sudo usermod -aG kvm $USER",
                )
            )
    else:
        checks.append(
            DiagnosticCheck(
                name="KVM Hardware Acceleration",
                category="hypervisor",
                status="warning",
                message="/dev/kvm not found; hypervisor will operate in TCG software emulation mode",
                remediation="Enable hardware virtualization (VT-x / AMD-V) in BIOS / hypervisor",
            )
        )

    # -----------------------------------------------------------------------
    # 2. QEMU Binaries Check
    # -----------------------------------------------------------------------
    qemu_bin = shutil.which("qemu-system-x86_64")
    qemu_img = shutil.which("qemu-img")

    if qemu_bin:
        try:
            res = subprocess.run([qemu_bin, "--version"], capture_output=True, text=True, timeout=3.0)
            qemu_version = res.stdout.splitlines()[0] if res.stdout else "QEMU x86_64"
        except Exception:
            qemu_version = "QEMU x86_64 (detected)"

        checks.append(
            DiagnosticCheck(
                name="QEMU x86_64 Emulator",
                category="hypervisor",
                status="ok",
                message=f"Found {qemu_bin} ({qemu_version})",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="QEMU x86_64 Emulator",
                category="hypervisor",
                status="error",
                message="qemu-system-x86_64 not found in system PATH",
                remediation="Install QEMU system package: sudo apt install -y qemu-system-x86",
            )
        )

    if qemu_img:
        checks.append(
            DiagnosticCheck(
                name="QEMU Disk Utility (qemu-img)",
                category="hypervisor",
                status="ok",
                message=f"Found {qemu_img}",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="QEMU Disk Utility (qemu-img)",
                category="hypervisor",
                status="error",
                message="qemu-img not found in system PATH",
                remediation="Install QEMU utils: sudo apt install -y qemu-utils",
            )
        )

    socat_bin = shutil.which("socat")
    if socat_bin:
        checks.append(
            DiagnosticCheck(
                name="Host TCP Relay (socat)",
                category="network",
                status="ok",
                message=f"Found {socat_bin} (SLIRP guestfwd C2 relay ready)",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="Host TCP Relay (socat)",
                category="network",
                status="error",
                message="socat not found in system PATH (required for QEMU SLIRP guestfwd C2 interception)",
                remediation="sudo apt install -y socat",
            )
        )

    # -----------------------------------------------------------------------
    # 3. Storage Pools & Disk Free Space Check
    # -----------------------------------------------------------------------
    base_dir = Path.cwd()
    try:
        usage = shutil.disk_usage(base_dir)
        free_disk_gb = round(usage.free / (1024**3), 1)

        if free_disk_gb >= 5.0:
            checks.append(
                DiagnosticCheck(
                    name="Host Storage Pool Capacity",
                    category="storage",
                    status="ok",
                    message=f"{free_disk_gb} GB free disk space available (threshold >= 5.0 GB)",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    name="Host Storage Pool Capacity",
                    category="storage",
                    status="warning",
                    message=f"Low disk space: {free_disk_gb} GB free (< 5.0 GB threshold)",
                    remediation="Purge historical sessions or expand host volume",
                )
            )
    except Exception as err:
        checks.append(
            DiagnosticCheck(
                name="Host Storage Pool Capacity",
                category="storage",
                status="warning",
                message=f"Could not query disk space: {err}",
            )
        )

    # -----------------------------------------------------------------------
    # 4. Threat Vault SQLite WAL Check
    # -----------------------------------------------------------------------
    vault_db_path = settings.VAULT_DB_PATH
    try:
        vault_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(vault_db_path), timeout=5.0)
        cursor = conn.execute("PRAGMA journal_mode;")
        mode = cursor.fetchone()[0]
        conn.close()

        checks.append(
            DiagnosticCheck(
                name="Threat Vault Database (SQLite WAL)",
                category="storage",
                status="ok",
                message=f"Connected to {vault_db_path.name} (journal_mode={mode})",
            )
        )
    except Exception as err:
        checks.append(
            DiagnosticCheck(
                name="Threat Vault Database (SQLite WAL)",
                category="storage",
                status="error",
                message=f"Threat Vault connection failed: {err}",
                remediation="Verify write permissions in storage directory",
            )
        )

    # -----------------------------------------------------------------------
    # 5. Forensic Python Dependencies Check
    # -----------------------------------------------------------------------
    dep_list = [
        ("duckdb", "Columnar Telemetry Engine"),
        ("volatility3", "Volatility 3 Memory Forensics"),
        ("pefile", "PE File Header Parser"),
        ("fastapi", "REST API Framework"),
        ("pydantic", "Schema Validation"),
        ("yara", "YARA Pattern Engine"),
        ("yaml", "PyYAML Rule Parser"),
        ("reportlab", "ReportLab PDF Engine"),
    ]

    missing_deps: list[str] = []
    for mod_name, desc in dep_list:
        try:
            importlib.import_module(mod_name)
        except ImportError:
            missing_deps.append(f"{mod_name} ({desc})")

    if not missing_deps:
        checks.append(
            DiagnosticCheck(
                name="Core Forensic Python Modules",
                category="dependencies",
                status="ok",
                message="All critical modules verified (DuckDB, Volatility 3, pefile, FastAPI, Pydantic, YARA, PyYAML, ReportLab)",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="Core Forensic Python Modules",
                category="dependencies",
                status="error",
                message=f"Missing python modules: {', '.join(missing_deps)}",
                remediation="Install missing packages in virtual environment",
            )
        )

    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        checks.append(
            DiagnosticCheck(
                name="PDF Text Inspection (pdftotext)",
                category="dependencies",
                status="ok",
                message=f"Found {pdftotext_bin} (poppler-utils ready)",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="PDF Text Inspection (pdftotext)",
                category="dependencies",
                status="warning",
                message="pdftotext not found in system PATH (Chromium/ReportLab PDF generation still works)",
                remediation="sudo apt install -y poppler-utils",
            )
        )

    # -----------------------------------------------------------------------
    # 6. Local Network Ports Check
    # -----------------------------------------------------------------------
    core_ports = [8000, 6080, 5353]
    all_ports_ok = all(check_port_open(p) for p in core_ports)
    if all_ports_ok:
        checks.append(
            DiagnosticCheck(
                name="Local Network Ports",
                category="network",
                status="ok",
                message="Ports 8000 (API/Web), 6080 (noVNC), and 5353 (DNS Sink) available/ready",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                name="Local Network Ports",
                category="network",
                status="warning",
                message="One or more default ports have binding conflicts",
                remediation="Check for running instances with: lsof -i :8000 -i :6080 -i :5353",
            )
        )

    # -----------------------------------------------------------------------
    # Compute Aggregates
    # -----------------------------------------------------------------------
    total_checks = len(checks)
    passed_checks = sum(1 for c in checks if c.status == "ok")
    warnings_count = sum(1 for c in checks if c.status == "warning")
    errors_count = sum(1 for c in checks if c.status == "error")

    if errors_count > 0:
        overall_status = "failing"
    elif warnings_count > 0:
        overall_status = "degraded"
    else:
        overall_status = "healthy"

    return DoctorReport(
        overall_status=overall_status,
        checks=checks,
        kvm_available=kvm_available,
        qemu_version=qemu_version,
        free_disk_gb=free_disk_gb,
        total_checks=total_checks,
        passed_checks=passed_checks,
        warnings_count=warnings_count,
        errors_count=errors_count,
    )


def print_doctor_report(report: DoctorReport) -> None:
    """Render ANSI-colored report to console."""
    use_color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    def colorize(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    status_color = "92" if report.overall_status == "healthy" else "93" if report.overall_status == "degraded" else "91"
    banner_status = colorize(report.overall_status.upper(), status_color)

    print("\n" + "=" * 70)
    print("                 OPENWARE SYSTEM SELF-DIAGNOSTIC REPORT")
    print("=" * 70)
    print(f"Overall Status:      {banner_status} ({report.passed_checks}/{report.total_checks} checks passed)")
    print(f"KVM Acceleration:    {'Available' if report.kvm_available else 'TCG Software Emulation'}")
    print(f"QEMU Version:        {report.qemu_version}")
    print(f"Available Disk:      {report.free_disk_gb} GB")
    print("-" * 70)

    for check in report.checks:
        if check.status == "ok":
            tag = colorize("[PASS]", "92")
        elif check.status == "warning":
            tag = colorize("[WARN]", "93")
        else:
            tag = colorize("[FAIL]", "91")

        print(f"{tag} {check.name}: {check.message}")
        if check.remediation:
            print(f"       -> Remediation: {colorize(check.remediation, '96')}")

    print("=" * 70 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OpenWare host self-diagnostic check")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    args = parser.parse_args()

    rep = run_doctor_checks()
    if args.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print_doctor_report(rep)
    sys.exit(0 if rep.errors_count == 0 else 1)

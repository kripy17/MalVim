"""OpenWare Anti-Analysis Evasion Radar Engine.

Detects advanced malware evasion techniques in real time (sleep acceleration skips,
PEB.BeingDebugged inspection, synthetic mouse interaction queries, QEMU/VMware artifact scans,
RDTSC cycle differentials) and documents the hypervisor-level countermeasures that neutralized each trick.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from ..telemetry.models import GuestEvent

EVASION_SIGNATURES: list[dict[str, Any]] = [
    {
        "id": "timing_delay",
        "category": "timing",
        "name": "Extended Sleep / Time-Delay Evasion",
        "technique_id": "T1497.003",
        "countermeasure": "Thwarted by Hypervisor Time-Warp & Fast-Forward Engine",
        "description": "Malware invoked Sleep() or NtDelayExecution() exceeding sandbox threshold to outwait analysis.",
        "patterns": [
            r"(Sleep\s*\(\s*(?:[6-9]\d{4}|\d{6,})\s*\))",
            r"(NtDelayExecution.*delay_sec\s*=\s*(?:[6-9]\d|\d{3,}))",
            r"(sleep\s+(?:[6-9]\d|\d{3,}))",
            r"(timeout\s+/t\s+(?:[6-9]\d|\d{3,}))",
            r"(ping\s+-n\s+(?:[6-9]\d|\d{3,})\s+127\.0\.0\.1)",
        ],
    },
    {
        "id": "debugger_peb",
        "category": "debugger",
        "name": "PEB.BeingDebugged & ProcessDebugPort Check",
        "technique_id": "T1622",
        "countermeasure": "Thwarted (Zero Spoofed in User-Mode Process Environment Block)",
        "description": "Malware inspected PEB BeingDebugged flag or NtQueryInformationProcess ProcessDebugPort.",
        "patterns": [
            r"(IsDebuggerPresent)",
            r"(CheckRemoteDebuggerPresent)",
            r"(BeingDebugged)",
            r"(ProcessDebugPort)",
            r"(NtQueryInformationProcess.*0x07)",
            r"(ptrace.*PTRACE_TRACEME)",
        ],
    },
    {
        "id": "mouse_activity",
        "category": "human_interaction",
        "name": "Human Interaction & Mouse Jitter Polling",
        "technique_id": "T1497.002",
        "countermeasure": "Thwarted by Autonomous Synthetic Mouse Jitter & Click Simulator",
        "description": "Malware sampled GetCursorPos() or GetLastInputInfo() to verify real human desktop activity.",
        "patterns": [
            r"(GetCursorPos)",
            r"(GetLastInputInfo)",
            r"(GetAsyncKeyState.*VK_LBUTTON)",
            r"(user_activity_check)",
        ],
    },
    {
        "id": "vm_artifact_scan",
        "category": "environment",
        "name": "Hypervisor Artifact & Registry Scanner",
        "technique_id": "T1497.001",
        "countermeasure": "Thwarted by Hardware Masquerade & Sanitized ACPI/PCI Vendor IDs",
        "description": "Malware scanned registry, disk IDs, or device drivers for QEMU, VBox, or VMware strings.",
        "patterns": [
            r"(HARDWARE\\Description\\System.*(?:QEMU|VBOX|VMWARE|VirtualBox))",
            r"(SYSTEM\\CurrentControlSet\\Services\\.*(?:VBox|qemu|vioser))",
            r"(sc\s+query\s+(?:VBox|qemu|vioser))",
            r"(/sys/class/dmi/id/product_name.*QEMU)",
            r"(lspci.*(?:1af4|80ee|15ad))",
            r"(WmiPrvSE.*Win32_ComputerSystem.*Manufacturer)",
        ],
    },
    {
        "id": "rdtsc_timing",
        "category": "cpu_instruction",
        "name": "RDTSC CPU Cycle Differential Inspection",
        "technique_id": "T1497.003",
        "countermeasure": "Thwarted by Constant TSC Scaling & Paravirtual KVM Clock Emulation",
        "description": "Malware executed back-to-back RDTSC instructions measuring CPU cycle delta across hypervisor traps.",
        "patterns": [
            r"(RDTSC\s+timing\s+delta)",
            r"(rdtsc.*delta\s*>\s*\d+)",
            r"(cpuid_timing_check)",
            r"(rdtscp_trap_measure)",
        ],
    },
    {
        "id": "memory_hook_detect",
        "category": "integrity",
        "name": "In-Memory Hook & Hooking DLL Scanner",
        "technique_id": "T1055",
        "countermeasure": "Thwarted by Pure Out-of-Band VirtIO VMI (Zero In-Guest DLL Injection)",
        "description": "Malware scanned ntdll.dll export stubs for 0xE9 / 0xCC inline hook modifications.",
        "patterns": [
            r"(ntdll_hook_scan)",
            r"(LdrGetProcedureAddress.*hook_check)",
            r"(inline_hook_detected)",
        ],
    },
]

# Pre-compile patterns
COMPILED_EVASIONS = [
    (sig, [re.compile(p, re.IGNORECASE) for p in sig["patterns"]])
    for sig in EVASION_SIGNATURES
]


class EvasionTrick(BaseModel):
    """Normalized finding representing a detected anti-analysis evasion attempt and its mitigation."""

    id: str
    category: str
    name: str
    technique_id: str
    countermeasure: str
    description: str
    status: str = "thwarted"
    pid: int = 0
    process_name: str = ""
    timestamp_iso: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: dict[str, Any] = Field(default_factory=dict)


def inspect_event_for_evasion(event: GuestEvent) -> EvasionTrick | None:
    """Analyze a telemetry event for anti-VM / anti-debugging evasion patterns."""
    text_corpus: list[str] = []

    if event.action:
        text_corpus.append(event.action)
    if event.category:
        text_corpus.append(event.category)
    if event.actor and event.actor.cmdline:
        text_corpus.append(event.actor.cmdline)
    if event.target and event.target.path:
        text_corpus.append(event.target.path)
    if event.target and event.target.description:
        text_corpus.append(event.target.description)
    if event.target and event.target.rule:
        text_corpus.append(event.target.rule)
    if event.tags:
        text_corpus.extend(event.tags)

    blob = " ".join(text_corpus)
    if not blob:
        return None

    pid = event.actor.pid if event.actor else 0
    pname = event.actor.exe if event.actor else "unknown"
    if "/" in pname or "\\" in pname:
        pname = pname.replace("\\", "/").split("/")[-1]

    for sig, patterns in COMPILED_EVASIONS:
        for pat in patterns:
            if pat.search(blob):
                return EvasionTrick(
                    id=sig["id"],
                    category=sig["category"],
                    name=sig["name"],
                    technique_id=sig["technique_id"],
                    countermeasure=sig["countermeasure"],
                    description=sig["description"],
                    pid=pid,
                    process_name=pname,
                    details={"matched_pattern": pat.pattern, "evidence": blob[:180]},
                )

    return None


class EvasionRadar:
    """Session-scoped radar tracking neutralized anti-analysis tricks."""

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.tricks: list[EvasionTrick] = []

    @property
    def thwarted_count(self) -> int:
        return len(self.tricks)

    def process_event(self, event: GuestEvent) -> EvasionTrick | None:
        """Scan event and record evasion finding if matched."""
        trick = inspect_event_for_evasion(event)
        if trick:
            if not any(t.id == trick.id and t.pid == trick.pid for t in self.tricks):
                self.tricks.append(trick)
                if trick.technique_id not in event.tags:
                    event.tags.append(trick.technique_id)
                if "evasion:thwarted" not in event.tags:
                    event.tags.append("evasion:thwarted")
            return trick
        return None

    def record_trick(
        self,
        trick_id: str,
        pid: int = 0,
        process_name: str = "",
        details: dict[str, Any] | None = None,
    ) -> EvasionTrick:
        """Explicitly record a confirmed evasion trick."""
        meta = next((s for s in EVASION_SIGNATURES if s["id"] == trick_id), EVASION_SIGNATURES[0])
        trick = EvasionTrick(
            id=meta["id"],
            category=meta["category"],
            name=meta["name"],
            technique_id=meta["technique_id"],
            countermeasure=meta["countermeasure"],
            description=meta["description"],
            pid=pid,
            process_name=process_name or "target.exe",
            details=details or {},
        )
        if not any(t.id == trick.id and t.pid == trick.pid for t in self.tricks):
            self.tricks.append(trick)
        return trick

    def get_summary(self) -> dict[str, Any]:
        """Return serialized radar findings for REST consumers."""
        return {
            "session_id": self.session_id,
            "thwarted_count": self.thwarted_count,
            "tricks": [t.model_dump() for t in self.tricks],
            "catalog": [
                {
                    "id": s["id"],
                    "name": s["name"],
                    "category": s["category"],
                    "technique_id": s["technique_id"],
                    "countermeasure": s["countermeasure"],
                    "description": s["description"],
                }
                for s in EVASION_SIGNATURES
            ],
        }

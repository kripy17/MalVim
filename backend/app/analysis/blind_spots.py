"""Coverage Blind-Spot Diagnostic Engine.

Evaluates sandbox execution conditions to identify unobserved or simulated
behaviors (e.g., accelerated sleep evasion, synthetic C2 sinks, hypervisor probes,
short execution windows) ensuring analysts receive an honest evaluation of analysis coverage.
"""

from __future__ import annotations

import logging
from typing import Any

from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.analysis.blind_spots")


class BlindSpotDetector:
    """Detects analysis blind spots and execution coverage gaps."""

    @classmethod
    def detect_blind_spots(
        cls,
        events: list[GuestEvent],
        network_sinks: list[NetworkSinkEntry] | None = None,
        session_duration_sec: float | None = None,
        is_fast_forwarded: bool = False,
    ) -> list[dict[str, str]]:
        """Evaluate events, network sinks, and duration to detect blind spots."""
        blind_spots: list[dict[str, str]] = []

        # 1. Sleep Loops Skipped / Fast-Forwarded
        has_sleep_bomb = any(
            e.action in ("sleep_bomb_detected", "fast_forward")
            or "T1497.003" in e.tags
            for e in events
        ) or is_fast_forwarded

        if has_sleep_bomb:
            blind_spots.append({
                "type": "sleep_acceleration",
                "title": "Sleep Loop Accelerated",
                "description": "Guest clock was accelerated to skip prolonged sleep evasion (>30s). Stages requiring real-world elapsed time may not have triggered.",
                "impact": "Medium",
                "mitre_id": "T1497.003",
                "remediation": "Re-run detonation with native wall-clock execution for >300s",
            })

        # 2. Anti-Analysis Probes Detected
        has_anti_analysis = any(
            "T1497.001" in e.tags
            or "T1622" in e.tags
            or (e.category == "registry" and any(k in (getattr(e.target, "path", "") or "").lower() for k in ("vmware", "vbox", "qemu", "virtio", "system\\bios")))
            or any(k in (getattr(e.actor, "cmdline", "") or "").lower() for k in ("isdebuggerpresent", "checkremotedebuggerpresent", "hardware\\description\\system\\bios", "ptrace_traceme"))
            for e in events
        )

        if has_anti_analysis:
            blind_spots.append({
                "type": "anti_analysis_probed",
                "title": "Anti-Analysis Probed",
                "description": "Sample probed for hypervisor artifacts, BIOS strings, or debugger presence. If evasion succeeded before neutralization, payload behavior may be suppressed.",
                "impact": "High",
                "mitre_id": "T1497.001",
                "remediation": "Verify SMBIOS spoofing and inspect unhandled evasion branches",
            })

        # 3. External C2 Unresponsive / Simulated Sinkholes
        if network_sinks:
            sinked_flows = [s for s in network_sinks if getattr(s, "status", "") == "sinked"]
            if sinked_flows:
                blind_spots.append({
                    "type": "c2_sink_simulated",
                    "title": "Simulated C2 Sinkhole",
                    "description": f"Air-gap sinkhole intercepted {len(sinked_flows)} outbound connection(s). Synthetic responses were returned; authentic multi-stage payloads were not downloaded.",
                    "impact": "Medium",
                    "mitre_id": "T1071",
                    "remediation": "Detonate in controlled internet bridge if secondary stages are required",
                })

        # 4. Encrypted DNS (DoH/DoT) or QUIC Evasion Detected
        doh_quic_flows = []
        if network_sinks:
            for s in network_sinks:
                stype = (getattr(s, "type", "") or "").lower()
                req = (getattr(s, "request", "") or "").lower()
                sni = (getattr(s, "sni", "") or "").lower()
                if (
                    stype in ("doh", "dot", "quic")
                    or ":853" in req
                    or "/dns-query" in req
                    or any(r in f"{req} {sni}" for r in ("dns.google", "cloudflare-dns.com", "dns.quad9.net"))
                ):
                    doh_quic_flows.append(s)

        if doh_quic_flows or any("doh-evasion" in e.tags or "T1572" in e.tags for e in events):
            blind_spots.append({
                "type": "doh_quic_evasion",
                "title": "Encrypted DNS / QUIC Evasion Attempted",
                "description": (
                    "Guest attempted encrypted DoH/DoT/QUIC transport to bypass plain DNS/TLS proxy interception. "
                    "Traffic was flagged/blocked by sandbox anti-evasion controls."
                ),
                "impact": "Medium",
                "mitre_id": "T1572",
                "remediation": "Inspect destination SNI/JA3 metadata and TLS/QUIC egress block logs",
            })

        # 5. Short Execution Window (<5.0s)
        max_relative_sec = 0.0
        if events:
            max_relative_sec = max((e.relative_sec for e in events if getattr(e, "relative_sec", None) is not None), default=0.0)

        effective_duration = session_duration_sec if (session_duration_sec is not None and session_duration_sec > 0) else max_relative_sec

        if effective_duration > 0 and effective_duration < 5.0 and len(events) < 5:
            blind_spots.append({
                "type": "short_execution_window",
                "title": "Short Execution Window (<5s)",
                "description": f"Analysis session ended after {effective_duration:.1f}s. Late-stage execution and persistence routines may not have materialized.",
                "impact": "High",
                "mitre_id": "N/A",
                "remediation": "Extend detonation timer to at least 60 seconds",
            })

        return blind_spots

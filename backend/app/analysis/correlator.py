"""MalVim Causality Correlator and Process Tree Builder.

Unifies raw telemetry events (VirtIO serial, kernel probes, static scans)
and network sink captures into a hierarchical ProcessNode causality DAG
and a unified chronological event timeline.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.analysis.correlator")

SEVERITY_ORDER = {"clean": 0, "info": 1, "suspicious": 2, "malicious": 3}


@dataclass
class ProcessNodeData:
    """Hierarchical process tree node matching MalVim causality DAG schema."""

    pid: int
    ppid: int | None = None
    name: str = ""
    exe: str = ""
    cmdline: str = ""
    startTimeSec: float = 0.0
    endTimeSec: float | None = None
    status: str = "running"  # running, exited, killed
    risk: str = "info"  # clean, info, suspicious, malicious
    tags: list[str] = field(default_factory=list)
    eventCount: int = 0
    children: list[ProcessNodeData] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "exe": self.exe,
            "cmdline": self.cmdline,
            "startTimeSec": round(self.startTimeSec, 3),
            "endTimeSec": round(self.endTimeSec, 3) if self.endTimeSec is not None else None,
            "status": self.status,
            "risk": self.risk,
            "tags": sorted(list(set(self.tags))),
            "eventCount": self.eventCount,
            "children": [child.to_dict() for child in self.children],
        }


def build_process_tree(
    events: list[GuestEvent],
    network_sinks: list[NetworkSinkEntry] | None = None,
) -> list[ProcessNodeData]:
    """Construct parent-child process tree from telemetry event history."""
    if not events:
        return []

    # Map PID -> intermediate data collector
    pid_events: dict[int, list[GuestEvent]] = {}
    for ev in events:
        pid = ev.actor.pid
        if pid <= 0:
            continue
        pid_events.setdefault(pid, []).append(ev)

    nodes: dict[int, ProcessNodeData] = {}

    for pid, evs in pid_events.items():
        # Find earliest event
        first_ev = evs[0]
        start_time = min(e.relative_sec for e in evs)

        # Detect ppid from actor or fork event
        ppid: int | None = None
        for e in evs:
            if e.actor.ppid and e.actor.ppid > 0 and e.actor.ppid != pid:
                ppid = e.actor.ppid
                break

        # Best effort exe & cmdline
        exe = ""
        cmdline = ""
        for e in evs:
            if e.actor.exe and not exe:
                exe = e.actor.exe
            if e.actor.cmdline and not cmdline:
                cmdline = e.actor.cmdline
            if exe and cmdline:
                break

        if not exe and cmdline:
            exe = cmdline.split()[0]
        if not exe:
            for e in evs:
                if e.target and e.target.path:
                    exe = e.target.path
                    break
        if not exe:
            exe = f"proc_{pid}"

        base_name = Path(exe).name.lower() if exe else ""

        # Filter kernel threads (PPID == 2, kworkers, or empty exe/cmdline)
        if ppid == 2:
            continue
        if base_name.startswith(("kworker", "ksoftirqd", "rcu_", "migration", "cpuhp", "kthreadd", "idle_inject")):
            continue
        if not exe and not cmdline and pid > 1:
            continue

        name = Path(exe).name or f"pid_{pid}"
        if name.startswith("./"):
            name = name[2:]

        # Detect exit status and end time
        end_time: float | None = None
        status = "running"
        for e in evs:
            if e.action in ("exit", "exit_group"):
                status = "exited"
                end_time = e.relative_sec
                break
            if e.action in ("sigkill", "killed"):
                status = "killed"
                end_time = e.relative_sec
                break

        # Highest risk calculation
        highest_risk = "clean"
        highest_val = -1
        all_tags: set[str] = set()

        for e in evs:
            sev = e.severity.lower()
            val = SEVERITY_ORDER.get(sev, 1)
            if val > highest_val:
                highest_val = val
                highest_risk = sev
            all_tags.update(e.tags)

        node = ProcessNodeData(
            pid=pid,
            ppid=ppid,
            name=name,
            exe=exe,
            cmdline=cmdline,
            startTimeSec=start_time,
            endTimeSec=end_time,
            status=status,
            risk=highest_risk,
            tags=list(all_tags),
            eventCount=len(evs),
            children=[],
        )
        nodes[pid] = node

    def is_detonation_proc(node: ProcessNodeData) -> bool:
        if any(t in node.tags for t in ("sample_root", "execution:entry", "payload:dropped")):
            return True
        if "/tmp/" in node.exe or "/dev/shm/" in node.exe or "/var/tmp/" in node.exe:
            return True
        if node.risk in ("malicious", "suspicious"):
            return True
        return False

    # Correlate network sinks to processes
    if network_sinks:
        for sink in network_sinks:
            # If sink already has valid non-init PID and is tracked
            if sink.pid and sink.pid > 1 and sink.pid in nodes:
                nodes[sink.pid].eventCount += 1
                if sink.status == "sinked" and nodes[sink.pid].risk == "clean":
                    nodes[sink.pid].risk = "info"
            else:
                # Find candidate active processes around sink.relative_sec, ignoring PID <= 1 (init/network daemons)
                active_candidates = [
                    (p, n) for p, n in nodes.items()
                    if p > 1 and n.startTimeSec <= sink.relative_sec and (n.endTimeSec is None or n.endTimeSec >= sink.relative_sec)
                ]
                if not active_candidates:
                    active_candidates = [(p, n) for p, n in nodes.items() if p > 1]

                if active_candidates:
                    def score_candidate(item: tuple[int, ProcessNodeData]) -> int:
                        p, n = item
                        score = 0
                        # 1. Match process name if available on sink
                        if sink.process_name:
                            pname = sink.process_name.lower().strip()
                            if pname and (pname in n.name.lower() or pname in n.exe.lower() or pname in n.cmdline.lower()):
                                score += 5000
                        # 2. Detonation branch / risk
                        if is_detonation_proc(n):
                            score += 2000
                        if n.risk == "malicious":
                            score += 1000
                        elif n.risk == "suspicious":
                            score += 500
                        # 3. Prefer process that started closest to the sink
                        score += min(500, int(n.startTimeSec * 10))
                        return score

                    active_candidates.sort(key=score_candidate, reverse=True)
                    matched_pid = active_candidates[0][0]
                    nodes[matched_pid].eventCount += 1
                    sink.pid = matched_pid
                    if not sink.process_name:
                        sink.process_name = nodes[matched_pid].name or nodes[matched_pid].exe

    # Assemble hierarchy
    root_nodes: list[ProcessNodeData] = []
    for pid, node in nodes.items():
        parent_pid = node.ppid
        if parent_pid and parent_pid in nodes and parent_pid != pid:
            nodes[parent_pid].children.append(node)
        else:
            root_nodes.append(node)

    # Helper to detect if a branch contains detonation activity
    def is_detonation_branch(node: ProcessNodeData) -> bool:
        if any(t in node.tags for t in ("sample_root", "execution:entry", "payload:dropped")):
            return True
        if "/tmp/" in node.exe or "/dev/shm/" in node.exe or "/var/tmp/" in node.exe:
            return True
        if node.risk in ("malicious", "suspicious"):
            return True
        return any(is_detonation_branch(child) for child in node.children)

    # Sort root nodes: Detonation branch root FIRST, then by startTimeSec
    root_nodes.sort(key=lambda n: (not is_detonation_branch(n), n.startTimeSec))
    return root_nodes


def build_unified_timeline(
    events: list[GuestEvent],
    network_sinks: list[NetworkSinkEntry] | None = None,
) -> list[dict[str, Any]]:
    """Build a unified, chronologically sorted timeline merging events and network sinks."""
    timeline: list[dict[str, Any]] = []

    for ev in events:
        timeline.append({
            "source": "event",
            "seq": ev.seq,
            "relative_sec": ev.relative_sec,
            "timestamp_ns": ev.timestamp_ns,
            "category": ev.category,
            "action": ev.action,
            "pid": ev.actor.pid,
            "exe": ev.actor.exe,
            "details": ev.target.details if ev.target else {},
            "severity": ev.severity,
            "tags": ev.tags,
        })

    if network_sinks:
        for sink in network_sinks:
            timeline.append({
                "source": "network_sink",
                "seq": 0,
                "relative_sec": sink.relative_sec,
                "timestamp_ns": int(sink.relative_sec * 1_000_000_000),
                "category": "network",
                "action": f"{sink.type}_traffic",
                "pid": sink.pid,
                "exe": "network_socket",
                "details": {
                    "request": sink.request,
                    "response": sink.response,
                    "bytes": sink.bytes,
                    "status": sink.status,
                },
                "severity": "suspicious" if sink.type in ("https", "raw_tcp") else "info",
                "tags": ["network-traffic", f"type:{sink.type}"],
            })

    timeline.sort(key=lambda item: item["relative_sec"])
    return timeline

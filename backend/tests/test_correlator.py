"""Unit Tests for MalVim Causality Correlator and Process Tree Builder."""

import pytest
from app.analysis.correlator import build_process_tree, build_unified_timeline
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry


def test_process_tree_parent_child_hierarchy():
    """Verify build_process_tree correctly nests child processes under their parent."""
    # Process 100: /bin/bash (parent)
    ev_parent = GuestEvent(
        session_id="test",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=100, ppid=1, exe="/bin/bash", cmdline="/bin/bash -c ./malware"),
        severity="info",
    )
    # Process 200: ./malware (child of 100)
    ev_child = GuestEvent(
        session_id="test",
        relative_sec=1.5,
        category="process",
        action="fork",
        actor=ActorInfo(pid=200, ppid=100, exe="/tmp/malware", cmdline="./malware"),
        severity="suspicious",
        tags=["T1059.004"],
    )
    # Child exits at 5.0s
    ev_child_exit = GuestEvent(
        session_id="test",
        relative_sec=5.0,
        category="process",
        action="exit",
        actor=ActorInfo(pid=200, ppid=100, exe="/tmp/malware"),
        severity="info",
    )

    nodes = build_process_tree([ev_parent, ev_child, ev_child_exit])

    assert len(nodes) == 1  # Only root node at top level
    root = nodes[0]
    assert root.pid == 100
    assert root.name == "bash"
    assert root.status == "running"
    assert len(root.children) == 1

    child = root.children[0]
    assert child.pid == 200
    assert child.name == "malware"
    assert child.status == "exited"
    assert child.startTimeSec == 1.5
    assert child.endTimeSec == 5.0
    assert child.risk == "suspicious"
    assert "T1059.004" in child.tags


def test_orphan_processes_handled_as_roots():
    """Verify processes without recorded parents are maintained as top-level roots."""
    ev1 = GuestEvent(
        session_id="test",
        relative_sec=0.5,
        category="process",
        action="execve",
        actor=ActorInfo(pid=10, ppid=0, exe="/sbin/init"),
    )
    ev2 = GuestEvent(
        session_id="test",
        relative_sec=2.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=999, ppid=888, exe="/usr/bin/daemon"),  # Parent 888 not in events
    )

    nodes = build_process_tree([ev1, ev2])
    assert len(nodes) == 2
    pids = [n.pid for n in nodes]
    assert 10 in pids
    assert 999 in pids


def test_network_sink_attribution_and_timeline():
    """Verify network sinks are correlated to active processes and merged in timeline."""
    ev = GuestEvent(
        session_id="test",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=500, ppid=1, exe="/tmp/dropper"),
        severity="info",
    )
    sink = NetworkSinkEntry(
        id="sink1",
        timestamp="2026-11-02T12:00:00Z",
        relative_sec=2.0,
        type="dns",
        request="A c2.evil.com",
        response="192.168.100.2",
        pid=0,  # Unattributed
        bytes=64,
        status="sinked",
    )

    nodes = build_process_tree([ev], network_sinks=[sink])
    assert len(nodes) == 1
    # Sink should be attributed to the active process 500
    assert sink.pid == 500
    assert nodes[0].eventCount >= 2

    # Verify unified timeline sorting
    timeline = build_unified_timeline([ev], network_sinks=[sink])
    assert len(timeline) == 2
    assert timeline[0]["relative_sec"] == 1.0
    assert timeline[0]["source"] == "event"
    assert timeline[1]["relative_sec"] == 2.0
    assert timeline[1]["source"] == "network_sink"


def test_filter_kernel_threads():
    """Verify kernel threads (PPID 2, kworkers, empty cmdline) are filtered."""
    ev_kworker = GuestEvent(
        session_id="test",
        relative_sec=0.2,
        category="process",
        action="execve",
        actor=ActorInfo(pid=12, ppid=2, exe="kworker/u2:0", cmdline=""),
    )
    ev_kthread = GuestEvent(
        session_id="test",
        relative_sec=0.3,
        category="process",
        action="execve",
        actor=ActorInfo(pid=15, ppid=2, exe="rcu_preempt", cmdline=""),
    )
    ev_real = GuestEvent(
        session_id="test",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=120, ppid=1, exe="/sbin/dhcpcd", cmdline="/sbin/dhcpcd eth0"),
        severity="clean",
    )

    nodes = build_process_tree([ev_kworker, ev_kthread, ev_real])
    assert len(nodes) == 1
    assert nodes[0].pid == 120
    assert nodes[0].name == "dhcpcd"


def test_detonation_branch_anchored_first():
    """Verify the detonation hierarchy (sh -> sample) is sorted to the top root."""
    ev_daemon = GuestEvent(
        session_id="test",
        relative_sec=0.1,  # Started earlier
        category="process",
        action="execve",
        actor=ActorInfo(pid=110, ppid=1, exe="/sbin/syslogd", cmdline="/sbin/syslogd -n"),
        severity="clean",
    )
    ev_sh = GuestEvent(
        session_id="test",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=300, ppid=1, exe="/bin/sh", cmdline="/bin/sh"),
        severity="info",
    )
    ev_sample = GuestEvent(
        session_id="test",
        relative_sec=1.2,
        category="process",
        action="execve",
        actor=ActorInfo(pid=301, ppid=300, exe="/tmp/sample.elf", cmdline="./sample.elf"),
        severity="malicious",
        tags=["sample_root", "execution:entry"],
    )

    nodes = build_process_tree([ev_daemon, ev_sh, ev_sample])
    assert len(nodes) == 2
    # Detonation branch root (sh -> sample.elf) must be anchored at index 0 despite starting later
    assert nodes[0].pid == 300
    assert nodes[0].name == "sh"
    assert len(nodes[0].children) == 1
    assert nodes[0].children[0].pid == 301
    assert nodes[0].children[0].name == "sample.elf"
    assert nodes[1].pid == 110
    assert nodes[1].name == "syslogd"


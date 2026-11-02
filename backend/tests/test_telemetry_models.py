"""Unit tests for Telemetry Event Models and Deserialization."""

import json
import time

import pytest
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


def test_guest_event_serialization_roundtrip():
    """Verify GuestEvent serializes to NDJSON and restores perfectly."""
    event = GuestEvent(
        session_id="sess_test1",
        seq=1,
        timestamp_ns=1730542800000000000,
        relative_sec=0.42,
        category="process",
        action="execve",
        actor=ActorInfo(pid=1043, ppid=1001, exe="/bin/bash", cmdline="bash -c whoami"),
        target=EventTarget(type="process", path="/bin/bash"),
        tags=["T1059.004"],
        severity="info",
        source="virtio_serial",
    )

    json_str = event.to_json()
    assert isinstance(json_str, str)
    assert "\n" not in json_str  # Must be single line for NDJSON

    parsed = GuestEvent.from_json_line(json_str, session_id="sess_test1")
    assert parsed.session_id == "sess_test1"
    assert parsed.seq == 1
    assert parsed.category == "process"
    assert parsed.action == "execve"
    assert parsed.actor.pid == 1043
    assert parsed.actor.cmdline == "bash -c whoami"
    assert parsed.target is not None
    assert parsed.target.path == "/bin/bash"
    assert "T1059.004" in parsed.tags


def test_malformed_json_graceful_recovery():
    """Verify reader never crashes on truncated or corrupted JSON lines."""
    garbage_line = '{"category": "process", "action": "exec'  # Incomplete JSON
    event = GuestEvent.from_json_line(garbage_line, session_id="sess_corrupt", default_seq=5)

    assert event.session_id == "sess_corrupt"
    assert event.seq == 5
    assert event.category == "system"
    assert event.action == "malformed_telemetry"
    assert event.target is not None
    assert "raw" in event.target.details


def test_empty_line_handling():
    """Verify empty lines or whitespace do not crash parser."""
    event = GuestEvent.from_json_line("   \n", session_id="sess_empty", default_seq=10)
    assert event.action == "empty_line"
    assert event.seq == 10


def test_relative_sec_computation():
    """Verify relative_sec is accurately calculated from start_time_ns."""
    t0 = 1000_000_000_000
    t1 = t0 + 1_500_000_000  # 1.5 seconds later
    raw = json.dumps({"timestamp_ns": t1, "action": "open"})

    event = GuestEvent.from_json_line(raw, session_id="sess_time", default_seq=1, start_time_ns=t0)
    assert event.relative_sec == 1.5

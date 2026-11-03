"""Unit and integration tests for MalVim Visual Time-Travel Playback Synchronization."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.playback import (
    find_nearest_keyframe,
    get_playback_state,
    slice_events,
    slice_network_sinks,
)
from app.api.sessions import get_manager
from app.hypervisor.models import SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession
from app.main import app
from app.telemetry.models import GuestEvent, NetworkSinkEntry


def test_timeline_slicing_empty_and_bounds():
    """Verify empty input handling and bounds clamping for temporal slicing."""
    assert slice_events([], 10.0) == []
    assert slice_network_sinks([], 10.0) == []
    assert find_nearest_keyframe([], 10.0) is None

    events = [
        {"relative_sec": 0.5, "action": "boot"},
        {"relative_sec": 2.0, "action": "exec"},
        {"relative_sec": 5.0, "action": "connect"},
    ]

    # Negative timestamp clamps to 0.0 -> no events before 0.0
    assert len(slice_events(events, -1.0)) == 0

    # Timestamp 0.5 includes only first event
    s1 = slice_events(events, 0.5)
    assert len(s1) == 1
    assert s1[0]["action"] == "boot"

    # Timestamp 3.0 includes first two events
    s2 = slice_events(events, 3.0)
    assert len(s2) == 2

    # Timestamp 10.0 includes all events
    s3 = slice_events(events, 10.0)
    assert len(s3) == 3


def test_nearest_keyframe_selection():
    """Verify nearest keyframe binary distance resolution for arbitrary playback timestamps."""
    keyframes = [
        {"index": 0, "relative_sec": 0.0, "label": "T+0s"},
        {"index": 1, "relative_sec": 6.0, "label": "T+6s"},
        {"index": 2, "relative_sec": 12.0, "label": "T+12s"},
        {"index": 3, "relative_sec": 18.0, "label": "T+18s"},
    ]

    # Before first keyframe
    kf0 = find_nearest_keyframe(keyframes, 0.2)
    assert kf0 is not None
    assert kf0["index"] == 0

    # Closer to 6.0 than 0.0
    kf1 = find_nearest_keyframe(keyframes, 4.5)
    assert kf1 is not None
    assert kf1["index"] == 1

    # Exact match
    kf2 = find_nearest_keyframe(keyframes, 12.0)
    assert kf2 is not None
    assert kf2["index"] == 2

    # Closer to 12.0 than 18.0
    kf3 = find_nearest_keyframe(keyframes, 14.9)
    assert kf3 is not None
    assert kf3["index"] == 2

    # Far past last keyframe
    kf4 = find_nearest_keyframe(keyframes, 55.0)
    assert kf4 is not None
    assert kf4["index"] == 3


def test_process_lifecycle_at_timestamp():
    """Verify active and terminated PID tracking at specific points in time."""
    events = [
        {
            "relative_sec": 0.5,
            "category": "process",
            "action": "process_create",
            "actor": {"pid": 100},
            "target": {"details": {"child_pid": 101}},
        },
        {
            "relative_sec": 2.0,
            "category": "process",
            "action": "spawn",
            "actor": {"pid": 101},
            "target": {"details": {"child_pid": 102}},
        },
        {
            "relative_sec": 4.0,
            "category": "process",
            "action": "terminate",
            "actor": {"pid": 102},
            "target": {},
        },
    ]

    # At T=1.0s: PIDs 100 and 101 are active
    state1 = get_playback_state(events, [], [], 1.0)
    assert 100 in state1["active_pids"]
    assert 101 in state1["active_pids"]
    assert 102 not in state1["active_pids"]
    assert state1["terminated_pids"] == []

    # At T=2.5s: PIDs 100, 101, and 102 are active
    state2 = get_playback_state(events, [], [], 2.5)
    assert 102 in state2["active_pids"]

    # At T=5.0s: PID 102 has terminated
    state3 = get_playback_state(events, [], [], 5.0)
    assert 102 not in state3["active_pids"]
    assert 102 in state3["terminated_pids"]
    assert 100 in state3["active_pids"]
    assert 101 in state3["active_pids"]


@pytest.mark.asyncio
async def test_api_playback_slice_endpoint(tmp_path):
    """Verify GET /api/v1/sessions/{id}/playback endpoint returns valid time-travel slice."""
    manager = get_manager()
    session_id = "sess_playback_test"

    config = SessionConfig(
        session_id=session_id,
        custom_sessions_dir=tmp_path / "sessions",
    )
    session = HypervisorSession(config=config, vnc_display=22, ws_port=6095)
    await session.initialize()

    # Seed events, sinks, and keyframe
    ev1 = GuestEvent(
        session_id=session_id,
        seq=1,
        timestamp_ns=1000000000,
        relative_sec=1.5,
        category="process",
        action="process_create",
        actor={"pid": 500, "exe": "bash"},
        target={"details": {"child_pid": 501}},
    )
    ev2 = GuestEvent(
        session_id=session_id,
        seq=2,
        timestamp_ns=5000000000,
        relative_sec=5.0,
        category="network",
        action="dns_query",
        actor={"pid": 501, "exe": "curl"},
        target={"domain": "beacon.darkorbit.xyz"},
    )
    session.events_history.extend([ev1, ev2])

    sink = NetworkSinkEntry(
        id="sink_1",
        timestamp="2026-11-03T10:00:05Z",
        relative_sec=5.1,
        type="dns",
        request="beacon.darkorbit.xyz",
        response="192.168.100.1",
        pid=501,
        bytes=64,
        status="intercepted",
    )
    session.network_sinks.append(sink)

    session.keyframes.append({
        "index": 0,
        "relative_sec": 0.0,
        "label": "T+0s",
        "data_uri": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
    })
    session.keyframes.append({
        "index": 1,
        "relative_sec": 6.0,
        "label": "T+6s",
        "data_uri": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
    })

    manager._sessions[session_id] = session

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            # Query at T=2.0s: should only contain ev1, 0 sinks, nearest keyframe index 0
            resp_early = await ac.get(f"/api/v1/sessions/{session_id}/playback?t=2.0")
            assert resp_early.status_code == 200
            data_early = resp_early.json()
            assert data_early["session_id"] == session_id
            assert data_early["t_sec"] == 2.0
            assert data_early["events_count"] == 1
            assert data_early["network_sinks_count"] == 0
            assert data_early["nearest_keyframe"]["index"] == 0
            assert 500 in data_early["active_pids"]

            # Query at T=7.0s: should contain both events, 1 sink, nearest keyframe index 1
            resp_late = await ac.get(f"/api/v1/sessions/{session_id}/playback?t=7.0")
            assert resp_late.status_code == 200
            data_late = resp_late.json()
            assert data_late["events_count"] == 2
            assert data_late["network_sinks_count"] == 1
            assert data_late["nearest_keyframe"]["index"] == 1
    finally:
        manager._sessions.pop(session_id, None)

"""MalVim Visual Time-Travel & Playback Synchronization Engine.

Provides temporal slicing of events, network sinks, and visual keyframe matching
for arbitrary timestamps across micro-VM detonation lifetimes.
"""

from __future__ import annotations

import logging
from typing import Any

from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.analysis.playback")


def _get_relative_sec(item: dict[str, Any] | GuestEvent | NetworkSinkEntry) -> float:
    """Extract relative_sec float from either an object or a dict."""
    if isinstance(item, (GuestEvent, NetworkSinkEntry)):
        return float(item.relative_sec)
    if isinstance(item, dict):
        return float(item.get("relative_sec", 0.0))
    return float(getattr(item, "relative_sec", 0.0))


def _to_dict(item: dict[str, Any] | GuestEvent | NetworkSinkEntry) -> dict[str, Any]:
    """Convert item to dictionary if it is a telemetry model."""
    if isinstance(item, (GuestEvent, NetworkSinkEntry)):
        return item.to_dict()
    if isinstance(item, dict):
        return item
    if hasattr(item, "to_dict"):
        return item.to_dict()
    return dict(item)


def slice_events(
    events: list[dict[str, Any] | GuestEvent],
    t_sec: float,
) -> list[dict[str, Any]]:
    """Filter telemetry events whose relative_sec is less than or equal to t_sec."""
    clamped_t = max(0.0, float(t_sec))
    sliced: list[dict[str, Any]] = []
    for ev in events:
        if _get_relative_sec(ev) <= clamped_t:
            sliced.append(_to_dict(ev))
    return sliced


def slice_network_sinks(
    sinks: list[dict[str, Any] | NetworkSinkEntry],
    t_sec: float,
) -> list[dict[str, Any]]:
    """Filter network sink flows whose relative_sec is less than or equal to t_sec."""
    clamped_t = max(0.0, float(t_sec))
    sliced: list[dict[str, Any]] = []
    for s in sinks:
        if _get_relative_sec(s) <= clamped_t:
            sliced.append(_to_dict(s))
    return sliced


def find_nearest_keyframe(
    keyframes: list[dict[str, Any]],
    t_sec: float,
) -> dict[str, Any] | None:
    """Find the keyframe frame whose relative_sec timestamp is closest to t_sec."""
    if not keyframes:
        return None

    target_t = max(0.0, float(t_sec))

    # Binary search or min difference
    best_frame: dict[str, Any] | None = None
    min_diff = float("inf")

    for kf in keyframes:
        rel_t = float(kf.get("relative_sec", 0.0))
        diff = abs(rel_t - target_t)
        if diff < min_diff:
            min_diff = diff
            best_frame = kf

    return best_frame


def get_playback_state(
    events: list[dict[str, Any] | GuestEvent],
    network_sinks: list[dict[str, Any] | NetworkSinkEntry],
    keyframes: list[dict[str, Any]],
    t_sec: float,
) -> dict[str, Any]:
    """Assemble a complete synchronized playback snapshot for timestamp t_sec.

    Calculates active and terminated processes, chronological event slice,
    active network flows, and the matching desktop keyframe.
    """
    target_t = max(0.0, float(t_sec))
    ev_slice = slice_events(events, target_t)
    sink_slice = slice_network_sinks(network_sinks, target_t)
    nearest_kf = find_nearest_keyframe(keyframes, target_t)

    # Track process lifecycle at this exact instant
    active_pids: set[int] = set()
    terminated_pids: set[int] = set()

    for ev in ev_slice:
        actor_pid = ev.get("actor", {}).get("pid")
        action = ev.get("action", "")
        category = ev.get("category", "")

        # Child created via process_create/execve
        if category == "process" and action in ("process_create", "execve", "spawn"):
            if actor_pid:
                active_pids.add(actor_pid)
            child_pid = ev.get("target", {}).get("details", {}).get("child_pid")
            if child_pid:
                active_pids.add(child_pid)
        elif category == "process" and action in ("process_exit", "exit", "terminate", "kill"):
            if actor_pid:
                active_pids.discard(actor_pid)
                terminated_pids.add(actor_pid)

    return {
        "t_sec": round(target_t, 3),
        "events": ev_slice,
        "events_count": len(ev_slice),
        "network_sinks": sink_slice,
        "network_sinks_count": len(sink_slice),
        "nearest_keyframe": nearest_kf,
        "active_pids": sorted(list(active_pids)),
        "terminated_pids": sorted(list(terminated_pids)),
    }

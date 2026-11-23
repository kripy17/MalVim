"""Analyst Field Notes and Telemetry Annotations Track.

Provides persistent analyst case notes stored in per-session `notes.json`
with full CRUD lifecycle and PDF dossier integration.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("malvim.telemetry.annotations")


@dataclass
class AnalystNote:
    """Forensic investigation note authored by a security analyst."""

    id: str
    session_id: str
    created_at: str
    author: str = "SecOps Analyst"
    title: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)
    severity: str = "info"  # info, low, medium, high, critical
    timestamp_anchor: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any], default_session_id: str = "") -> AnalystNote:
        raw_anchor = data.get("timestamp_anchor")
        if not raw_anchor and data.get("keyframe_sec") is not None:
            raw_anchor = f"T+{data['keyframe_sec']}s"

        return cls(
            id=str(data.get("id") or f"note_{uuid.uuid4().hex[:8]}"),
            session_id=str(data.get("session_id") or default_session_id),
            created_at=str(data.get("created_at") or datetime.now(timezone.utc).isoformat()),
            author=str(data.get("author") or "SecOps Analyst"),
            title=str(data.get("title") or ""),
            content=str(data.get("content") or ""),
            tags=list(data.get("tags") or []),
            severity=str(data.get("severity") or "info").lower(),
            timestamp_anchor=str(raw_anchor or ""),
        )


def _get_notes_path(session_dir: Path) -> Path:
    return Path(session_dir) / "notes.json"


def load_notes(session_dir: Path, session_id: str = "") -> list[AnalystNote]:
    """Reads all analyst notes for a given session directory."""
    p = _get_notes_path(session_dir)
    if not p.exists() or not p.is_file():
        return []
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        return [AnalystNote.from_dict(item, default_session_id=session_id) for item in raw]
    except Exception as exc:
        logger.warning("Failed to load notes from %s: %s", p, exc)
        return []


def save_note(session_dir: Path, note: AnalystNote) -> AnalystNote:
    """Inserts or updates an analyst note in `notes.json`."""
    notes = load_notes(session_dir, session_id=note.session_id)
    # Check if updating existing note
    updated = False
    for i, existing in enumerate(notes):
        if existing.id == note.id:
            notes[i] = note
            updated = True
            break
    if not updated:
        notes.append(note)

    p = _get_notes_path(session_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps([n.to_dict() for n in notes], indent=2), encoding="utf-8")
    return note


def delete_note(session_dir: Path, note_id: str) -> bool:
    """Deletes an analyst note by ID from `notes.json`."""
    notes = load_notes(session_dir)
    initial_len = len(notes)
    notes = [n for n in notes if n.id != note_id]
    if len(notes) < initial_len:
        p = _get_notes_path(session_dir)
        p.write_text(json.dumps([n.to_dict() for n in notes], indent=2), encoding="utf-8")
        return True
    return False


def update_note(
    session_dir: Path,
    note_id: str,
    updates: dict[str, Any],
) -> AnalystNote | None:
    """Updates fields of an existing analyst note."""
    notes = load_notes(session_dir)
    target = None
    for n in notes:
        if n.id == note_id:
            target = n
            break

    if not target:
        return None

    if "title" in updates:
        target.title = str(updates["title"])
    if "content" in updates:
        target.content = str(updates["content"])
    if "author" in updates:
        target.author = str(updates["author"])
    if "tags" in updates:
        target.tags = list(updates["tags"])
    if "severity" in updates:
        target.severity = str(updates["severity"]).lower()
    if "timestamp_anchor" in updates:
        target.timestamp_anchor = str(updates["timestamp_anchor"])
    elif "keyframe_sec" in updates and updates["keyframe_sec"] is not None:
        target.timestamp_anchor = f"T+{updates['keyframe_sec']}s"

    save_note(session_dir, target)
    return target

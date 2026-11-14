"""Elastic Common Schema (ECS v8.x) Telemetry Normalizer.

Transforms OpenWare in-guest telemetry events, network sinks, and analysis verdicts
into standardized Elastic Common Schema (ECS v8.11.0) JSON and NDJSON event streams.
"""

from __future__ import annotations

import datetime
import json
import logging
from typing import Any

from .models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.telemetry.ecs_normalizer")

ECS_VERSION = "8.11.0"
DATASET_NAME = "openware.sandbox"

SEVERITY_NUMERIC = {
    "clean": 0,
    "info": 10,
    "low": 25,
    "suspicious": 50,
    "medium": 50,
    "high": 75,
    "malicious": 100,
    "critical": 100,
}


def _ns_to_iso(timestamp_ns: int) -> str:
    """Converts nanosecond epoch to UTC ISO-8601 string."""
    try:
        dt = datetime.datetime.fromtimestamp(timestamp_ns / 1_000_000_000, tz=datetime.timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except Exception:
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _normalize_guest_event(event: GuestEvent) -> dict[str, Any]:
    """Converts a GuestEvent into an ECS v8.x document."""
    timestamp = _ns_to_iso(event.timestamp_ns)
    sev_score = SEVERITY_NUMERIC.get(event.severity.lower(), 10)

    cat = (event.category or "").lower()
    act = (event.action or "").lower()

    ecs_categories: list[str] = []
    ecs_types: list[str] = ["info"]

    doc: dict[str, Any] = {
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {
            "dataset": DATASET_NAME,
            "kind": "event",
            "action": f"{cat}:{act}" if cat and act else (cat or act or "unknown"),
            "severity": sev_score,
            "sequence": event.seq,
        },
        "tags": list(event.tags),
    }

    # Process actor information
    if event.actor.pid or event.actor.exe or event.actor.cmdline:
        proc: dict[str, Any] = {
            "pid": event.actor.pid,
            "name": event.actor.exe.split("/")[-1].split("\\")[-1] if event.actor.exe else "unknown",
        }
        if event.actor.exe:
            proc["executable"] = event.actor.exe
        if event.actor.cmdline:
            proc["command_line"] = event.actor.cmdline
        if event.actor.ppid:
            proc["parent"] = {"pid": event.actor.ppid}
        doc["process"] = proc

    # Category classifications
    if cat == "process" or "spawn" in act or "exec" in act or "fork" in act:
        ecs_categories.append("process")
        ecs_types = ["start"] if ("spawn" in act or "exec" in act or "fork" in act) else ["end"]
        if event.target and event.target.path:
            doc.setdefault("process", {})["executable"] = event.target.path
    elif cat == "file" or act in ("open", "write", "unlink", "delete", "create", "read", "chmod"):
        ecs_categories.append("file")
        ecs_types = ["creation"] if act in ("create", "write") else (["deletion"] if act in ("unlink", "delete") else ["access"])
        target_path = event.target.path if event.target else ""
        doc["file"] = {
            "path": target_path,
            "name": target_path.split("/")[-1].split("\\")[-1] if target_path else "",
        }
        if event.target and event.target.details and "size" in event.target.details:
            doc["file"]["size"] = int(event.target.details["size"])
    elif cat == "network" or act in ("connect", "accept", "send", "recv"):
        ecs_categories.append("network")
        ecs_types = ["connection"]
        if event.target:
            if event.target.addr or event.target.port or event.target.domain:
                dst: dict[str, Any] = {}
                if event.target.addr:
                    dst["ip"] = event.target.addr
                if event.target.port:
                    dst["port"] = event.target.port
                if event.target.domain:
                    dst["domain"] = event.target.domain
                doc["destination"] = dst
            doc["network"] = {
                "transport": (event.target.protocol or "tcp").lower(),
                "direction": "egress",
            }
    else:
        ecs_categories.append("host")

    doc["event"]["category"] = ecs_categories
    doc["event"]["type"] = ecs_types

    return doc


def _normalize_network_sink(sink: NetworkSinkEntry) -> dict[str, Any]:
    """Converts a NetworkSinkEntry into an ECS document."""
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    t_score = getattr(sink, "threat_score", 0)
    sev = 75 if t_score >= 70 else (50 if t_score >= 40 else 10)

    proto = sink.type.lower()
    doc: dict[str, Any] = {
        "@timestamp": now_iso,
        "ecs": {"version": ECS_VERSION},
        "event": {
            "id": sink.id,
            "dataset": f"{DATASET_NAME}.network",
            "kind": "event",
            "action": f"network_{proto}",
            "severity": sev,
            "category": ["network"],
            "type": ["protocol"],
        },
        "network": {
            "protocol": proto,
            "bytes": sink.bytes,
            "direction": "egress",
        },
    }

    if sink.pid:
        doc["process"] = {"pid": sink.pid}

    if "dns" in proto:
        query_domain = sink.sni or sink.request or "unknown"
        doc["event"]["category"] = ["network"]
        doc["dns"] = {
            "question": {
                "name": query_domain,
                "type": "A",
            },
            "answers": [{"data": sink.response}] if sink.response else [],
        }
        doc["destination"] = {"domain": query_domain}
    elif "http" in proto:
        doc["event"]["category"] = ["network", "web"]
        doc["http"] = {
            "request": {
                "method": sink.method or "GET",
            },
        }
        if sink.path or sink.request:
            doc["url"] = {"original": sink.path or sink.request}
        if sink.sni:
            doc["destination"] = {"domain": sink.sni}
        if sink.ja3:
            doc["tls"] = {
                "client": {"ja3": sink.ja3},
                "server": {"hash": {"sha256": ""}},
            }
    else:
        if sink.sni:
            doc["destination"] = {"domain": sink.sni}

    return doc


def _build_verdict_alert(verdict: dict[str, Any]) -> dict[str, Any]:
    """Converts an analysis verdict into an ECS threat alert document."""
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    score = int(verdict.get("score", 0))

    tactics = []
    techniques = []
    for m in verdict.get("mitre_matrix", verdict.get("mitre_attack", [])):
        if isinstance(m, dict):
            if "tactic" in m and m["tactic"] not in tactics:
                tactics.append(m["tactic"])
            if "technique_id" in m and m["technique_id"] not in techniques:
                techniques.append(m["technique_id"])

    return {
        "@timestamp": now_iso,
        "ecs": {"version": ECS_VERSION},
        "event": {
            "dataset": f"{DATASET_NAME}.verdict",
            "kind": "alert",
            "action": "malware_verdict",
            "severity": score,
            "category": ["threat"],
            "type": ["indicator"],
            "outcome": "success",
            "reason": verdict.get("summary", "Dynamic detonation analysis completed"),
        },
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": {"name": tactics},
            "technique": {"id": techniques},
            "indicator": {
                "type": "verdict",
                "name": verdict.get("threat_level", "clean").upper(),
                "confidence": "high",
            },
        },
    }


def events_to_ecs(
    events: list[GuestEvent],
    sinks: list[NetworkSinkEntry],
    verdict: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Converts a collection of events, network sinks, and verdict into ECS v8.x records."""
    records: list[dict[str, Any]] = []

    if verdict:
        records.append(_build_verdict_alert(verdict))

    for ev in events:
        try:
            records.append(_normalize_guest_event(ev))
        except Exception as exc:
            logger.debug(f"Failed to normalize guest event to ECS: {exc}")

    for sink in sinks:
        try:
            records.append(_normalize_network_sink(sink))
        except Exception as exc:
            logger.debug(f"Failed to normalize network sink to ECS: {exc}")

    return records


def events_to_ecs_ndjson(
    events: list[GuestEvent],
    sinks: list[NetworkSinkEntry],
    verdict: dict[str, Any] | None = None,
) -> str:
    """Serializes ECS records to Newline Delimited JSON (NDJSON)."""
    records = events_to_ecs(events, sinks, verdict)
    return "\n".join(json.dumps(r, separators=(",", ":")) for r in records)

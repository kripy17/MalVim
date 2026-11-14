"""Open Cybersecurity Schema Framework (OCSF v1.1.0) Telemetry Normalizer.

Transforms OpenWare in-guest telemetry events, network sinks, and analysis verdicts
into standardized OCSF v1.1.0 JSON and NDJSON event streams.
"""

from __future__ import annotations

import datetime
import json
import logging
from typing import Any

from .models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.telemetry.ocsf_normalizer")

OCSF_VERSION = "1.1.0"
PRODUCT_INFO = {
    "name": "OpenWare",
    "vendor_name": "OpenWare Security",
    "version": "1.10.0",
}

# Mapping internal severities to OCSF severity_id and name
SEVERITY_MAP = {
    "clean": (1, "Informational"),
    "info": (1, "Informational"),
    "low": (2, "Low"),
    "suspicious": (3, "Medium"),
    "medium": (3, "Medium"),
    "high": (4, "High"),
    "malicious": (5, "Critical"),
    "critical": (5, "Critical"),
}


def _ns_to_iso(timestamp_ns: int) -> str:
    """Converts nanosecond epoch to UTC ISO-8601 string."""
    try:
        dt = datetime.datetime.fromtimestamp(timestamp_ns / 1_000_000_000, tz=datetime.timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except Exception:
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ns_to_ms(timestamp_ns: int) -> int:
    """Converts nanosecond epoch to millisecond epoch integer."""
    return int(timestamp_ns // 1_000_000)


def _normalize_guest_event(event: GuestEvent) -> dict[str, Any]:
    """Normalizes a single GuestEvent to an OCSF event dictionary."""
    sev_id, sev_name = SEVERITY_MAP.get(event.severity.lower(), (1, "Informational"))
    time_ms = _ns_to_ms(event.timestamp_ns)
    time_iso = _ns_to_iso(event.timestamp_ns)

    actor_process: dict[str, Any] = {
        "pid": event.actor.pid,
        "name": event.actor.exe.split("/")[-1].split("\\")[-1] if event.actor.exe else "unknown",
    }
    if event.actor.cmdline:
        actor_process["cmd_line"] = event.actor.cmdline
    if event.actor.ppid:
        actor_process["parent_process"] = {"pid": event.actor.ppid}
    if event.actor.uid:
        actor_process["user"] = {"uid": str(event.actor.uid)}

    metadata: dict[str, Any] = {
        "version": OCSF_VERSION,
        "product": PRODUCT_INFO,
        "profiles": ["host", "security_control"],
        "event_code": event.action,
        "sequence_number": event.seq,
    }

    base: dict[str, Any] = {
        "metadata": metadata,
        "time": time_ms,
        "time_dt": time_iso,
        "severity_id": sev_id,
        "severity": sev_name,
        "status_id": 1,
        "status": "Success",
        "actor": {"process": actor_process},
        "raw_data": event.to_json(),
    }

    cat = (event.category or "").lower()
    act = (event.action or "").lower()

    # Class 1007: Process Activity
    if cat == "process" or "spawn" in act or "exec" in act or "fork" in act:
        activity_id = 1 if ("exec" in act or "spawn" in act) else (2 if "exit" in act else 99)
        activity_name = "Launch" if activity_id == 1 else ("Terminate" if activity_id == 2 else "Other")
        child_process: dict[str, Any] = {"pid": event.actor.pid, "name": actor_process["name"]}
        if event.target and event.target.path:
            child_process["path"] = event.target.path
        base.update({
            "category_uid": 1,
            "category_name": "System Activity",
            "class_uid": 1007,
            "class_name": "Process Activity",
            "activity_id": activity_id,
            "activity_name": activity_name,
            "type_uid": 1007 * 100 + activity_id,
            "type_name": f"Process Activity: {activity_name}",
            "process": child_process,
        })
        return base

    # Class 1001: File Activity
    if cat == "file" or act in ("open", "write", "unlink", "delete", "create", "read", "chmod"):
        act_id = 1 if act in ("create", "write") else (4 if act in ("unlink", "delete") else 2)
        act_name = "Create" if act_id == 1 else ("Delete" if act_id == 4 else "Read")
        target_path = event.target.path if event.target else ""
        file_obj: dict[str, Any] = {
            "name": target_path.split("/")[-1].split("\\")[-1] if target_path else "",
            "path": target_path,
        }
        if event.target and event.target.details and "size" in event.target.details:
            file_obj["size"] = int(event.target.details["size"])
        base.update({
            "category_uid": 1,
            "category_name": "System Activity",
            "class_uid": 1001,
            "class_name": "File System Activity",
            "activity_id": act_id,
            "activity_name": act_name,
            "type_uid": 1001 * 100 + act_id,
            "type_name": f"File System Activity: {act_name}",
            "file": file_obj,
        })
        return base

    # Class 4001: Network Activity (general socket / connect from guest)
    if cat == "network" or act in ("connect", "accept", "send", "recv"):
        dst_endpoint: dict[str, Any] = {}
        if event.target:
            if event.target.addr:
                dst_endpoint["ip"] = event.target.addr
            if event.target.port:
                dst_endpoint["port"] = event.target.port
            if event.target.domain:
                dst_endpoint["domain"] = event.target.domain

        base.update({
            "category_uid": 4,
            "category_name": "Network Activity",
            "class_uid": 4001,
            "class_name": "Network Activity",
            "activity_id": 1,
            "activity_name": "Open",
            "type_uid": 400101,
            "type_name": "Network Activity: Open",
            "dst_endpoint": dst_endpoint,
            "connection_info": {
                "protocol_name": event.target.protocol if (event.target and event.target.protocol) else "TCP",
                "direction": "Outbound",
            },
        })
        return base

    # Default: Generic System Activity (Class 1003)
    base.update({
        "category_uid": 1,
        "category_name": "System Activity",
        "class_uid": 1003,
        "class_name": "Kernel Extension Activity",
        "activity_id": 99,
        "activity_name": "Other",
        "type_uid": 100399,
        "type_name": "System Activity: Other",
        "message": f"{cat}:{act}",
    })
    return base


def _normalize_network_sink(sink: NetworkSinkEntry) -> dict[str, Any]:
    """Normalizes a NetworkSinkEntry into an OCSF network/DNS/HTTP event."""
    t_score = getattr(sink, "threat_score", 0)
    sev_id = 4 if t_score >= 80 else (3 if t_score >= 50 else 1)
    sev_name = "High" if sev_id == 4 else ("Medium" if sev_id == 3 else "Informational")

    # Estimate time from relative_sec or current time
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    time_ms = int(now_dt.timestamp() * 1000)

    metadata: dict[str, Any] = {
        "version": OCSF_VERSION,
        "product": PRODUCT_INFO,
        "profiles": ["network"],
        "event_code": sink.type,
    }

    # Parse address and port if in request or sni
    proto = sink.type.upper()

    # Class 4003: DNS Activity
    if "DNS" in proto or sink.type.lower() == "dns":
        query_domain = sink.sni or sink.request or "unknown"
        return {
            "metadata": metadata,
            "time": time_ms,
            "severity_id": sev_id,
            "severity": sev_name,
            "status_id": 1,
            "status": "Success",
            "category_uid": 4,
            "category_name": "Network Activity",
            "class_uid": 4003,
            "class_name": "DNS Activity",
            "activity_id": 1,
            "activity_name": "Query",
            "type_uid": 400301,
            "type_name": "DNS Activity: Query",
            "query": {
                "hostname": query_domain,
                "type": "A",
            },
            "answers": [{"rdata": sink.response}] if sink.response else [],
            "raw_data": sink.to_dict(),
        }

    # Class 4002: HTTP Activity
    if "HTTP" in proto or sink.type.lower() in ("http", "https"):
        url = sink.path or sink.request
        return {
            "metadata": metadata,
            "time": time_ms,
            "severity_id": sev_id,
            "severity": sev_name,
            "status_id": 1,
            "status": "Success",
            "category_uid": 4,
            "category_name": "Network Activity",
            "class_uid": 4002,
            "class_name": "HTTP Activity",
            "activity_id": 1,
            "activity_name": "Request",
            "type_uid": 400201,
            "type_name": "HTTP Activity: Request",
            "http_request": {
                "http_method": sink.method or "GET",
                "url": {"url_string": url},
                "headers": [{"name": k, "value": v} for k, v in sink.headers.items()] if sink.headers else [],
            },
            "dst_endpoint": {
                "domain": sink.sni,
            },
            "tls": {
                "ja3_fingerprint": sink.ja3,
                "sni": sink.sni,
            } if sink.ja3 or sink.sni else None,
            "raw_data": sink.to_dict(),
        }

    # Class 4001: General Network Activity
    return {
        "metadata": metadata,
        "time": time_ms,
        "severity_id": sev_id,
        "severity": sev_name,
        "status_id": 1,
        "status": "Success",
        "category_uid": 4,
        "category_name": "Network Activity",
        "class_uid": 4001,
        "class_name": "Network Activity",
        "activity_id": 1,
        "activity_name": "Open",
        "type_uid": 400101,
        "type_name": "Network Activity: Open",
        "connection_info": {
            "protocol_name": sink.type.upper(),
            "direction": "Outbound",
        },
        "traffic": {
            "bytes": sink.bytes,
        },
        "raw_data": sink.to_dict(),
    }


def _build_security_finding(verdict: dict[str, Any]) -> dict[str, Any]:
    """Generates an OCSF Security Finding (Class 2001) from an analysis verdict."""
    score = int(verdict.get("score", 0))
    threat_level = str(verdict.get("threat_level", "clean")).lower()
    sev_id, sev_name = SEVERITY_MAP.get(threat_level, (1, "Informational"))
    if score >= 85:
        sev_id, sev_name = 5, "Critical"
    elif score >= 60:
        sev_id, sev_name = 4, "High"
    elif score >= 30:
        sev_id, sev_name = 3, "Medium"

    now_dt = datetime.datetime.now(datetime.timezone.utc)
    time_ms = int(now_dt.timestamp() * 1000)

    attacks = []
    techniques_list = (
        verdict.get("mitreTechniques")
        or verdict.get("mitre_techniques")
        or verdict.get("mitre_matrix")
        or verdict.get("mitre_attack")
        or []
    )
    for mitre in techniques_list:
        if isinstance(mitre, dict):
            tid = mitre.get("id") or mitre.get("technique_id", "")
            tname = mitre.get("name") or mitre.get("technique_name", "")
            attacks.append({
                "tactic": {"name": mitre.get("tactic", "Unknown")},
                "technique": {"uid": tid, "name": tname},
            })

    return {
        "metadata": {
            "version": OCSF_VERSION,
            "product": PRODUCT_INFO,
            "profiles": ["security_control"],
            "event_code": "malware_verdict",
        },
        "time": time_ms,
        "severity_id": sev_id,
        "severity": sev_name,
        "status_id": 1,
        "status": "Success",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200101,
        "type_name": "Security Finding: Create",
        "finding_info": {
            "title": f"Malware Analysis Verdict: {verdict.get('threat_level', 'Unknown').upper()} (Score: {score}/100)",
            "desc": verdict.get("summary", "Automated dynamic analysis completed in OpenWare sandbox"),
            "types": ["Malware Detection", "Sandbox Detonation"],
        },
        "risk_score": score,
        "attacks": attacks,
        "raw_data": verdict,
    }


def events_to_ocsf(
    events: list[GuestEvent],
    sinks: list[NetworkSinkEntry],
    verdict: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Converts a collection of events, network sinks, and verdict into OCSF v1.1.0 records."""
    records: list[dict[str, Any]] = []

    if verdict:
        records.append(_build_security_finding(verdict))

    for ev in events:
        try:
            records.append(_normalize_guest_event(ev))
        except Exception as exc:
            logger.debug(f"Failed to normalize guest event to OCSF: {exc}")

    for sink in sinks:
        try:
            records.append(_normalize_network_sink(sink))
        except Exception as exc:
            logger.debug(f"Failed to normalize network sink to OCSF: {exc}")

    return records


def events_to_ocsf_ndjson(
    events: list[GuestEvent],
    sinks: list[NetworkSinkEntry],
    verdict: dict[str, Any] | None = None,
) -> str:
    """Serializes OCSF records to Newline Delimited JSON (NDJSON)."""
    records = events_to_ocsf(events, sinks, verdict)
    return "\n".join(json.dumps(r, separators=(",", ":")) for r in records)

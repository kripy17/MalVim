"""MalVim Telemetry Event Models and Deserialization Engine.

Strictly follows MalVim Event Schema (docs/ARCHITECTURE.md Section 4).
Used across virtio-serial stream, syscall parser, and REST/SSE API.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.telemetry.models")


@dataclass
class ActorInfo:
    """Attributes of the executing process causing the telemetry event."""

    pid: int = 0
    ppid: int = 0
    exe: str = ""
    cmdline: str = ""
    uid: int = 0
    gid: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActorInfo:
        return cls(
            pid=int(data.get("pid", 0)),
            ppid=int(data.get("ppid", 0)),
            exe=str(data.get("exe", "")),
            cmdline=str(data.get("cmdline", "")),
            uid=int(data.get("uid", 0)),
            gid=int(data.get("gid", 0)),
        )


@dataclass
class NetworkSinkEntry:
    """Network transaction captured by synthetic sink or PCAP parser."""

    id: str
    timestamp: str
    relative_sec: float = 0.0
    type: str = "raw_tcp"  # dns, http, https, raw_tcp
    request: str = ""
    response: str = ""
    pid: int = 0
    bytes: int = 0
    status: str = "intercepted"  # intercepted, sinked, blocked
    ids_alerts: list[dict[str, Any]] = field(default_factory=list)
    tls_decrypted: bool = False
    sni: str = ""
    ja3: str = ""
    ja3_string: str = ""
    request_body: str | None = None
    response_body: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    method: str = ""
    path: str = ""
    threat_score: int = 0
    ioc_type: str = ""
    process_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NetworkSinkEntry:
        return cls(
            id=str(data.get("id", "")),
            timestamp=str(data.get("timestamp", "")),
            relative_sec=float(data.get("relative_sec", 0.0)),
            type=str(data.get("type", "raw_tcp")),
            request=str(data.get("request", "")),
            response=str(data.get("response", "")),
            pid=int(data.get("pid", 0)),
            bytes=int(data.get("bytes", 0)),
            status=str(data.get("status", "intercepted")),
            ids_alerts=list(data.get("ids_alerts", [])),
            tls_decrypted=bool(data.get("tls_decrypted", False)),
            sni=str(data.get("sni", "")),
            ja3=str(data.get("ja3", "")),
            ja3_string=str(data.get("ja3_string", "")),
            request_body=data.get("request_body"),
            response_body=data.get("response_body"),
            headers=dict(data.get("headers", {})),
            response_headers=dict(data.get("response_headers", {})),
            method=str(data.get("method", "")),
            path=str(data.get("path", "")),
            threat_score=int(data.get("threat_score", 0)),
            ioc_type=str(data.get("ioc_type", "")),
            process_name=str(data.get("process_name", "")),
        )


@dataclass
class EventTarget:
    """Target object affected by the event (file, socket, process, dns, signature, memory)."""

    type: str = "system"
    path: str | None = None
    addr: str | None = None
    port: int | None = None
    protocol: str | None = None
    domain: str | None = None
    query_type: str | None = None
    rule: str | None = None
    description: str | None = None
    strings: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EventTarget:
        details = dict(data.get("details", {}))
        for k, v in data.items():
            if k not in (
                "type", "path", "addr", "port", "protocol", "domain",
                "query_type", "rule", "description", "strings", "details"
            ):
                details[k] = v
        strings = list(data.get("strings", details.get("strings", [])))
        if strings and "strings" not in details:
            details["strings"] = strings
        return cls(
            type=str(data.get("type", "system")),
            path=data.get("path"),
            addr=data.get("addr"),
            port=int(data["port"]) if data.get("port") is not None else None,
            protocol=data.get("protocol"),
            domain=data.get("domain"),
            query_type=data.get("query_type"),
            rule=data.get("rule"),
            description=data.get("description"),
            strings=strings,
            details=details,
        )


@dataclass
class GuestEvent:
    """Normalized telemetry event emitted by in-guest agents or host taps."""

    session_id: str
    seq: int = 0
    timestamp_ns: int = field(default_factory=time.time_ns)
    relative_sec: float = 0.0
    category: str = "system"  # system, process, file, network, security, syscall
    action: str = "ready"  # execve, fork, exit, open, write, unlink, connect, dns_query
    actor: ActorInfo = field(default_factory=ActorInfo)
    target: EventTarget | None = None
    tags: list[str] = field(default_factory=list)
    severity: str = "info"  # clean, info, suspicious, malicious
    source: str = "virtio_serial"

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        d = asdict(self)
        # Drop None target values for clean wire serialization
        if self.target is None:
            d["target"] = None
        else:
            target_details = (
                self.target.get("details")
                if isinstance(self.target, dict)
                else getattr(self.target, "details", None)
            )
            if target_details:
                d["details"] = target_details
        return d

    def to_json(self) -> str:
        """Serialize event to single-line JSON string."""
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, Any], default_session_id: str = "") -> GuestEvent:
        """Create GuestEvent instance from parsed dictionary."""
        actor_data = data.get("actor", {})
        actor = ActorInfo.from_dict(actor_data) if isinstance(actor_data, dict) else ActorInfo()

        target_data = data.get("target")
        target = EventTarget.from_dict(target_data) if isinstance(target_data, dict) else None
        if target is None and isinstance(data.get("details"), dict):
            target = EventTarget(type="system", details=dict(data["details"]))
        elif target is not None and isinstance(data.get("details"), dict):
            for k, v in data["details"].items():
                if k not in target.details:
                    target.details[k] = v

        category = str(data.get("category", ""))
        action = str(data.get("action", ""))
        if not category and "type" in data:
            type_val = str(data["type"])
            if ":" in type_val:
                category, action = type_val.split(":", 1)
            else:
                category = type_val
        if not category:
            category = "system"
        if not action:
            action = "unknown"

        return cls(
            session_id=str(data.get("session_id", default_session_id)),
            seq=int(data.get("seq", 0)),
            timestamp_ns=int(data.get("timestamp_ns", time.time_ns())),
            relative_sec=float(data.get("relative_sec", 0.0)),
            category=category,
            action=action,
            actor=actor,
            target=target,
            tags=list(data.get("tags", [])),
            severity=str(data.get("severity", "info")),
            source=str(data.get("source", "virtio_serial")),
        )

    @classmethod
    def from_json_line(
        cls,
        line: str,
        session_id: str,
        default_seq: int = 0,
        start_time_ns: int | None = None,
    ) -> GuestEvent:
        """Parse raw newline-delimited JSON safely without crashing."""
        stripped = line.strip()
        if not stripped:
            return cls(
                session_id=session_id,
                seq=default_seq,
                category="system",
                action="empty_line",
                severity="info",
            )

        try:
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("JSON root must be an object")

            event = cls.from_dict(parsed, default_session_id=session_id)
            if event.seq == 0 and default_seq != 0:
                event.seq = default_seq

            if start_time_ns and event.relative_sec == 0.0:
                elapsed = max(0, event.timestamp_ns - start_time_ns)
                event.relative_sec = round(elapsed / 1_000_000_000.0, 3)

            return event

        except Exception as err:
            logger.warning("Malformed telemetry line rejected: %s (error: %s)", stripped[:100], err)
            return cls(
                session_id=session_id,
                seq=default_seq,
                category="system",
                action="malformed_telemetry",
                target=EventTarget(type="system", details={"raw": stripped[:200], "error": str(err)}),
                severity="info",
                source="virtio_serial",
            )

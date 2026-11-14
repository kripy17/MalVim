"""MalVim Scriptable C2 Responder (Milestone v1.9 / Master Phase 13).

Provides dynamic, scriptable command-and-control response rules, allowing analysts
to craft custom stager payloads, shellcode injection stubs, sleep taskings, and
heartbeat acknowledgments for emulating adversary infrastructure.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.network.c2_responder")

# Standard benign x86 / x64 stub (NOPs + xor eax, eax + ret)
DEFAULT_BENIGN_STAGER_B64 = base64.b64encode(b"\x90\x90\x90\x90\x31\xc0\xc3").decode("ascii")


@dataclass
class C2Rule:
    """Configurable rule matching incoming C2 requests and returning staged replies."""

    id: str
    name: str
    protocol: str = "http"  # "http", "https", "dns", "all"
    method: str = "*"  # "GET", "POST", "*"
    path_pattern: str = "^/.*$"  # Regex pattern for path / URI
    query_pattern: str = ""
    body_regex: str = ""
    headers_match: dict[str, str] = field(default_factory=dict)
    status_code: int = 200
    response_headers: dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})
    response_body: str = '{"status":"ok","sink":"malvim"}'
    is_base64: bool = False
    delay_ms: int = 0
    enabled: bool = True
    hit_count: int = 0
    created_at_iso: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> C2Rule:
        return cls(
            id=data.get("id") or str(uuid.uuid4())[:8],
            name=data.get("name", "Custom Rule"),
            protocol=data.get("protocol", "http"),
            method=data.get("method", "*"),
            path_pattern=data.get("path_pattern", "^/.*$"),
            query_pattern=data.get("query_pattern", ""),
            body_regex=data.get("body_regex", ""),
            headers_match=data.get("headers_match") or {},
            status_code=int(data.get("status_code", 200)),
            response_headers=data.get("response_headers") or {"Content-Type": "application/json"},
            response_body=data.get("response_body", '{"status":"ok","sink":"malvim"}'),
            is_base64=bool(data.get("is_base64", False)),
            delay_ms=int(data.get("delay_ms", 0)),
            enabled=bool(data.get("enabled", True)),
            hit_count=int(data.get("hit_count", 0)),
            created_at_iso=data.get("created_at_iso") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )


@dataclass
class C2Interaction:
    """Historical record of an intercepted and script-answered C2 flow."""

    id: str
    timestamp_iso: str
    relative_sec: float
    protocol: str
    method: str
    path: str
    client_ip: str
    matched_rule_id: str
    matched_rule_name: str
    status_code: int
    bytes_sent: int
    request_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Predefined built-in C2 response templates
C2_TEMPLATES: dict[str, dict[str, Any]] = {
    "cobalt_strike_stager": {
        "name": "Cobalt Strike x86 Stager Stub",
        "protocol": "http",
        "method": "GET",
        "path_pattern": r"^/[a-zA-Z0-9]{4}$",
        "status_code": 200,
        "response_headers": {
            "Server": "Apache",
            "Content-Type": "application/octet-stream",
            "Content-Disposition": "attachment; filename=stager.bin",
        },
        "response_body": DEFAULT_BENIGN_STAGER_B64,
        "is_base64": True,
        "delay_ms": 50,
    },
    "kill_sleep_task": {
        "name": "Beacon Kill / Sleep Tasking",
        "protocol": "http",
        "method": "POST",
        "path_pattern": r"^/(beacon|tasks|c2|poll|gate).*",
        "status_code": 200,
        "response_headers": {
            "Content-Type": "application/json",
            "Server": "nginx",
        },
        "response_body": '{"task":"sleep","interval":3600,"jitter":0,"terminate":false}',
        "is_base64": False,
        "delay_ms": 0,
    },
    "generic_shellcode_inject": {
        "name": "Generic Shellcode Inject Payload",
        "protocol": "http",
        "method": "GET",
        "path_pattern": r"^/.*\.(bin|dat|raw|ico)$",
        "status_code": 200,
        "response_headers": {
            "Content-Type": "application/octet-stream",
        },
        "response_body": DEFAULT_BENIGN_STAGER_B64,
        "is_base64": True,
        "delay_ms": 100,
    },
    "mock_200_ok": {
        "name": "Standard Mock 200 OK Heartbeat",
        "protocol": "all",
        "method": "*",
        "path_pattern": r"^/.*$",
        "status_code": 200,
        "response_headers": {
            "Content-Type": "application/json",
            "Server": "nginx/1.22.0",
        },
        "response_body": '{"status":"ok","sink":"malvim","code":200}',
        "is_base64": False,
        "delay_ms": 0,
    },
}


class C2Responder:
    """Manages active C2 rules and matches client queries against scripted responses."""

    def __init__(self, session_id: str = "") -> None:
        self.session_id = session_id
        self.rules: list[C2Rule] = []
        self.activity_log: list[C2Interaction] = []
        self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Initialize standard baseline rules from templates."""
        for tpl_id, tpl in C2_TEMPLATES.items():
            rule = C2Rule.from_dict({
                "id": tpl_id,
                **tpl,
                "enabled": True if tpl_id == "mock_200_ok" else False,
            })
            self.rules.append(rule)

    def get_rules(self) -> list[C2Rule]:
        """Return all registered rules."""
        return list(self.rules)

    def add_rule(self, rule: C2Rule) -> C2Rule:
        """Add or overwrite a rule."""
        self.rules = [r for r in self.rules if r.id != rule.id]
        self.rules.insert(0, rule)  # prepend for higher priority
        return rule

    def update_rule(self, rule_id: str, updates: dict[str, Any]) -> C2Rule | None:
        """Update fields of an existing rule."""
        for i, r in enumerate(self.rules):
            if r.id == rule_id:
                data = r.to_dict()
                data.update(updates)
                new_rule = C2Rule.from_dict(data)
                self.rules[i] = new_rule
                return new_rule
        return None

    def delete_rule(self, rule_id: str) -> bool:
        """Remove a rule by ID."""
        initial_len = len(self.rules)
        self.rules = [r for r in self.rules if r.id != rule_id]
        return len(self.rules) < initial_len

    def get_rule(self, rule_id: str) -> C2Rule | None:
        """Find a rule by ID."""
        for r in self.rules:
            if r.id == rule_id:
                return r
        return None

    def match(
        self,
        protocol: str,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        client_ip: str = "127.0.0.1",
        start_time: float = 0.0,
    ) -> tuple[int, dict[str, str], bytes, int] | None:
        """Evaluate incoming request against active rules in priority order.

        Returns (status_code, response_headers, body_bytes, delay_ms) or None.
        """
        method_upper = method.upper()
        proto_lower = protocol.lower()

        for rule in self.rules:
            if not rule.enabled:
                continue

            # 1. Match protocol
            if rule.protocol != "all" and rule.protocol.lower() not in proto_lower:
                continue

            # 2. Match method
            if rule.method != "*" and rule.method.upper() != method_upper:
                continue

            # 3. Match path regex
            if rule.path_pattern:
                try:
                    if not re.search(rule.path_pattern, path, re.IGNORECASE):
                        continue
                except Exception:
                    continue

            # 4. Match headers
            if rule.headers_match:
                header_mismatch = False
                for hk, hv in rule.headers_match.items():
                    actual_val = headers.get(hk.lower(), "")
                    if hv.lower() not in actual_val.lower():
                        header_mismatch = True
                        break
                if header_mismatch:
                    continue

            # 5. Match body regex
            if rule.body_regex and body:
                try:
                    body_text = body.decode("utf-8", errors="replace")
                    if not re.search(rule.body_regex, body_text, re.IGNORECASE):
                        continue
                except Exception:
                    continue

            # Rule Matched!
            rule.hit_count += 1
            resp_body_bytes: bytes = b""
            if rule.is_base64:
                try:
                    resp_body_bytes = base64.b64decode(rule.response_body)
                except Exception:
                    resp_body_bytes = rule.response_body.encode("utf-8")
            else:
                resp_body_bytes = rule.response_body.encode("utf-8")

            # Record interaction
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            rel_sec = round(time.time() - start_time, 2) if start_time > 0 else 0.0
            interaction = C2Interaction(
                id=str(uuid.uuid4())[:8],
                timestamp_iso=now_iso,
                relative_sec=rel_sec,
                protocol=protocol,
                method=method,
                path=path,
                client_ip=client_ip,
                matched_rule_id=rule.id,
                matched_rule_name=rule.name,
                status_code=rule.status_code,
                bytes_sent=len(resp_body_bytes),
                request_snippet=f"{method} {path}",
            )
            self.activity_log.append(interaction)
            logger.info("C2 Rule '%s' matched request %s %s from %s", rule.name, method, path, client_ip)

            return (rule.status_code, dict(rule.response_headers), resp_body_bytes, rule.delay_ms)

        return None


# Global registry per session
_session_c2_responders: dict[str, C2Responder] = {}


def get_c2_responder(session_id: str = "") -> C2Responder:
    """Retrieve or instantiate C2 responder for a session."""
    key = session_id or "default"
    if key not in _session_c2_responders:
        _session_c2_responders[key] = C2Responder(session_id=key)
    return _session_c2_responders[key]

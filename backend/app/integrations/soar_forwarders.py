"""Outbound SIEM & SOAR Telemetry Forwarder Dispatcher.

Dispatches normalized OpenWare telemetry and incident cases to external enterprise
security platforms: Elasticsearch/OpenSearch, Splunk HEC, Wazuh, TheHive, and signed webhooks.
Includes validation and zero-network dry-run execution.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse
import time

import httpx

from ..core.config import settings
from ..telemetry.ecs_normalizer import events_to_ecs
from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.integrations.soar_forwarders")

SUPPORTED_TARGETS = ("elasticsearch", "opensearch", "splunk", "sentinel", "cortex", "wazuh", "thehive", "webhook")


_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
})


def _is_restricted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is loopback, link-local/metadata, private RFC1918/ULA, multicast, or unspecified."""
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_private
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def _private_siem_targets_allowed() -> bool:
    return bool(
        settings.ALLOW_PRIVATE_SIEM_TARGETS
        or os.environ.get("MALVIM_ALLOW_PRIVATE_SIEM_TARGETS", "0").lower() in ("true", "1", "yes")
    )


def _validate_url(url: str) -> None:
    """Validates HTTP/HTTPS URL and blocks SSRF targets (loopback, metadata, private IPs) by default."""
    parsed = urlparse(url)
    if not (parsed.scheme in ("http", "https") and parsed.netloc and parsed.hostname):
        raise ValueError(f"Invalid URL: {url}. Must be http:// or https://")

    if _private_siem_targets_allowed():
        return

    hostname = (parsed.hostname or "").strip().strip("[]").lower()
    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise ValueError(
            f"Blocked SIEM destination '{hostname}': loopback and metadata hosts are forbidden "
            "(set MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=true to opt in)."
        )

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_restricted_ip(ip_literal):
            raise ValueError(
                f"Blocked SIEM destination '{hostname}': loopback, link-local, or private IP addresses are forbidden "
                "(set MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=true to opt in)."
            )
        return

    # Resolve hostname if DNS is available; reject if any A/AAAA record resolves to restricted space
    try:
        addr_infos = socket.getaddrinfo(hostname, None)
        for info in addr_infos:
            resolved_ip_raw = info[4][0].split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(resolved_ip_raw)
            except ValueError:
                continue
            if _is_restricted_ip(resolved_ip):
                raise ValueError(
                    f"Blocked SIEM destination '{hostname}' -> {resolved_ip}: private/loopback/metadata resolution is forbidden "
                    "(set MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=true to opt in)."
                )
    except socket.gaierror:
        # Unresolvable synthetic/air-gapped hostnames fail cleanly on real connect; allow dry-run validation
        pass


def _format_elasticsearch_bulk(events_ecs: list[dict[str, Any]], index_name: str) -> str:
    """Generates NDJSON body for Elasticsearch/OpenSearch _bulk API."""
    lines = []
    meta = json.dumps({"index": {"_index": index_name}})
    for ev in events_ecs:
        lines.append(meta)
        lines.append(json.dumps(ev))
    return "\n".join(lines) + "\n"


def _format_thehive_alert(session_data: dict[str, Any]) -> dict[str, Any]:
    """Generates TheHive 4/5 alert payload."""
    sample = session_data.get("sample", {})
    verdict = session_data.get("verdict", {})
    score = int(verdict.get("score", 0))
    threat_level = str(verdict.get("verdict", "CLEAN")).upper()

    severity = 3 if score >= 75 else (2 if score >= 40 else 1)
    artifacts = []

    # Hashes
    hashes = sample.get("hashes", {})
    if hashes.get("sha256"):
        artifacts.append({"dataType": "hash", "data": hashes["sha256"], "message": "Sample SHA-256"})
    if hashes.get("md5"):
        artifacts.append({"dataType": "hash", "data": hashes["md5"], "message": "Sample MD5"})
    if sample.get("name"):
        artifacts.append({"dataType": "filename", "data": sample["name"], "message": "Detonated Sample"})

    # Network IOCs
    iocs = session_data.get("iocs", {}).get("network", [])
    for net in iocs:
        if isinstance(net, dict):
            t = net.get("type", "domain")
            val = net.get("value", "")
            if val:
                dtype = "ip" if t == "ipv4" else ("domain" if t == "domain" else "url")
                artifacts.append({"dataType": dtype, "data": val, "message": f"Network IOC ({net.get('protocol', 'TCP')})"})

    return {
        "title": f"OpenWare Sandbox Alert: {sample.get('name', 'sample.bin')} ({threat_level})",
        "description": (
            f"Automated hypervisor detonation report.\n"
            f"Verdict: {threat_level}\n"
            f"Score: {score}/100\n"
            f"Confidence: {verdict.get('confidence', 1.0)}\n"
            f"Summary: {verdict.get('summary', 'Detonation complete')}"
        ),
        "type": "openware_detonation",
        "source": "OpenWare Sandbox",
        "sourceRef": session_data.get("session_id", "sess_unknown"),
        "severity": severity,
        "artifacts": artifacts,
    }


def _format_sentinel_records(session_data: dict[str, Any], ecs_docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generates Azure Log Analytics Data Collector JSON schema records."""
    sample = session_data.get("sample", {})
    verdict = session_data.get("verdict", {})
    session_id = session_data.get("session_id", "sess_unknown")
    sample_name = sample.get("name", "sample.bin")
    sample_sha = sample.get("hashes", {}).get("sha256", "")
    score = int(verdict.get("score", 0))
    v_text = str(verdict.get("verdict", "CLEAN")).upper()

    records: list[dict[str, Any]] = []
    for doc in ecs_docs:
        ts = doc.get("@timestamp") or datetime.now(timezone.utc).isoformat()
        records.append({
            "TimeGenerated": ts,
            "Computer": "openware-sandbox",
            "SessionId": session_id,
            "EventType": doc.get("event", {}).get("action") or doc.get("event", {}).get("category", "process"),
            "ProcessName": doc.get("process", {}).get("name") or doc.get("process", {}).get("executable") or "",
            "CommandLine": doc.get("process", {}).get("command_line") or "",
            "DestinationIP": doc.get("destination", {}).get("ip") or "",
            "DestinationPort": doc.get("destination", {}).get("port") or 0,
            "Verdict": v_text,
            "ThreatScore": score,
            "TargetSample": sample_name,
            "SampleSHA256": sample_sha,
        })

    if not records:
        records.append({
            "TimeGenerated": datetime.now(timezone.utc).isoformat(),
            "Computer": "openware-sandbox",
            "SessionId": session_id,
            "EventType": "session_summary",
            "ProcessName": sample_name,
            "CommandLine": "",
            "DestinationIP": "",
            "DestinationPort": 0,
            "Verdict": v_text,
            "ThreatScore": score,
            "TargetSample": sample_name,
            "SampleSHA256": sample_sha,
        })
    return records


def _format_cortex_incident(session_data: dict[str, Any]) -> dict[str, Any]:
    """Generates Palo Alto Cortex XSOAR /incident payload."""
    sample = session_data.get("sample", {})
    verdict = session_data.get("verdict", {})
    score = int(verdict.get("score", 0))
    threat_level = str(verdict.get("verdict", "CLEAN")).upper()
    severity = 3 if score >= 75 else (2 if score >= 40 else 1)

    artifacts = []
    hashes = sample.get("hashes", {})
    if hashes.get("sha256"):
        artifacts.append({"type": "File SHA256", "value": hashes["sha256"]})
    if hashes.get("md5"):
        artifacts.append({"type": "File MD5", "value": hashes["md5"]})

    for net in session_data.get("iocs", {}).get("network", []):
        if isinstance(net, dict) and net.get("value"):
            artifacts.append({"type": net.get("type", "Network IOC"), "value": net["value"]})

    return {
        "name": f"OpenWare Detonation Alert: {sample.get('name', 'sample.bin')} ({threat_level})",
        "type": "Malware Analysis",
        "severity": severity,
        "details": (
            f"OpenWare Sandbox Automated Detonation Report.\n"
            f"Verdict: {threat_level}\n"
            f"Threat Score: {score}/100\n"
            f"Confidence: {verdict.get('confidence', 1.0)}\n"
            f"Summary: {verdict.get('summary', 'Detonation complete')}"
        ),
        "occurred": datetime.now(timezone.utc).isoformat(),
        "customFields": {
            "openware_session_id": session_data.get("session_id", "sess_unknown"),
            "openware_threat_score": score,
            "openware_verdict": threat_level,
            "openware_sample_name": sample.get("name", "sample.bin"),
            "openware_artifacts": artifacts,
        },
    }


def _format_wazuh_alert(session_data: dict[str, Any]) -> dict[str, Any]:
    """Generates Wazuh custom alert payload."""
    verdict = session_data.get("verdict", {})
    score = int(verdict.get("score", 0))
    level = 12 if score >= 75 else (8 if score >= 40 else 3)
    return {
        "rule": {
            "id": "100200",
            "level": level,
            "description": f"OpenWare Sandbox Detonation: {verdict.get('verdict', 'CLEAN')}",
            "groups": ["openware", "sandbox", "malware"],
        },
        "data": {
            "session_id": session_data.get("session_id"),
            "sample": session_data.get("sample"),
            "verdict": verdict,
            "iocs": session_data.get("iocs"),
        },
    }


def forward_session_telemetry(
    session_data: dict[str, Any],
    target: str,
    config: dict[str, Any],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Dispatches normalized session telemetry to external enterprise SIEM/SOAR platforms."""
    target = target.lower()
    if target not in SUPPORTED_TARGETS:
        raise ValueError(f"Unsupported forwarder target: '{target}'. Supported: {', '.join(SUPPORTED_TARGETS)}")

    endpoint = config.get("endpoint", "").strip()
    if not endpoint:
        raise ValueError(f"Endpoint URL is required for {target} forwarding")
    _validate_url(endpoint)

    api_key = config.get("api_key", "").strip()
    secret = config.get("secret", "").strip()
    index_name = config.get("index_name", "openware-events").strip()

    # Normalize events into ECS
    raw_events = session_data.get("timeline", session_data.get("events", []))
    raw_sinks = session_data.get("network_sinks", [])
    ev_models = [GuestEvent.from_dict(e) if isinstance(e, dict) else e for e in raw_events]
    sink_models = [NetworkSinkEntry.from_dict(s) if isinstance(s, dict) else s for s in raw_sinks]
    ecs_docs = events_to_ecs(ev_models, sink_models, verdict=session_data.get("verdict"))

    headers: dict[str, str] = {}
    content_type = "application/json"
    body: str = ""

    start_time = time.perf_counter()

    if target in ("elasticsearch", "opensearch"):
        if not endpoint.rstrip("/").endswith("/_bulk"):
            endpoint = f"{endpoint.rstrip('/')}/_bulk"
        content_type = "application/x-ndjson"
        body = _format_elasticsearch_bulk(ecs_docs, index_name)
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"

    elif target == "splunk":
        if not endpoint.rstrip("/").endswith("/services/collector/event"):
            endpoint = f"{endpoint.rstrip('/')}/services/collector/event"
        if not api_key:
            raise ValueError("Splunk HEC requires an api_key (HEC token)")
        headers["Authorization"] = f"Splunk {api_key}"
        # Splunk HEC JSON
        splunk_events = [
            {"event": doc, "sourcetype": "openware:sandbox", "source": "openware_hypervisor"}
            for doc in ecs_docs
        ]
        body = "\n".join(json.dumps(ev) for ev in splunk_events)

    elif target == "sentinel":
        if api_key:
            headers["Authorization"] = api_key if api_key.startswith("Bearer ") else f"Bearer {api_key}"
        elif secret:
            headers["Authorization"] = f"SharedKey {secret}"
        if not headers.get("Log-Type"):
            headers["Log-Type"] = "OpenWareDetonation"
        body = json.dumps(_format_sentinel_records(session_data, ecs_docs))

    elif target == "cortex":
        if not endpoint.rstrip("/").endswith("/incident"):
            endpoint = f"{endpoint.rstrip('/')}/incident"
        if api_key:
            headers["Authorization"] = api_key
        body = json.dumps(_format_cortex_incident(session_data))

    elif target == "thehive":
        if not endpoint.rstrip("/").endswith(("/api/v1/alert", "/api/alert")):
            endpoint = f"{endpoint.rstrip('/')}/api/v1/alert"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = json.dumps(_format_thehive_alert(session_data))

    elif target == "wazuh":
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        body = json.dumps(_format_wazuh_alert(session_data))

    elif target == "webhook":
        content_bytes = json.dumps(session_data).encode("utf-8")
        body = content_bytes.decode("utf-8")
        headers["X-OpenWare-Event"] = "sandbox.detonation.completed"
        if secret:
            sig = hmac.new(secret.encode("utf-8"), content_bytes, hashlib.sha256).hexdigest()
            headers["X-OpenWare-Signature"] = f"sha256={sig}"

    headers["Content-Type"] = content_type

    payload_size = len(body.encode("utf-8"))
    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
    now_iso = datetime.now(timezone.utc).isoformat()

    if dry_run:
        masked_headers = dict(headers)
        if "Authorization" in masked_headers:
            masked_headers["Authorization"] = masked_headers["Authorization"][:12] + "..."
        return {
            "success": True,
            "dry_run": True,
            "target": target,
            "endpoint": endpoint,
            "status_code": 200,
            "delivered_at": now_iso,
            "elapsed_ms": elapsed_ms,
            "headers": masked_headers,
            "payload_size_bytes": payload_size,
            "events_count": len(ecs_docs),
            "preview": body[:1000] + ("..." if len(body) > 1000 else ""),
        }

    # Live delivery (disable redirects to prevent redirect-based SSRF)
    try:
        with httpx.Client(timeout=15.0, follow_redirects=False) as client:
            resp = client.post(endpoint, content=body, headers=headers)
            resp.raise_for_status()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return {
                "success": True,
                "dry_run": False,
                "target": target,
                "endpoint": endpoint,
                "status_code": resp.status_code,
                "delivered_at": now_iso,
                "elapsed_ms": elapsed_ms,
                "response_text": resp.text[:500],
                "payload_size_bytes": payload_size,
                "preview": body[:1000] + ("..." if len(body) > 1000 else ""),
            }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        logger.error("Failed to forward telemetry to %s at %s: %s", target, endpoint, exc)
        return {
            "success": False,
            "dry_run": False,
            "target": target,
            "endpoint": endpoint,
            "status_code": getattr(getattr(exc, "response", None), "status_code", 500),
            "delivered_at": now_iso,
            "elapsed_ms": elapsed_ms,
            "error": str(exc),
            "payload_size_bytes": payload_size,
            "preview": body[:1000] + ("..." if len(body) > 1000 else ""),
        }

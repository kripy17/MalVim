"""MISP 2.4 Threat Intelligence Event Exporter.

Transforms OpenWare analysis reports, IOCs, and MITRE ATT&CK techniques
into compliant MISP 2.4 JSON event structures.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from .ioc_normalizer import (
    normalize_dropped_artifacts,
    normalize_mitre_techniques,
    normalize_network_iocs,
)

logger = logging.getLogger("malvim.reporting.misp_exporter")


def export_misp_event(session_data: dict[str, Any]) -> dict[str, Any]:
    """Generates a MISP 2.4 Event dictionary from OpenWare session data."""
    now = datetime.now(timezone.utc)
    date_str = now.strftime("%Y-%m-%d")
    session_id = session_data.get("session_id", "sess_unknown")

    sample = session_data.get("sample", {})
    sample_name = sample.get("name", "sample.bin")
    hashes = sample.get("hashes", {})
    sha256 = hashes.get("sha256", "")
    md5 = hashes.get("md5", "")
    size_bytes = sample.get("size_bytes", 0)

    verdict_info = session_data.get("verdict", {})
    score = int(verdict_info.get("score", 0))
    threat_level = str(verdict_info.get("verdict", "CLEAN")).upper()

    # Threat level mapping in MISP: 1=High, 2=Medium, 3=Low, 4=Undefined
    if score >= 75 or threat_level == "MALICIOUS":
        threat_level_id = "1"
    elif score >= 40 or threat_level == "SUSPICIOUS":
        threat_level_id = "2"
    elif score > 0:
        threat_level_id = "3"
    else:
        threat_level_id = "4"

    attributes: list[dict[str, Any]] = []

    # 1. Sample Attributes
    if sha256:
        attributes.append({
            "uuid": str(uuid.uuid4()),
            "type": "sha256",
            "category": "Payload delivery",
            "value": sha256,
            "to_ids": True,
            "comment": f"Sample SHA-256 for {sample_name}",
        })

    if md5:
        attributes.append({
            "uuid": str(uuid.uuid4()),
            "type": "md5",
            "category": "Payload delivery",
            "value": md5,
            "to_ids": True,
            "comment": f"Sample MD5 for {sample_name}",
        })

    if sample_name:
        attributes.append({
            "uuid": str(uuid.uuid4()),
            "type": "filename",
            "category": "Payload delivery",
            "value": sample_name,
            "to_ids": False,
            "comment": "Detonated sample file name",
        })

    if size_bytes:
        attributes.append({
            "uuid": str(uuid.uuid4()),
            "type": "size-in-bytes",
            "category": "Payload delivery",
            "value": str(size_bytes),
            "to_ids": False,
            "comment": "Sample binary byte size",
        })

    # 2. Normalized Network IOC Attributes (iocs + network_sinks, excluding sandbox noise)
    for net in normalize_network_iocs(session_data):
        if net.ioc_type in ("ipv4", "ipv6"):
            attr_type = "ip-dst"
        elif net.ioc_type == "url":
            attr_type = "url"
        elif net.ioc_type == "ja3":
            attr_type = "ja3-fingerprint-md5"
        else:
            attr_type = "domain"

        attributes.append({
            "uuid": str(uuid.uuid4()),
            "type": attr_type,
            "category": "Network activity",
            "value": net.value,
            "to_ids": True,
            "comment": f"{net.context} ({net.protocol})",
        })

    # 3. Dropped Files Attributes
    for art in normalize_dropped_artifacts(session_data, primary_sha256=sha256):
        d_label = art.path or art.name or "dropped_artifact"
        if art.sha256:
            attributes.append({
                "uuid": str(uuid.uuid4()),
                "type": "sha256",
                "category": "Artifacts dropped",
                "value": art.sha256,
                "to_ids": True,
                "comment": f"Dropped artifact hash ({d_label})",
            })
        if art.md5:
            attributes.append({
                "uuid": str(uuid.uuid4()),
                "type": "md5",
                "category": "Artifacts dropped",
                "value": art.md5,
                "to_ids": True,
                "comment": f"Dropped artifact MD5 ({d_label})",
            })
        if art.name:
            attributes.append({
                "uuid": str(uuid.uuid4()),
                "type": "filename",
                "category": "Artifacts dropped",
                "value": art.name,
                "to_ids": False,
                "comment": f"Dropped artifact path: {art.path or art.name}",
            })

    # 4. Tags (MITRE ATT&CK & Verdict)
    tags: list[dict[str, str]] = [
        {"name": f"openware:verdict=\"{threat_level}\""},
        {"name": f"openware:score=\"{score}\""},
    ]

    for tid, tname in normalize_mitre_techniques(verdict_info):
        tags.append({"name": f"misp-galaxy:mitre-attack-pattern=\"{tid} - {tname}\""})

    event_payload = {
        "Event": {
            "uuid": str(uuid.uuid4()),
            "info": f"OpenWare Detonation Analysis: {sample_name} (Verdict: {threat_level}, Score: {score}/100)",
            "date": date_str,
            "threat_level_id": threat_level_id,
            "analysis": "2",  # Completed
            "distribution": "0",  # Your organization only
            "published": False,
            "Attribute": attributes,
            "Tag": tags,
        }
    }
    return event_payload


def export_misp_json(session_data: dict[str, Any], indent: int = 2) -> str:
    """Serializes MISP 2.4 Event to formatted JSON string."""
    event = export_misp_event(session_data)
    return json.dumps(event, indent=indent)

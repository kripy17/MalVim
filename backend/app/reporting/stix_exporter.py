"""OASIS STIX 2.1 Threat Intelligence Exporter.

Serializes OpenWare detonation intelligence, IOCs, and MITRE ATT&CK mappings
into compliant STIX 2.1 JSON bundles.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("malvim.reporting.stix_exporter")

STIX_SPEC_VERSION = "2.1"


def _gen_id(stix_type: str, seed: str) -> str:
    """Generates a deterministic STIX UUIDv5 from object type and unique seed."""
    ns = uuid.UUID("a6d8314a-1089-4aa7-b0e4-f75802fcf705")
    return f"{stix_type}--{str(uuid.uuid5(ns, seed))}"


def export_stix_bundle(session_data: dict[str, Any]) -> dict[str, Any]:
    """Transforms session intelligence into an OASIS STIX 2.1 bundle."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    session_id = session_data.get("session_id", "sess_unknown")
    sample = session_data.get("sample", {})
    sample_name = sample.get("name", "malware_sample.bin")
    hashes = sample.get("hashes", {})
    sample_sha256 = hashes.get("sha256", "")
    sample_md5 = hashes.get("md5", "")

    verdict_info = session_data.get("verdict", {})
    score = int(verdict_info.get("score", 0))
    threat_level = str(verdict_info.get("verdict", "clean")).upper()

    objects: list[dict[str, Any]] = []

    # 1. Identity Object: OpenWare Sandbox
    identity_id = _gen_id("identity", "openware-sandbox-engine")
    identity_obj = {
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": identity_id,
        "created": now_iso,
        "modified": now_iso,
        "name": "OpenWare KVM Sandbox",
        "identity_class": "system",
        "sectors": ["defense", "technology"],
    }
    objects.append(identity_obj)

    # 2. Malware Object
    malware_id = _gen_id("malware", f"sample-{sample_sha256 or session_id}")
    is_malicious = score >= 50 or threat_level in ("MALICIOUS", "SUSPICIOUS")
    malware_obj = {
        "type": "malware",
        "spec_version": STIX_SPEC_VERSION,
        "id": malware_id,
        "created": now_iso,
        "modified": now_iso,
        "name": sample_name,
        "is_family": False,
        "malware_types": ["unknown"] if not is_malicious else ["trojan", "ransomware", "dropper"],
        "description": f"Detonation of {sample_name} in OpenWare air-gapped hypervisor (Score: {score}/100, Verdict: {threat_level})",
        "created_by_ref": identity_id,
    }
    objects.append(malware_obj)

    # 3. Indicators & Relationships
    # Primary sample hash indicator
    if sample_sha256:
        ind_id = _gen_id("indicator", f"hash-{sample_sha256}")
        pattern = f"[file:hashes.'SHA-256' = '{sample_sha256}']"
        ind_obj = {
            "type": "indicator",
            "spec_version": STIX_SPEC_VERSION,
            "id": ind_id,
            "created": now_iso,
            "modified": now_iso,
            "name": f"File Hash SHA-256: {sample_sha256[:16]}...",
            "description": f"SHA-256 hash for sample {sample_name}",
            "indicator_types": ["malicious-activity"] if is_malicious else ["anomalous-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now_iso,
            "created_by_ref": identity_id,
        }
        objects.append(ind_obj)

        # Relationship: Indicator indicates Malware
        rel_id = _gen_id("relationship", f"rel-{ind_id}-{malware_id}")
        objects.append({
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": rel_id,
            "created": now_iso,
            "modified": now_iso,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": malware_id,
        })

    # Network IOCs (sinks / iocs)
    iocs_data = session_data.get("iocs", {})
    net_iocs = iocs_data.get("network", [])
    for net in net_iocs:
        if isinstance(net, dict):
            t = net.get("type", "domain")
            val = net.get("value", "")
            if not val:
                continue

            pattern = ""
            if t == "ipv4":
                pattern = f"[ipv4-addr:value = '{val}']"
            elif t == "domain":
                pattern = f"[domain-name:value = '{val}']"
            elif t == "url":
                pattern = f"[url:value = '{val}']"

            if pattern:
                n_ind_id = _gen_id("indicator", f"net-{val}")
                objects.append({
                    "type": "indicator",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": n_ind_id,
                    "created": now_iso,
                    "modified": now_iso,
                    "name": f"Network Indicator: {val}",
                    "indicator_types": ["malicious-activity"],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": now_iso,
                    "created_by_ref": identity_id,
                })
                # Relationship to malware
                objects.append({
                    "type": "relationship",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": _gen_id("relationship", f"rel-{n_ind_id}-{malware_id}"),
                    "created": now_iso,
                    "modified": now_iso,
                    "relationship_type": "indicates",
                    "source_ref": n_ind_id,
                    "target_ref": malware_id,
                })

    # 4. MITRE ATT&CK Attack Patterns
    mitre_techs = verdict_info.get("mitreTechniques", verdict_info.get("mitre_matrix", []))
    for tech in mitre_techs:
        if isinstance(tech, dict):
            tid = tech.get("id") or tech.get("technique_id", "")
            tname = tech.get("name") or tech.get("technique_name", "")
            if tid:
                ap_id = _gen_id("attack-pattern", f"mitre-{tid}")
                objects.append({
                    "type": "attack-pattern",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": ap_id,
                    "created": now_iso,
                    "modified": now_iso,
                    "name": tname or tid,
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": tid,
                            "url": f"https://attack.mitre.org/techniques/{tid}",
                        }
                    ],
                })
                # Relationship: Malware uses Attack Pattern
                objects.append({
                    "type": "relationship",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": _gen_id("relationship", f"rel-{malware_id}-{ap_id}"),
                    "created": now_iso,
                    "modified": now_iso,
                    "relationship_type": "uses",
                    "source_ref": malware_id,
                    "target_ref": ap_id,
                })

    # 5. Report Object
    report_id = _gen_id("report", f"report-{session_id}")
    objects.append({
        "type": "report",
        "spec_version": STIX_SPEC_VERSION,
        "id": report_id,
        "created": now_iso,
        "modified": now_iso,
        "name": f"OpenWare Sandbox Analysis: {sample_name}",
        "published": now_iso,
        "report_types": ["threat-report"],
        "object_refs": [obj["id"] for obj in objects],
        "created_by_ref": identity_id,
    })

    bundle_id = _gen_id("bundle", f"bundle-{session_id}")
    return {
        "type": "bundle",
        "id": bundle_id,
        "spec_version": STIX_SPEC_VERSION,
        "objects": objects,
    }


def export_stix_json(session_data: dict[str, Any], indent: int = 2) -> str:
    """Serializes STIX 2.1 bundle to formatted JSON string."""
    bundle = export_stix_bundle(session_data)
    return json.dumps(bundle, indent=indent)

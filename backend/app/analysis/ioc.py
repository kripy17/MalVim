"""MalVim Real-Time IOC Aggregator and STIX 2.1 / CSV Export Engine.

Aggregates forensic indicators of compromise (IOCs) from live telemetry,
network sink interceptions, and in-flight dropped artifacts:
- Network: Domains, IPv4 addresses, URLs, Protocols
- Files: Dropped paths, SHA-256 hashes, sizes, YARA matches, threat classifications
- ATT&CK: MITRE technique IDs, names, and tactics

Supports exporting in STIX 2.1 JSON, CSV, and plain-text formats for SOC ingestion.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("malvim.analysis.ioc")


@dataclass
class NetworkIoc:
    """Network-level Indicator of Compromise."""

    type: str  # "domain" | "ipv4" | "url"
    value: str
    protocol: str  # "DNS" | "HTTP" | "HTTPS" | "TCP" | etc.
    first_seen: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileIoc:
    """File / Dropped Binary Indicator of Compromise."""

    path: str
    sha256: str
    size: int
    yara_rules: list[str] = field(default_factory=list)
    threat: str = "clean"  # "clean" | "suspicious" | "malicious"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MitreTechniqueIoc:
    """Observed MITRE ATT&CK Technique Indicator."""

    id: str
    name: str
    tactic: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DroppedArtifact:
    """Scanned in-flight dropped file artifact."""

    path: str
    name: str
    size_bytes: int
    sha256: str
    mime_type: str = "application/octet-stream"
    architecture: str = "Unknown"
    yara_rules: list[str] = field(default_factory=list)
    threat_verdict: str = "clean"  # "clean" | "suspicious" | "malicious"
    extracted_configs: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw_content: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw_content", None)
        return d


def scan_dropped_artifact(name: str, path: str, content: bytes) -> DroppedArtifact:
    """Run pre-detonation static analysis on in-flight dropped file bytes."""
    from .static_pipeline import analyze_sample

    static_res = analyze_sample(content, filename=name)
    sha256 = static_res.hashes.get("sha256", hashlib.sha256(content).hexdigest())
    yara_names = [r.get("rule", "") for r in static_res.matched_rules if r.get("rule")]

    return DroppedArtifact(
        path=path,
        name=name,
        size_bytes=len(content),
        sha256=sha256,
        mime_type=static_res.mime_type,
        architecture=static_res.architecture,
        yara_rules=yara_names,
        threat_verdict=static_res.initial_risk,
        extracted_configs=static_res.extracted_configs,
        tags=static_res.tags,
        raw_content=content,
    )


@dataclass
class IocBundle:
    """Aggregated IOC bundle for a hypervisor session."""

    session_id: str
    network: list[NetworkIoc] = field(default_factory=list)
    files: list[FileIoc] = field(default_factory=list)
    mitre_techniques: list[MitreTechniqueIoc] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "network": [n.to_dict() for n in self.network],
            "files": [f.to_dict() for f in self.files],
            "mitre_techniques": [m.to_dict() for m in self.mitre_techniques],
            "counts": {
                "network": len(self.network),
                "files": len(self.files),
                "mitre": len(self.mitre_techniques),
                "total": len(self.network) + len(self.files) + len(self.mitre_techniques),
            },
        }

    def to_stix2(self) -> dict[str, Any]:
        """Convert IOC bundle to OASIS STIX 2.1 JSON format."""
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        bundle_id = f"bundle--{uuid.uuid4()}"
        identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'malvim.local')}"

        objects: list[dict[str, Any]] = [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_id,
                "created": now_iso,
                "modified": now_iso,
                "name": "MalVim Sandbox",
                "identity_class": "system",
            }
        ]

        for net in self.network:
            indicator_id = f"indicator--{uuid.uuid4()}"
            if net.type == "domain":
                pattern = f"[domain-name:value = '{net.value}']"
            elif net.type == "ipv4":
                pattern = f"[ipv4-addr:value = '{net.value}']"
            elif net.type == "url":
                pattern = f"[url:value = '{net.value}']"
            else:
                pattern = f"[network-traffic:dst_ref.value = '{net.value}']"

            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now_iso,
                "modified": now_iso,
                "name": f"MalVim Network Indicator: {net.value}",
                "pattern_type": "stix",
                "pattern": pattern,
                "indicator_types": ["malicious-activity"],
                "valid_from": now_iso,
                "created_by_ref": identity_id,
            })

        for f in self.files:
            indicator_id = f"indicator--{uuid.uuid4()}"
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now_iso,
                "modified": now_iso,
                "name": f"MalVim File Hash: {Path(f.path).name}",
                "pattern_type": "stix",
                "pattern": f"[file:hashes.'SHA-256' = '{f.sha256}']",
                "indicator_types": ["malicious-activity"] if f.threat == "malicious" else ["anomalous-activity"],
                "valid_from": now_iso,
                "created_by_ref": identity_id,
            })

        for mitre in self.mitre_techniques:
            ap_id = f"attack-pattern--{uuid.uuid4()}"
            objects.append({
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created": now_iso,
                "modified": now_iso,
                "name": mitre.name,
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": mitre.id,
                    }
                ],
            })

        return {
            "type": "bundle",
            "id": bundle_id,
            "spec_version": "2.1",
            "objects": objects,
        }

    def to_csv(self) -> str:
        """Export tabular CSV representation of all IOCs."""
        lines = ["category,type,value,threat,protocol,details"]
        for net in self.network:
            lines.append(f"network,{net.type},{net.value},suspicious,{net.protocol},first_seen={net.first_seen:.2f}s")
        for f in self.files:
            rules = ";".join(f.yara_rules) if f.yara_rules else "none"
            lines.append(f"file,sha256,{f.sha256},{f.threat},N/A,path={f.path}|size={f.size}|yara={rules}")
        for m in self.mitre_techniques:
            lines.append(f"mitre,technique,{m.id},info,N/A,name={m.name}|tactic={m.tactic}")
        return "\n".join(lines) + "\n"

    def to_txt(self) -> str:
        """Export clean newline-delimited text list of indicators."""
        lines = [
            f"# MalVim IOC Indicator Export",
            f"# Session: {self.session_id}",
            f"# Generated: {datetime.now(timezone.utc).isoformat()}",
            f"# Total Indicators: {len(self.network) + len(self.files) + len(self.mitre_techniques)}",
            "",
            "# --- Network Indicators ---",
        ]
        for net in self.network:
            lines.append(net.value)
        lines.append("")
        lines.append("# --- File Hashes (SHA-256) ---")
        for f in self.files:
            lines.append(f.sha256)
        lines.append("")
        lines.append("# --- MITRE ATT&CK Techniques ---")
        for m in self.mitre_techniques:
            lines.append(f"{m.id} - {m.name}")
        return "\n".join(lines) + "\n"


def extract_iocs_from_session(session: Any) -> IocBundle:
    """Extract and deduplicate comprehensive IOC bundle from a session."""
    bundle = IocBundle(session_id=session.session_id)

    seen_net: set[tuple[str, str]] = set()
    seen_files: set[str] = set()
    seen_mitre: set[str] = set()

    # 0. Initial target URL if URL Detonation session
    target_url = getattr(session, "target_url", None)
    if target_url and ("url", target_url) not in seen_net:
        seen_net.add(("url", target_url))
        bundle.network.append(NetworkIoc(type="url", value=target_url, protocol="HTTP", first_seen=0.0))
        try:
            parsed = urlparse(target_url)
            host = parsed.hostname
            if host:
                is_ip = host.replace(".", "").isdigit()
                ioc_t = "ipv4" if is_ip else "domain"
                if (ioc_t, host) not in seen_net:
                    seen_net.add((ioc_t, host))
                    bundle.network.append(NetworkIoc(type=ioc_t, value=host, protocol="HTTP", first_seen=0.0))
        except Exception:
            pass

    # 1. Network IOCs from network sinks
    for sink in getattr(session, "network_sinks", []):
        t = getattr(sink, "type", "").lower()
        req = getattr(sink, "request", "").strip()
        rel_time = float(getattr(sink, "relative_sec", 0.0))

        if t == "dns":
            domain = req
            for pfx in ("A ", "AAAA ", "CNAME ", "MX ", "TXT "):
                if domain.startswith(pfx):
                    domain = domain[len(pfx):].strip()
            if domain and ( "domain", domain ) not in seen_net:
                seen_net.add(("domain", domain))
                bundle.network.append(NetworkIoc(type="domain", value=domain, protocol="DNS", first_seen=rel_time))

        elif t in ("http", "https"):
            if req and ( "url", req ) not in seen_net:
                seen_net.add(("url", req))
                bundle.network.append(NetworkIoc(type="url", value=req, protocol=t.upper(), first_seen=rel_time))
            if "://" in req:
                try:
                    parsed = urlparse(req)
                    host = parsed.hostname
                    if host:
                        is_ip = host.replace(".", "").isdigit()
                        ioc_t = "ipv4" if is_ip else "domain"
                        if (ioc_t, host) not in seen_net:
                            seen_net.add((ioc_t, host))
                            bundle.network.append(NetworkIoc(type=ioc_t, value=host, protocol=t.upper(), first_seen=rel_time))
                except Exception:
                    pass

    # 2. Network IOCs from telemetry events
    for ev in getattr(session, "events_history", []):
        rel_time = float(getattr(ev, "relative_sec", 0.0))
        target = getattr(ev, "target", None)
        if target:
            if target.domain and ("domain", target.domain) not in seen_net:
                seen_net.add(("domain", target.domain))
                bundle.network.append(NetworkIoc(type="domain", value=target.domain, protocol="DNS", first_seen=rel_time))
            if target.addr and target.addr not in ("127.0.0.1", "0.0.0.0", "localhost") and ("ipv4", target.addr) not in seen_net:
                seen_net.add(("ipv4", target.addr))
                bundle.network.append(NetworkIoc(type="ipv4", value=target.addr, protocol=target.protocol or "TCP", first_seen=rel_time))

    # 3. File IOCs from static result (primary detonated sample)
    static_res = getattr(session, "static_result", None)
    if static_res and getattr(static_res, "hashes", None):
        sha = static_res.hashes.get("sha256")
        if sha and sha not in seen_files:
            seen_files.add(sha)
            rules = [r.get("rule", "") for r in getattr(static_res, "matched_rules", []) if r.get("rule")]
            sample_name = getattr(session, "sample_name", "") or "sample.elf"
            bundle.files.append(FileIoc(
                path=f"/tmp/{sample_name}",
                sha256=sha,
                size=getattr(static_res, "size_bytes", 0),
                yara_rules=rules,
                threat=getattr(static_res, "initial_risk", "suspicious"),
            ))

        # Extracted C2 servers from RAT / Beacon Configs
        if getattr(static_res, "extracted_configs", None):
            for cfg in static_res.extracted_configs:
                c2_list = cfg.get("c2_servers", [])
                if not c2_list and cfg.get("c2_server"):
                    c2_list = [cfg.get("c2_server")]
                for c2 in c2_list:
                    c2_clean = c2.split(":")[0].strip()
                    if c2_clean:
                        is_ip = c2_clean.replace(".", "").isdigit()
                        ioc_t = "ipv4" if is_ip else "domain"
                        if (ioc_t, c2_clean) not in seen_net:
                            seen_net.add((ioc_t, c2_clean))
                            bundle.network.append(NetworkIoc(type=ioc_t, value=c2_clean, protocol="TCP", first_seen=0.0))

    # 4. In-Flight Dropped Artifacts
    dropped_dict = getattr(session, "dropped_artifacts", {})
    for art in dropped_dict.values():
        if art.sha256 not in seen_files:
            seen_files.add(art.sha256)
            bundle.files.append(FileIoc(
                path=art.path,
                sha256=art.sha256,
                size=art.size_bytes,
                yara_rules=art.yara_rules,
                threat=art.threat_verdict,
            ))

    # 5. MITRE ATT&CK Techniques from verdict
    verdict = session.get_verdict() if hasattr(session, "get_verdict") else None
    if verdict and hasattr(verdict, "mitreTechniques"):
        for t in verdict.mitreTechniques:
            tid = t.get("id")
            if tid and tid not in seen_mitre:
                seen_mitre.add(tid)
                bundle.mitre_techniques.append(MitreTechniqueIoc(
                    id=tid,
                    name=t.get("name", tid),
                    tactic=t.get("tactic", ""),
                ))

    return bundle

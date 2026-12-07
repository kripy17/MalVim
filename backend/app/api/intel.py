"""OpenWare Global Threat Intelligence & C2 Firewall Blocklist Router (/intel)."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from ..core.auth import require_analyst
from ..db.vault import ThreatVault
from .sessions import get_manager

logger = logging.getLogger("malvim.api.intel")

router = APIRouter(
    prefix="/intel",
    tags=["intel"],
    dependencies=[Depends(require_analyst)],
)


def _is_public_ip(ip_str: str) -> bool:
    """Validate if string is a public routable IPv4/IPv6 address."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def _is_valid_domain(domain_str: str) -> bool:
    """Validate if string is an external non-local domain."""
    d = domain_str.strip().lower()
    if not d or "." not in d:
        return False
    if d in ("localhost", "local", "invalid", "test", "example.com"):
        return False
    if d.endswith((".local", ".internal", ".lan", ".localhost")):
        return False
    return True


@router.get("/feeds")
async def get_intel_feeds() -> dict[str, Any]:
    """Discovery metadata registry of available threat intelligence feed endpoints and formats."""
    vault = ThreatVault.get_instance()
    total_iocs = 0
    with vault._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) as cnt FROM vault_iocs")
        row = cursor.fetchone()
        if row:
            total_iocs = row["cnt"]

    now_iso = datetime.now(timezone.utc).isoformat()
    return {
        "status": "operational",
        "generated_at_iso": now_iso,
        "total_indicators": total_iocs,
        "blocklist_edl": {
            "name": "C2 Firewall Blocklist (EDL)",
            "url": "/api/v1/intel/blocklist.txt",
            "format": "text/plain",
            "compatibility": "Palo Alto EDL, Fortinet, Snort/Suricata",
            "description": "Plaintext IP and domain blocklist feed updated in real time from malicious detonations.",
        },
        "suricata_rules": {
            "name": "Suricata & Snort C2 Drop Rules",
            "url": "/api/v1/intel/rules.suricata",
            "format": "text/plain",
            "compatibility": "Suricata, Snort 2/3, Zeek",
            "description": "Valid network intrusion detection and prevention drop rules for active C2 endpoints.",
        },
        "csv_export": {
            "name": "Threat Intelligence CSV Export",
            "url": "/api/v1/intel/export/csv",
            "format": "text/csv",
            "description": "Comma-separated tabular export of all indexed IOCs and sample metadata.",
        },
        "search_api": {
            "name": "Threat Intelligence Search API",
            "url": "/api/v1/intel/search",
            "format": "application/json",
            "description": "Parametric search across IOC types, keywords, sample hashes, and RAT signatures.",
        },
        "stats_api": {
            "name": "Threat Landscape Statistics API",
            "url": "/api/v1/intel/stats",
            "format": "application/json",
            "description": "Aggregated threat intelligence metrics, RAT family distributions, and port frequencies.",
        },
        "feeds": [
            {
                "id": "blocklist_edl",
                "name": "C2 Firewall Blocklist (EDL)",
                "url": "/api/v1/intel/blocklist.txt",
                "format": "text/plain",
                "compatibility": "Palo Alto EDL, Fortinet, Snort/Suricata",
            },
            {
                "id": "suricata_rules",
                "name": "Suricata & Snort C2 Drop Rules",
                "url": "/api/v1/intel/rules.suricata",
                "format": "text/plain",
                "compatibility": "Suricata, Snort 2/3, Zeek",
            },
            {
                "id": "csv_export",
                "name": "Threat Intelligence CSV Export",
                "url": "/api/v1/intel/export/csv",
                "format": "text/csv",
            },
            {
                "id": "search_api",
                "name": "Threat Intelligence Search API",
                "url": "/api/v1/intel/search",
                "format": "application/json",
            },
            {
                "id": "stats_api",
                "name": "Threat Landscape Statistics API",
                "url": "/api/v1/intel/stats",
                "format": "application/json",
            },
        ],
    }


@router.get("/search")
async def search_intel(
    q: str = Query(default="", description="Search keyword, IP, domain, or hash"),
    type: str = Query(default="all", description="Indicator type: ip, domain, hash, url, or all"),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    """Search IOC database and active sessions for indicators and threat actors."""
    vault = ThreatVault.get_instance()
    results: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    clean_q = q.strip().lower()
    clean_type = type.strip().lower()

    # 1. Search SQLite ThreatVault
    with vault._connect() as conn:
        cursor = conn.cursor()
        query_sql = """
            SELECT i.ioc_type, i.ioc_value, i.context, i.first_seen, i.session_id,
                   s.sample_name, s.sample_sha256, s.verdict_severity, s.verdict_score, s.detected_rat, s.created_at_iso
            FROM vault_iocs i
            LEFT JOIN sessions s ON i.session_id = s.session_id
            WHERE 1=1
        """
        params: list[Any] = []

        if clean_type != "all":
            query_sql += " AND LOWER(i.ioc_type) = ?"
            params.append(clean_type)

        if clean_q:
            query_sql += " AND (LOWER(i.ioc_value) LIKE ? OR LOWER(i.context) LIKE ? OR LOWER(s.sample_name) LIKE ? OR LOWER(s.detected_rat) LIKE ?)"
            wildcard = f"%{clean_q}%"
            params.extend([wildcard, wildcard, wildcard, wildcard])

        query_sql += " ORDER BY i.first_seen DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query_sql, params)
        for row in cursor.fetchall():
            k = f"{row['ioc_type']}:{row['ioc_value']}:{row['session_id']}"
            if k not in seen_keys:
                seen_keys.add(k)
                results.append({
                    "ioc_type": row["ioc_type"],
                    "ioc_value": row["ioc_value"],
                    "context": row["context"] or "detonation_ioc",
                    "first_seen": row["first_seen"],
                    "created_at_iso": row["created_at_iso"] or "",
                    "session_id": row["session_id"],
                    "sample_name": row["sample_name"] or "sample.bin",
                    "sample_sha256": row["sample_sha256"] or "",
                    "verdict_severity": row["verdict_severity"] or "SUSPICIOUS",
                    "verdict_score": row["verdict_score"] or 75,
                    "detected_rat": row["detected_rat"] or "",
                })

    # 2. Check active live sessions for indicators matching query
    try:
        manager = get_manager()
        for sess in manager.list_sessions():
            # Check sinks
            for sink in getattr(sess, "network_sinks", []):
                remote_ip = getattr(sink, "remote_ip", None) or getattr(sink, "dst_ip", None)
                host = None
                if getattr(sink, "headers", None):
                    host = sink.headers.get("host") or sink.headers.get("Host")
                if not host and getattr(sink, "sni", None):
                    host = sink.sni

                candidates = []
                if remote_ip and _is_public_ip(remote_ip):
                    candidates.append(("ip", remote_ip, "live_c2_traffic"))
                if host and _is_valid_domain(host):
                    candidates.append(("domain", host, "live_http_c2_host"))

                for ioc_type, val, ctx in candidates:
                    if clean_type != "all" and clean_type != ioc_type:
                        continue
                    if clean_q and (clean_q not in val.lower() and clean_q not in ctx.lower()):
                        continue
                    k = f"{ioc_type}:{val}:{sess.session_id}"
                    if k not in seen_keys:
                        seen_keys.add(k)
                        results.append({
                            "ioc_type": ioc_type,
                            "ioc_value": val,
                            "context": ctx,
                            "first_seen": getattr(sess.status, "started_at_epoch", 0.0),
                            "created_at_iso": getattr(sess.status, "created_at_iso", ""),
                            "session_id": sess.session_id,
                            "sample_name": getattr(sess.status, "sample_name", "live_sample"),
                            "sample_sha256": getattr(sess.status, "sample_sha256", ""),
                            "verdict_severity": getattr(sess.status, "verdict", "MALICIOUS"),
                            "verdict_score": getattr(sess.status, "verdict_score", 100),
                            "detected_rat": getattr(sess.status, "detected_rat", ""),
                        })
    except Exception as exc:
        logger.debug("Error checking live sessions for intel: %s", exc)

    return {
        "query": q,
        "type": type,
        "total": len(results),
        "results": results[:limit],
    }


@router.get("/blocklist.txt")
async def get_blocklist_feed() -> Response:
    """Return plain-text Palo Alto / Fortinet / pfSense compatible External Dynamic List (EDL) feed."""
    vault = ThreatVault.get_instance()
    unique_indicators: set[str] = set()

    with vault._connect() as conn:
        cursor = conn.cursor()
        # Query IPs and Domains from malicious sessions
        cursor.execute("""
            SELECT DISTINCT i.ioc_type, i.ioc_value
            FROM vault_iocs i
            JOIN sessions s ON i.session_id = s.session_id
            WHERE (UPPER(s.verdict_severity) = 'MALICIOUS' OR s.verdict_score >= 80)
              AND i.ioc_type IN ('ip', 'domain')
            ORDER BY i.first_seen DESC
        """)
        for row in cursor.fetchall():
            val = row["ioc_value"].strip()
            itype = row["ioc_type"]
            if itype == "ip" and _is_public_ip(val):
                unique_indicators.add(val)
            elif itype == "domain" and _is_valid_domain(val):
                unique_indicators.add(val.lower())

    # Include live active malicious indicators
    try:
        manager = get_manager()
        for sess in manager.list_sessions():
            score = getattr(sess.status, "verdict_score", 0)
            is_mal = score >= 80 or getattr(sess.status, "verdict", "").upper() == "MALICIOUS"
            if is_mal:
                for sink in getattr(sess, "network_sinks", []):
                    ip = getattr(sink, "remote_ip", None) or getattr(sink, "dst_ip", None)
                    if ip and _is_public_ip(ip):
                        unique_indicators.add(ip.strip())
                    host = None
                    if getattr(sink, "headers", None):
                        host = sink.headers.get("host") or sink.headers.get("Host")
                    if not host and getattr(sink, "sni", None):
                        host = sink.sni
                    if host and _is_valid_domain(host):
                        unique_indicators.add(host.strip().lower())
    except Exception as exc:
        logger.debug("Error gathering live indicators for blocklist: %s", exc)

    sorted_indicators = sorted(list(unique_indicators))
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# ==============================================================================",
        "# OpenWare Automated Threat Intelligence & C2 Firewall Blocklist Feed (EDL)",
        f"# Generated: {now_iso}",
        "# Feed Type: Consolidated Malicious C2 IPs and Hostnames",
        f"# Unique Indicators: {len(sorted_indicators)}",
        "# Compatibility: Palo Alto Networks EDL, Fortinet External Resource, pfSense/Snort",
        "# ==============================================================================",
    ]
    lines.extend(sorted_indicators)
    feed_content = "\n".join(lines) + "\n"

    return Response(
        content=feed_content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": 'inline; filename="openware_blocklist.txt"',
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "X-Feed-Entries": str(len(sorted_indicators)),
        },
    )


@router.get("/rules.suricata")
async def get_suricata_rules_feed() -> Response:
    """Return Suricata / Snort compatible network intrusion detection drop rules."""
    vault = ThreatVault.get_instance()
    rules: list[str] = [
        "# ==============================================================================",
        "# OpenWare Automated C2 Suricata / Snort Intrusion Detection Rules",
        f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}",
        "# Action: DROP / ALERT",
        "# ==============================================================================",
    ]
    sid_start = 9000001
    with vault._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT DISTINCT i.ioc_type, i.ioc_value, s.detected_rat
            FROM vault_iocs i
            JOIN sessions s ON i.session_id = s.session_id
            WHERE (UPPER(s.verdict_severity) = 'MALICIOUS' OR s.verdict_score >= 80)
              AND i.ioc_type IN ('ip', 'domain')
            ORDER BY i.first_seen DESC LIMIT 500
        """)
        for idx, row in enumerate(cursor.fetchall()):
            val = row["ioc_value"].strip()
            rat = row["detected_rat"] or "Malware C2"
            sid = sid_start + idx
            if row["ioc_type"] == "ip" and _is_public_ip(val):
                rules.append(f'drop ip any any -> {val} any (msg:"OpenWare C2 Block - {rat} [{val}]"; classtype:trojan-activity; sid:{sid}; rev:1;)')
            elif row["ioc_type"] == "domain" and _is_valid_domain(val):
                rules.append(f'drop dns any any -> any any (msg:"OpenWare C2 DNS Query - {rat} [{val}]"; dns.query; content:"{val}"; nocase; sid:{sid}; rev:1;)')

    content = "\n".join(rules) + "\n"
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="openware_c2_rules.suricata"'},
    )


@router.get("/export/csv")
async def export_intel_csv() -> Response:
    """Return CSV formatted export of all indexed Threat Intelligence IOCs."""
    import csv
    import io
    vault = ThreatVault.get_instance()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ioc_type", "ioc_value", "context", "verdict_severity", "verdict_score", "detected_rat", "session_id", "first_seen"])
    with vault._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT i.ioc_type, i.ioc_value, i.context, s.verdict_severity, s.verdict_score, s.detected_rat, i.session_id, i.first_seen
            FROM vault_iocs i
            LEFT JOIN sessions s ON i.session_id = s.session_id
            ORDER BY i.first_seen DESC
        """)
        for row in cursor.fetchall():
            writer.writerow([
                row["ioc_type"],
                row["ioc_value"],
                row["context"] or "",
                row["verdict_severity"] or "SUSPICIOUS",
                row["verdict_score"] or 75,
                row["detected_rat"] or "",
                row["session_id"],
                row["first_seen"],
            ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="openware_threat_intel_iocs.csv"'},
    )


@router.get("/stats")
async def get_intel_stats() -> dict[str, Any]:
    """Retrieve aggregate Threat Intelligence metrics, IOC distributions and top C2 ports."""
    vault = ThreatVault.get_instance()
    stats = vault.get_stats()

    iocs_by_type: dict[str, int] = {}
    top_families: list[dict[str, Any]] = []
    recent_c2s: list[dict[str, Any]] = []
    total_iocs = 0

    with vault._connect() as conn:
        cursor = conn.cursor()

        # IOC count by type
        cursor.execute("SELECT ioc_type, COUNT(*) as cnt FROM vault_iocs GROUP BY ioc_type")
        for row in cursor.fetchall():
            iocs_by_type[row["ioc_type"]] = row["cnt"]
            total_iocs += row["cnt"]

        # Top detected RAT families
        cursor.execute("""
            SELECT detected_rat, COUNT(*) as cnt
            FROM sessions
            WHERE detected_rat IS NOT NULL AND detected_rat != ''
            GROUP BY detected_rat
            ORDER BY cnt DESC LIMIT 5
        """)
        for row in cursor.fetchall():
            top_families.append({"family": row["detected_rat"], "count": row["cnt"]})

        # Recent C2s
        cursor.execute("""
            SELECT i.ioc_value, i.ioc_type, i.context, i.first_seen, s.sample_name, s.verdict_severity
            FROM vault_iocs i
            JOIN sessions s ON i.session_id = s.session_id
            WHERE i.ioc_type IN ('ip', 'domain')
            ORDER BY i.first_seen DESC LIMIT 10
        """)
        for row in cursor.fetchall():
            recent_c2s.append({
                "ioc_value": row["ioc_value"],
                "ioc_type": row["ioc_type"],
                "context": row["context"],
                "first_seen": row["first_seen"],
                "sample_name": row["sample_name"],
                "verdict_severity": row["verdict_severity"],
            })

        # Extract real C2 ports observed in network traffic and IOCs
        port_counts: dict[int, int] = {}
        port_protocols: dict[int, str] = {}

        # 1. Inspect network IOCs
        cursor.execute("SELECT ioc_value FROM vault_iocs WHERE ioc_type IN ('ip', 'url', 'domain')")
        for row in cursor.fetchall():
            val = row["ioc_value"] or ""
            parsed_port = None
            proto = "TCP"
            if "://" in val:
                try:
                    p = urlparse(val)
                    parsed_port = p.port or (443 if p.scheme == "https" else (80 if p.scheme == "http" else None))
                    proto = p.scheme.upper()
                except Exception:
                    pass
            elif ":" in val:
                parts = val.split(":")
                if len(parts) == 2 and parts[1].isdigit():
                    parsed_port = int(parts[1])
            if parsed_port and 1 <= parsed_port <= 65535:
                port_counts[parsed_port] = port_counts.get(parsed_port, 0) + 1
                if parsed_port not in port_protocols:
                    known_protos = {
                        80: "HTTP",
                        443: "HTTPS",
                        8080: "HTTP-ALT",
                        8443: "HTTPS-ALT",
                        53: "DNS",
                        22: "SSH",
                        21: "FTP",
                        25: "SMTP",
                        6667: "IRC",
                        3389: "RDP",
                    }
                    port_protocols[parsed_port] = known_protos.get(parsed_port, proto)

        # 2. Inspect session ioc_summary network records
        cursor.execute("SELECT ioc_summary FROM sessions WHERE ioc_summary IS NOT NULL AND ioc_summary != ''")
        for row in cursor.fetchall():
            try:
                summary = json.loads(row["ioc_summary"])
                for net in summary.get("network", []):
                    val = net.get("value", "")
                    proto = net.get("protocol", "TCP")
                    parsed_port = None
                    if "://" in val:
                        try:
                            p = urlparse(val)
                            parsed_port = p.port or (443 if p.scheme == "https" else (80 if p.scheme == "http" else None))
                        except Exception:
                            pass
                    elif ":" in val:
                        parts = val.split(":")
                        if len(parts) == 2 and parts[1].isdigit():
                            parsed_port = int(parts[1])
                    if parsed_port and 1 <= parsed_port <= 65535:
                        port_counts[parsed_port] = port_counts.get(parsed_port, 0) + 1
                        if parsed_port not in port_protocols:
                            known_protos = {
                                80: "HTTP",
                                443: "HTTPS",
                                8080: "HTTP-ALT",
                                8443: "HTTPS-ALT",
                                53: "DNS",
                                22: "SSH",
                                21: "FTP",
                                25: "SMTP",
                                6667: "IRC",
                                3389: "RDP",
                            }
                            port_protocols[parsed_port] = known_protos.get(parsed_port, proto.upper())
            except Exception:
                continue

        sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        top_ports = [
            {"port": port, "count": count, "protocol": port_protocols.get(port, "TCP")}
            for port, count in sorted_ports
        ]

    return {
        "total_iocs": total_iocs,
        "iocs_by_type": iocs_by_type,
        "total_detonations": stats.get("total_detonations", 0),
        "malicious_sessions": stats.get("malicious_count", 0),
        "suspicious_sessions": stats.get("suspicious_count", 0),
        "unique_samples": stats.get("unique_samples", 0),
        "top_families": top_families,
        "top_ports": top_ports,
        "recent_c2s": recent_c2s,
    }


class SaveIocsRequest(BaseModel):
    iocs: list[str] = Field(default_factory=list, description="List of IOC strings to persist")
    context: str = Field(default="cyberchef_extracted", description="Extraction context or forensic source")
    session_id: str | None = Field(default=None, description="Target session ID or None for workbench")


def _classify_ioc(val: str) -> str:
    """Classify IOC string into standard type: url, ip, domain, hash, or string."""
    v = val.strip()
    if v.startswith(("http://", "https://", "ftp://", "hxxp://", "hxxps://", "tcp://")):
        return "url"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{32}", v) or re.fullmatch(r"[0-9a-fA-F]{40}", v) or re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "hash"
    if "." in v and " " not in v and len(v) >= 4:
        return "domain"
    return "string"


@router.post("/save_iocs")
async def save_iocs_endpoint(req: SaveIocsRequest) -> dict[str, Any]:
    """Ingest extracted indicators of compromise into ThreatVault (e.g. from CyberChef)."""
    if not req.iocs:
        return {
            "status": "success",
            "saved_count": 0,
            "session_id": req.session_id or "cyberchef_workbench",
            "iocs": [],
        }

    vault = ThreatVault.get_instance()
    target_session_id = req.session_id.strip() if req.session_id and req.session_id.strip() else "cyberchef_workbench"
    now_ts = time.time()
    now_iso = datetime.now(timezone.utc).isoformat()

    saved_items: list[dict[str, str]] = []

    with vault._connect() as conn:
        cursor = conn.cursor()

        # Ensure target session row exists to satisfy foreign key constraint
        cursor.execute("SELECT session_id FROM sessions WHERE session_id = ?", (target_session_id,))
        if not cursor.fetchone():
            cursor.execute("""
                INSERT INTO sessions (
                    session_id, created_at, created_at_iso, sample_name, sample_sha256,
                    os_profile, verdict_score, verdict_severity, detected_rat
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                target_session_id,
                now_ts,
                now_iso,
                "CyberChef Workbench Triage",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "analyst_workbench",
                75,
                "SUSPICIOUS",
                "Deobfuscated IOCs",
            ))

        for raw_ioc in req.iocs:
            clean_val = raw_ioc.strip()
            if not clean_val or len(clean_val) < 3:
                continue
            ioc_type = _classify_ioc(clean_val)

            cursor.execute(
                "SELECT id FROM vault_iocs WHERE session_id = ? AND ioc_value = ?",
                (target_session_id, clean_val),
            )
            if not cursor.fetchone():
                cursor.execute("""
                    INSERT INTO vault_iocs (session_id, ioc_type, ioc_value, context, first_seen)
                    VALUES (?, ?, ?, ?, ?)
                """, (target_session_id, ioc_type, clean_val, req.context, now_ts))
                saved_items.append({"type": ioc_type, "value": clean_val})

    return {
        "status": "success",
        "saved_count": len(saved_items),
        "session_id": target_session_id,
        "iocs": saved_items,
    }


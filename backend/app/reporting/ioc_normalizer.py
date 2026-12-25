"""Shared Threat-Intelligence IOC, Network Sink & Dropped Artifact Normalizer.

Provides a unified deduplicated view of network indicators, TLS JA3 fingerprints,
dropped artifacts, and MITRE ATT&CK techniques across STIX 2.1, MISP 2.4,
and OpenIOC 1.1 exporters while filtering sandbox gateway/loopback noise.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class NormalizedNetworkIoc:
    """Normalized network indicator extracted from session IOCs or network sinks."""

    ioc_type: str  # "ipv4" | "ipv6" | "domain" | "url" | "ja3"
    value: str
    protocol: str = "TCP"
    context: str = "Observed network indicator"


@dataclass(frozen=True)
class NormalizedArtifact:
    """Normalized dropped file artifact extracted from detonation telemetry."""

    sha256: str
    md5: str
    name: str
    path: str
    size_bytes: int = 0


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def sanitize_xml_text(value: str) -> str:
    """Strip XML 1.0 disallowed control characters safely."""
    return _CONTROL_CHAR_RE.sub("", str(value or ""))


def escape_stix_pattern_value(value: str) -> str:
    """Escape a string literal safely for single-quoted STIX 2.1 pattern expressions."""
    clean = _CONTROL_CHAR_RE.sub("", str(value or "")).replace("\r", "").replace("\n", "")
    return clean.replace("\\", "\\\\").replace("'", "\\'")


def is_sandbox_or_loopback_host(host: str) -> bool:
    """Return True for loopback, unspecified, or sandbox gateway addresses (e.g. 192.168.100.*)."""
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "0.0.0.0", "::", "::1"):
        return True
    if h.startswith("192.168.100.") or h.startswith("127."):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_unspecified:
            return True
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.IPv4Network("192.168.100.0/24"):
            return True
    except ValueError:
        pass
    return False


def _classify_host(raw_host: str) -> tuple[str, str] | None:
    """Normalize host[:port] into ('ipv4'|'ipv6'|'domain', host) or None if sandbox noise."""
    h = (raw_host or "").strip()
    if not h:
        return None
    if h.startswith("[") and "]" in h:
        h = h[1 : h.index("]")]
    elif ":" in h and h.count(":") == 1:
        h = h.split(":", 1)[0].strip()

    h = h.rstrip(".")
    if not h or is_sandbox_or_loopback_host(h):
        return None

    try:
        ip = ipaddress.ip_address(h)
        return ("ipv6" if ip.version == 6 else "ipv4"), str(ip)
    except ValueError:
        if "." in h and not any(ch.isspace() for ch in h):
            return "domain", h.lower()
    return None


def _is_noisy_url(raw_url: str) -> bool:
    """Return True if URL points to sandbox gateway, loopback, or lacks a valid host."""
    try:
        parsed = urlparse(raw_url.strip())
        if parsed.scheme.lower() not in ("http", "https", "ftp", "ws", "wss"):
            return True
        host = parsed.hostname or ""
        return is_sandbox_or_loopback_host(host)
    except Exception:
        return True


def normalize_network_iocs(session_data: dict[str, Any]) -> list[NormalizedNetworkIoc]:
    """Collect deduplicated non-sandbox network IOCs from iocs + network_sinks."""
    seen: set[tuple[str, str]] = set()
    results: list[NormalizedNetworkIoc] = []

    def _add(ioc_type: str, value: str, protocol: str = "TCP", context: str = "Observed network indicator") -> None:
        val = (value or "").strip()
        if not val:
            return
        if ioc_type in ("ipv4", "ipv6", "domain"):
            classified = _classify_host(val)
            if not classified:
                return
            ioc_type, val = classified
        elif ioc_type == "url":
            if _is_noisy_url(val):
                return
            parsed = urlparse(val)
            if parsed.hostname:
                hc = _classify_host(parsed.hostname)
                if hc:
                    pass  # valid external host
        key = (ioc_type, val.lower() if ioc_type != "url" else val)
        if key not in seen:
            seen.add(key)
            results.append(
                NormalizedNetworkIoc(
                    ioc_type=ioc_type,
                    value=val,
                    protocol=(protocol or "TCP").upper(),
                    context=context,
                )
            )

    iocs_data = session_data.get("iocs") if isinstance(session_data.get("iocs"), dict) else {}

    # 1. Structured iocs.network entries
    for net in iocs_data.get("network") or []:
        if isinstance(net, dict):
            t = str(net.get("type") or "domain").strip().lower()
            val = str(net.get("value") or "").strip()
            proto = str(net.get("protocol") or "TCP").strip()
            if val:
                if t == "ip":
                    t = "ipv4"
                _add(t, val, protocol=proto, context=f"Network IOC ({proto})")
                if t == "url":
                    parsed = urlparse(val)
                    if parsed.hostname:
                        _add("domain", parsed.hostname, protocol=proto, context=f"Host from URL ({proto})")
        elif isinstance(net, str) and net.strip():
            raw = net.strip()
            if "://" in raw:
                _add("url", raw, protocol="HTTP")
            else:
                _add("domain", raw, protocol="TCP")

    # 2. Flat summary IOC lists (ThreatVault rebuilt bundles / IocBundle summaries)
    for ip_val in (iocs_data.get("ips") or []) + (iocs_data.get("c2_ips") or []):
        if isinstance(ip_val, str):
            _add("ipv4", ip_val, protocol="TCP", context="Extracted IP IOC")
    for dom_val in iocs_data.get("domains") or []:
        if isinstance(dom_val, str):
            _add("domain", dom_val, protocol="DNS", context="Extracted domain IOC")
    for url_val in iocs_data.get("urls") or []:
        if isinstance(url_val, str):
            _add("url", url_val, protocol="HTTP", context="Extracted URL IOC")
            parsed = urlparse(url_val)
            if parsed.hostname:
                _add("domain", parsed.hostname, protocol="HTTP", context="Host from extracted URL")

    # 3. Raw/intercepted network_sinks telemetry
    for sink in session_data.get("network_sinks") or []:
        if not isinstance(sink, dict):
            continue
        stype = str(sink.get("type") or "tcp").strip().lower()
        proto_label = stype.upper() if stype else "TCP"
        req = str(sink.get("request") or "").strip()
        sink_path = str(sink.get("path") or "").strip()
        sni = str(sink.get("sni") or "").strip()
        ja3 = str(sink.get("ja3") or "").strip()
        headers = sink.get("headers") if isinstance(sink.get("headers"), dict) else {}
        host_hdr = str(headers.get("host") or headers.get("Host") or "").strip()

        if host_hdr:
            _add("domain", host_hdr, protocol=proto_label, context=f"{proto_label} Host header")

        if sni:
            _add("domain", sni, protocol="TLS", context="TLS SNI hostname")

        if req.startswith("DNS query "):
            q_domain = req[len("DNS query "):].strip().split()[0]
            _add("domain", q_domain, protocol="DNS", context="DNS query")
        elif req.startswith("TCP CONNECT "):
            hp = req[len("TCP CONNECT "):].strip().split()[0]
            _add("domain", hp, protocol=proto_label, context="TCP socket connection")
        elif "://" in req:
            _add("url", req, protocol=proto_label, context=f"{proto_label} sink request")
            parsed = urlparse(req)
            if parsed.hostname:
                _add("domain", parsed.hostname, protocol=proto_label, context=f"{proto_label} destination host")
        elif stype == "dns" and req and "." in req and " " not in req:
            _add("domain", req, protocol="DNS", context="DNS query")
        elif stype in ("http", "https") and host_hdr:
            req_path = sink_path
            if not req_path and " " in req:
                parts = req.split()
                if len(parts) >= 2 and parts[1].startswith("/"):
                    req_path = parts[1]
            if req_path.startswith("/"):
                scheme = "https" if stype == "https" else "http"
                _add("url", f"{scheme}://{host_hdr}{req_path}", protocol=proto_label, context=f"Reconstructed {proto_label} URL")

        if sink_path and not sink_path.startswith("/") and ":" in sink_path:
            _add("domain", sink_path, protocol=proto_label, context=f"{proto_label} target endpoint")

        if ja3:
            _add("ja3", ja3, protocol="TLS", context="TLS client JA3 fingerprint")

    return results


def normalize_dropped_artifacts(session_data: dict[str, Any], primary_sha256: str = "") -> list[NormalizedArtifact]:
    """Deduplicate dropped artifacts across report/vault shapes."""
    seen: set[tuple[str, str, str]] = set()
    artifacts: list[NormalizedArtifact] = []
    for item in session_data.get("dropped_artifacts") or []:
        if not isinstance(item, dict):
            continue
        sha256 = str(item.get("sha256") or "").strip().lower()
        md5 = str(item.get("md5") or "").strip().lower()
        path = str(item.get("path") or "").strip()
        name = str(item.get("name") or (path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if path else "")).strip()
        size_bytes = int(item.get("size_bytes") or 0)
        if not (sha256 or md5 or path or name):
            continue
        if sha256 and primary_sha256 and sha256 == primary_sha256.lower():
            continue
        key = (sha256, md5, path or name)
        if key not in seen:
            seen.add(key)
            artifacts.append(NormalizedArtifact(sha256=sha256, md5=md5, name=name, path=path, size_bytes=size_bytes))
    return artifacts


def normalize_mitre_techniques(verdict_info: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract deduplicated (technique_id, technique_name) tuples from verdict metadata."""
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    raw = (
        verdict_info.get("mitreTechniques")
        or verdict_info.get("mitre_matrix")
        or verdict_info.get("mitre_techniques")
        or []
    )
    for item in raw:
        if isinstance(item, dict):
            tid = str(item.get("id") or item.get("technique_id") or "").strip().upper()
            tname = str(item.get("name") or item.get("technique_name") or "").strip()
        elif isinstance(item, str):
            tid = item.strip().upper()
            tname = tid
        else:
            continue
        if tid and tid not in seen:
            seen.add(tid)
            out.append((tid, tname or tid))
    return out


def derive_stix_malware_types(session_data: dict[str, Any], is_malicious: bool) -> list[str]:
    """Derive truthful STIX 2.1 malware_types from signatures, MITRE IDs, and telemetry."""
    if not is_malicious:
        return ["unknown"]

    verdict_info = session_data.get("verdict") if isinstance(session_data.get("verdict"), dict) else {}
    sigs = " ".join(str(s) for s in (verdict_info.get("detectedSignatures") or [])).lower()
    tech_ids = {tid for tid, _ in normalize_mitre_techniques(verdict_info)}
    ext_family = str((verdict_info.get("extractedConfigs") or {}).get("family") or "").lower()
    events = session_data.get("timeline") or session_data.get("events") or []
    ev_blob = " ".join(
        f"{e.get('action', '')} {' '.join(e.get('tags') or [])}"
        for e in events
        if isinstance(e, dict)
    ).lower()

    mtypes: list[str] = []

    def _push(label: str) -> None:
        if label not in mtypes:
            mtypes.append(label)

    if any(k in sigs or k in ev_blob for k in ("ransom", "canary", ".locked", "shadow copy", "encrypt")) or "T1486" in tech_ids or "T1490" in tech_ids:
        _push("ransomware")
    if ext_family or any(k in sigs or k in ev_blob for k in ("rat", "reverse shell", "beacon", "c2")) or any(t.startswith("T1071") for t in tech_ids):
        _push("remote-access-trojan" if ext_family else "backdoor")
    if session_data.get("dropped_artifacts") or any(k in sigs or k in ev_blob for k in ("dropper", "stage2", "payload:dropped", "stager")):
        _push("dropper")
    if any(k in sigs or k in ev_blob for k in ("honey_vault", "credential", "stealer", "login data")) or any(t.startswith(("T1552", "T1555", "T1003")) for t in tech_ids):
        _push("spyware")

    if not mtypes:
        _push("trojan")
    return mtypes

"""Mandiant OpenIOC 1.1 XML Threat Intelligence Exporter.

Transforms OpenWare detonation intelligence and IOCs into Mandiant OpenIOC 1.1 XML.
"""

from __future__ import annotations

import logging
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any
from xml.dom import minidom

logger = logging.getLogger("malvim.reporting.openioc_exporter")


def export_openioc_xml(session_data: dict[str, Any]) -> str:
    """Generates an OpenIOC 1.1 XML string from session intelligence."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    session_id = session_data.get("session_id", "sess_unknown")

    sample = session_data.get("sample", {})
    sample_name = sample.get("name", "sample.bin")
    hashes = sample.get("hashes", {})
    sha256 = hashes.get("sha256", "")
    md5 = hashes.get("md5", "")

    verdict_info = session_data.get("verdict", {})
    score = int(verdict_info.get("score", 0))
    threat_level = str(verdict_info.get("verdict", "CLEAN")).upper()

    # XML namespaces
    ioc_id = str(uuid.uuid4())
    root = ET.Element(
        "ioc",
        {
            "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
            "xmlns:xsd": "http://www.w3.org/2001/XMLSchema",
            "id": ioc_id,
            "last-modified": now_iso,
            "xmlns": "http://schemas.mandiant.com/2010/ioc",
        },
    )

    short_desc = ET.SubElement(root, "short_description")
    short_desc.text = f"OpenWare IOC - {sample_name}"

    desc = ET.SubElement(root, "description")
    desc.text = (
        f"Automated Indicators of Compromise from OpenWare KVM Sandbox detonation of {sample_name} "
        f"(Session {session_id}, Verdict: {threat_level}, Score: {score}/100)"
    )

    authored_by = ET.SubElement(root, "authored_by")
    authored_by.text = "OpenWare KVM Sandbox"

    authored_date = ET.SubElement(root, "authored_date")
    authored_date.text = now_iso

    definition = ET.SubElement(root, "definition")
    top_indicator = ET.SubElement(
        definition,
        "Indicator",
        {
            "operator": "OR",
            "id": str(uuid.uuid4()),
        },
    )

    # 1. Primary sample hashes and filename
    if sha256:
        item = ET.SubElement(top_indicator, "IndicatorItem", {"id": str(uuid.uuid4()), "condition": "is"})
        ET.SubElement(item, "Context", {"document": "FileItem", "search": "FileItem/Sha256sum", "type": "mir"})
        content = ET.SubElement(item, "Content", {"type": "string"})
        content.text = sha256

    if md5:
        item = ET.SubElement(top_indicator, "IndicatorItem", {"id": str(uuid.uuid4()), "condition": "is"})
        ET.SubElement(item, "Context", {"document": "FileItem", "search": "FileItem/Md5sum", "type": "mir"})
        content = ET.SubElement(item, "Content", {"type": "string"})
        content.text = md5

    if sample_name:
        item = ET.SubElement(top_indicator, "IndicatorItem", {"id": str(uuid.uuid4()), "condition": "is"})
        ET.SubElement(item, "Context", {"document": "FileItem", "search": "FileItem/FileName", "type": "mir"})
        content = ET.SubElement(item, "Content", {"type": "string"})
        content.text = sample_name

    # 2. Network IOCs
    iocs_data = session_data.get("iocs", {})
    net_iocs = iocs_data.get("network", [])
    for net in net_iocs:
        if isinstance(net, dict):
            t = net.get("type", "domain")
            val = net.get("value", "")
            if not val:
                continue

            item = ET.SubElement(top_indicator, "IndicatorItem", {"id": str(uuid.uuid4()), "condition": "is"})
            if t == "ipv4":
                ET.SubElement(item, "Context", {"document": "PortItem", "search": "PortItem/remoteIP", "type": "mir"})
                content = ET.SubElement(item, "Content", {"type": "IP"})
                content.text = val
            elif t == "domain":
                ET.SubElement(item, "Context", {"document": "DnsEntryItem", "search": "DnsEntryItem/Host", "type": "mir"})
                content = ET.SubElement(item, "Content", {"type": "string"})
                content.text = val
            elif t == "url":
                ET.SubElement(item, "Context", {"document": "UrlHistoryItem", "search": "UrlHistoryItem/URL", "type": "mir"})
                content = ET.SubElement(item, "Content", {"type": "string"})
                content.text = val

    # 3. Dropped Files
    dropped = session_data.get("dropped_artifacts", [])
    for drop in dropped:
        if isinstance(drop, dict):
            d_sha = drop.get("sha256", "")
            if d_sha and d_sha != sha256:
                item = ET.SubElement(top_indicator, "IndicatorItem", {"id": str(uuid.uuid4()), "condition": "is"})
                ET.SubElement(item, "Context", {"document": "FileItem", "search": "FileItem/Sha256sum", "type": "mir"})
                content = ET.SubElement(item, "Content", {"type": "string"})
                content.text = d_sha

    raw_xml = ET.tostring(root, encoding="utf-8")
    parsed = minidom.parseString(raw_xml)
    return parsed.toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")

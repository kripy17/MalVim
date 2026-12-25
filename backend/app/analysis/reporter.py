"""MalVim Forensic Report Generator.

Exports comprehensive JSON and self-contained HTML forensic reports adhering
to MalVim's dark forensic design system (zero external CDN dependencies).
"""

from __future__ import annotations

import html
import json
import logging
import time
from pathlib import Path
from typing import Any

from ..telemetry.models import GuestEvent, NetworkSinkEntry
from .correlator import build_process_tree, build_unified_timeline
from .static_pipeline import StaticAnalysisResult
from .verdict import VerdictSummary, calculate_verdict

logger = logging.getLogger("malvim.analysis.reporter")

CSS_DARK_THEME = """
:root {
  --bg-primary: #0a0e14;
  --bg-surface: #121820;
  --bg-surface-elevated: #1a2330;
  --border: #223044;
  --text-primary: #e6edf3;
  --text-muted: #8b949e;
  --color-clean: #00ff88;
  --color-info: #00b4d8;
  --color-suspicious: #ffb700;
  --color-malicious: #ff3366;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background-color: var(--bg-primary);
  color: var(--text-primary);
  font-family: var(--font-sans);
  line-height: 1.5;
  padding: 24px;
}
.container { max-width: 1200px; margin: 0 auto; }
header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 24px;
}
.brand { display: flex; align-items: center; gap: 12px; }
.brand h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.5px; }
.brand span { font-size: 13px; color: var(--text-muted); font-family: var(--font-mono); }
.badge {
  padding: 6px 14px;
  border-radius: 4px;
  font-weight: 700;
  font-size: 14px;
  letter-spacing: 0.5px;
  text-transform: uppercase;
  font-family: var(--font-mono);
}
.badge-clean { background: rgba(0, 255, 136, 0.15); color: var(--color-clean); border: 1px solid var(--color-clean); }
.badge-suspicious { background: rgba(255, 183, 0, 0.15); color: var(--color-suspicious); border: 1px solid var(--color-suspicious); }
.badge-malicious { background: rgba(255, 51, 102, 0.15); color: var(--color-malicious); border: 1px solid var(--color-malicious); }
.gallery-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 16px;
  margin-top: 12px;
}
.gallery-item {
  background: var(--bg-surface-elevated);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.gallery-thumb {
  width: 100%;
  aspect-ratio: 16 / 10;
  object-fit: cover;
  display: block;
  cursor: pointer;
  background: #000;
  transition: opacity 0.15s ease;
}
.gallery-thumb:hover { opacity: 0.9; }
.gallery-caption {
  padding: 8px 12px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
}
.card {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 18px;
  margin-bottom: 20px;
}
.card h2 {
  font-size: 16px;
  font-weight: 600;
  margin-bottom: 14px;
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--text-primary);
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  font-family: var(--font-mono);
}
th, td {
  padding: 8px 12px;
  text-align: left;
  border-bottom: 1px solid var(--border);
}
th { color: var(--text-muted); font-weight: 600; background: var(--bg-surface-elevated); }
tr:hover td { background: rgba(255, 255, 255, 0.02); }
.mono { font-family: var(--font-mono); }
.tree-node {
  padding: 8px 12px;
  border-left: 2px solid var(--border);
  margin-left: 14px;
  font-family: var(--font-mono);
  font-size: 13px;
}
.tree-leaf {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 0;
}
.tag {
  display: inline-block;
  padding: 2px 6px;
  border-radius: 3px;
  font-size: 11px;
  background: var(--bg-surface-elevated);
  border: 1px solid var(--border);
  color: var(--text-muted);
}
"""


def _render_process_tree_html(nodes: list[dict[str, Any]], depth: int = 0) -> str:
    """Render nested HTML process tree."""
    if not nodes:
        return "<p style='color: var(--text-muted); font-size: 13px;'>No processes recorded.</p>"

    html_parts = []
    for node in nodes:
        risk = node.get("risk", "info")
        badge_cls = f"badge-{risk}" if risk in ("clean", "suspicious", "malicious") else ""
        pid = node.get("pid", 0)
        name = html.escape(node.get("name", ""))
        cmdline = html.escape(node.get("cmdline", ""))
        tags = "".join(f"<span class='tag'>{html.escape(t)}</span> " for t in node.get("tags", []))

        html_parts.append(f"""
        <div class="tree-node" style="margin-left: {depth * 16}px;">
          <div class="tree-leaf">
            <span class="mono" style="color: var(--color-info);">PID {pid}</span>
            <strong>{name}</strong>
            <span style="color: var(--text-muted); font-size: 12px;">{cmdline}</span>
            {tags}
          </div>
          {_render_process_tree_html(node.get("children", []), depth + 1)}
        </div>
        """)
    return "".join(html_parts)


def generate_html_report(report_data: dict[str, Any]) -> str:
    """Render self-contained HTML report from report dictionary."""
    session_id = html.escape(str(report_data.get("session_id", "Unknown")))
    verdict_info = report_data.get("verdict", {})
    verdict = str(verdict_info.get("verdict", "CLEAN"))
    score = int(verdict_info.get("score", 0))
    badge_cls = f"badge-{verdict.lower()}"

    sample = report_data.get("sample", {})
    sample_name = html.escape(str(sample.get("name", "sample.bin")))
    hashes = sample.get("hashes", {})
    md5 = html.escape(hashes.get("md5", "N/A"))
    sha1 = html.escape(hashes.get("sha1", "N/A"))
    sha256 = html.escape(hashes.get("sha256", "N/A"))
    arch = html.escape(sample.get("architecture", "Unknown"))
    size = sample.get("size_bytes", 0)

    # Process tree
    process_tree = report_data.get("process_tree", [])
    process_tree_html = _render_process_tree_html(process_tree)

    # Network sinks table rows
    network_sinks = report_data.get("network_sinks", [])
    network_rows = []
    for s in network_sinks:
        proto_tag = html.escape(str(s.get("type", "")).upper())
        is_decrypted = s.get("tls_decrypted", False)
        if is_decrypted:
            proto_badge = '<span class="badge badge-clean" style="font-size: 10px;">🔒 HTTPS (DECRYPTED)</span>'
        else:
            proto_badge = f'<span class="tag">{proto_tag}</span>'

        req_text = html.escape(str(s.get("request", "")))
        req_body = s.get("request_body")
        if req_body:
            body_preview = html.escape(str(req_body)[:300])
            req_cell = f'<strong>{req_text}</strong><br/><pre class="mono" style="font-size: 10px; color: var(--color-clean); margin-top: 4px; max-height: 80px; overflow-y: auto;">{body_preview}</pre>'
        else:
            req_cell = req_text

        network_rows.append(f"""
        <tr>
          <td>+{s.get("relative_sec", 0.0)}s</td>
          <td>{proto_badge}</td>
          <td>{req_cell}</td>
          <td>{html.escape(str(s.get("response", "")))}</td>
          <td>{s.get("bytes", 0)} B</td>
          <td>{html.escape(str(s.get("status", "")))}</td>
        </tr>
        """)
    network_table = "".join(network_rows) or "<tr><td colspan='6' style='color: var(--text-muted);'>No network sinks intercepted.</td></tr>"

    # MITRE ATT&CK rows
    mitre_techniques = verdict_info.get("mitreTechniques", verdict_info.get("mitre_techniques", []))
    mitre_rows = []
    for m in mitre_techniques:
        if isinstance(m, str):
            m_id = m.strip().upper()
            m_name = m_id
            m_tactic = "Behavioral"
            m_count = 1
        elif isinstance(m, dict):
            m_id = str(m.get("id") or m.get("technique_id") or "")
            m_name = str(m.get("name") or m.get("technique_name") or m_id)
            m_tactic = str(m.get("tactic") or "")
            m_count = m.get("count", 1)
        else:
            continue
        mitre_rows.append(f"""
        <tr>
          <td><strong style="color: var(--color-suspicious);">{html.escape(m_id)}</strong></td>
          <td>{html.escape(m_name)}</td>
          <td><span class="tag">{html.escape(m_tactic)}</span></td>
          <td>{m_count}</td>
        </tr>
        """)
    mitre_table = "".join(mitre_rows) or "<tr><td colspan='4' style='color: var(--text-muted);'>No techniques detected.</td></tr>"

    # Extracted Configs section
    cfg = verdict_info.get("extractedConfigs")
    cfg_section = ""
    if cfg:
        c2s = ", ".join(cfg.get("c2Servers", []))
        cfg_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-malicious);">
          <h2>🚨 Extracted Malware Configuration ({html.escape(cfg.get("family", "RAT"))})</h2>
          <table>
            <tr><th style="width: 200px;">Family</th><td>{html.escape(cfg.get("family", ""))}</td></tr>
            <tr><th>C2 Endpoints</th><td><strong>{html.escape(c2s)}</strong></td></tr>
            <tr><th>Mutex</th><td>{html.escape(cfg.get("mutex", "None"))}</td></tr>
            <tr><th>Encryption Key</th><td><code>{html.escape(cfg.get("encryptionKey", "None"))}</code></td></tr>
          </table>
        </div>
        """

    # Dropped Artifacts section
    dropped = report_data.get("dropped_artifacts", [])
    dropped_rows = []
    for art in dropped:
        p = html.escape(art.get("path", ""))
        h = html.escape(art.get("sha256", ""))
        sz = art.get("size_bytes", 0)
        threat = art.get("threat_verdict", "clean")
        yara_str = ", ".join(art.get("yara_rules", [])) or "None"
        b_cls = f"badge-{threat.lower()}" if threat in ("clean", "suspicious", "malicious") else ""
        dropped_rows.append(f"""
        <tr>
          <td class="mono">{p}</td>
          <td class="mono" style="font-size: 11px;">{h}</td>
          <td>{sz} B</td>
          <td><span class="badge {b_cls}">{html.escape(threat.upper())}</span></td>
          <td>{html.escape(yara_str)}</td>
        </tr>
        """)
    dropped_table = "".join(dropped_rows) or "<tr><td colspan='5' style='color: var(--text-muted);'>No dropped artifacts recorded.</td></tr>"

    # Indicators of Compromise section
    iocs_data = report_data.get("iocs", {})
    net_iocs = iocs_data.get("network", [])
    ioc_rows = []
    for net in net_iocs:
        ioc_rows.append(f"""
        <tr>
          <td><span class="tag">{html.escape(str(net.get("type", "domain")).upper())}</span></td>
          <td class="mono"><strong>{html.escape(str(net.get("value", "")))}</strong></td>
          <td>{html.escape(str(net.get("protocol", "TCP")))}</td>
          <td>+{float(net.get("first_seen", 0.0)):.2f}s</td>
        </tr>
        """)
    ioc_table = "".join(ioc_rows) or "<tr><td colspan='4' style='color: var(--text-muted);'>No network IOCs recorded.</td></tr>"

    # Phishing & Web Threat Intelligence section
    phish_data = report_data.get("phishing", {})
    phish_section = ""
    if phish_data and phish_data.get("is_phishing"):
        t_url = html.escape(str(phish_data.get("target_url", "")))
        f_url = html.escape(str(phish_data.get("final_url", "")))
        p_title = html.escape(str(phish_data.get("page_title", "Unknown Title")))
        tags_badges = " ".join(f'<span class="badge badge-malicious">{html.escape(t)}</span>' for t in phish_data.get("threat_tags", []))
        indicators_items = "".join(f'<li>{html.escape(ind)}</li>' for ind in phish_data.get("indicators", [])) or "<li>Credential harvest input detected.</li>"

        phish_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-malicious);">
          <h2>🌐 Web Threat & Phishing Intelligence</h2>
          <table>
            <tr><th style="width: 200px;">Target URL</th><td class="mono"><strong>{t_url}</strong></td></tr>
            <tr><th>Final Destination</th><td class="mono">{f_url}</td></tr>
            <tr><th>Page Title</th><td>{p_title}</td></tr>
            <tr><th>Threat Tags</th><td>{tags_badges}</td></tr>
            <tr><th>Observed Indicators</th><td><ul style="padding-left: 20px;">{indicators_items}</ul></td></tr>
          </table>
        </div>
        """

    # Mandiant capa Static Capability Inventory section
    capa_info = report_data.get("capa") or report_data.get("verdict", {}).get("capa") or {}
    capa_section = ""
    capabilities = capa_info.get("capabilities", []) if isinstance(capa_info, dict) else []
    if capabilities:
        capa_rows = []
        for c in capabilities:
            name = html.escape(str(c.get("name", "")))
            ns = html.escape(str(c.get("namespace", "")))
            desc = html.escape(str(c.get("description", "")))
            attacks = c.get("attack_ids", [])
            attack_badges = "".join(f'<span class="tag" style="color: var(--color-suspicious); font-weight: 600;">{html.escape(att)}</span> ' for att in attacks) or '<span style="color: var(--text-muted);">-</span>'
            features = c.get("matched_features", [])
            features_html = html.escape(", ".join(features)) if features else '<span style="color: var(--text-muted);">-</span>'

            capa_rows.append(f"""
            <tr>
              <td class="mono" style="color: var(--color-info);"><strong>{name}</strong></td>
              <td><span class="tag">{ns}</span></td>
              <td>{desc}</td>
              <td>{attack_badges}</td>
              <td class="mono" style="font-size: 11px;">{features_html}</td>
            </tr>
            """)
        capa_table = "".join(capa_rows)
        capa_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-info);">
          <h2>🔍 Mandiant capa Static Capability Inventory ({len(capabilities)})</h2>
          <table>
            <thead>
              <tr>
                <th style="width: 220px;">Capability</th>
                <th style="width: 160px;">Namespace</th>
                <th>Description</th>
                <th style="width: 140px;">ATT&amp;CK Mapping</th>
                <th>Matched Features</th>
              </tr>
            </thead>
            <tbody>
              {capa_table}
            </tbody>
          </table>
        </div>
        """

    # Suricata-Style Network IDS Alerts section
    ids_alert_rows = []
    for sink in report_data.get("network_sinks", []):
        for alert in sink.get("ids_alerts", []):
            sid = html.escape(str(alert.get("sid", "2000000")))
            a_name = html.escape(str(alert.get("name", "Unknown Alert")))
            a_sev = html.escape(str(alert.get("severity", "medium")).lower())
            a_cat = html.escape(str(alert.get("category", "threat")).replace("_", " ").title())
            a_tech = html.escape(str(alert.get("mitre_technique", "-")))
            rel_t = float(sink.get("relative_sec", 0.0))
            proto = html.escape(str(sink.get("type", "TCP")).upper())
            req = html.escape(str(sink.get("request", "")))
            evidence = html.escape(str(alert.get("evidence", "")))
            sev_class = "badge-malicious" if a_sev in ("critical", "high") else "badge-suspicious"

            ids_alert_rows.append(f"""
            <tr>
              <td><span class="tag">{proto}</span> +{rel_t:.2f}s</td>
              <td class="mono"><strong>SID {sid}</strong></td>
              <td><span class="badge {sev_class}">{a_sev.upper()}</span></td>
              <td><strong>{a_name}</strong><br/><small style="color: var(--text-muted);">{a_cat} • MITRE {a_tech}</small></td>
              <td class="mono" style="font-size: 11px;">{req}<br/><span style="color: var(--color-suspicious);">{evidence}</span></td>
            </tr>
            """)

    ids_section = ""
    if ids_alert_rows:
        ids_table_body = "".join(ids_alert_rows)
        ids_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-malicious);">
          <h2>🚨 Network Intrusion Detection (IDS) Alerts ({len(ids_alert_rows)})</h2>
          <table>
            <thead>
              <tr>
                <th style="width: 110px;">Time / Proto</th>
                <th style="width: 90px;">Rule SID</th>
                <th style="width: 90px;">Severity</th>
                <th>Signature / Category</th>
                <th>Target Flow / Evidence</th>
              </tr>
            </thead>
            <tbody>
              {ids_table_body}
            </tbody>
          </table>
        </div>
        """

    # Keyframe Gallery section
    keyframes_data = report_data.get("keyframes", [])
    gallery_items = []
    for kf in keyframes_data:
        data_uri = kf.get("data_uri")
        if data_uri:
            lbl = html.escape(str(kf.get("label", "Keyframe")))
            rel_t = float(kf.get("relative_sec", 0.0))
            gallery_items.append(f"""
            <div class="gallery-item">
              <img src="{data_uri}" alt="{lbl}" class="gallery-thumb" onclick="window.open(this.src)" title="Click to view full resolution" />
              <div class="gallery-caption">
                <span>T+{rel_t:.1f}s</span>
                <strong>{lbl}</strong>
              </div>
            </div>
            """)
    if gallery_items:
        keyframe_gallery_html = f"""
        <div class="card">
          <h2>Visual Execution Gallery (Automated Keyframes)</h2>
          <div class="gallery-grid">
            {''.join(gallery_items)}
          </div>
        </div>
        """
    else:
        keyframe_gallery_html = ""

    # Windows Registry Modifications & Persistence section
    reg_data = report_data.get("registry_modifications", [])
    reg_section = ""
    if reg_data:
        reg_rows = []
        for r in reg_data:
            rel_t = float(r.get("relative_sec", 0.0))
            pid = html.escape(str(r.get("pid", 0)))
            raw_exe = str(r.get("exe", "system"))
            exe = html.escape(raw_exe.split("\\")[-1] if "\\" in raw_exe else raw_exe.split("/")[-1])
            act = html.escape(str(r.get("action", "SetValue")))
            k = html.escape(str(r.get("key", "")))
            v = html.escape(str(r.get("value", "")))
            is_persist = r.get("is_persistence", False)
            is_tamper = r.get("is_tampering", False)

            if is_persist:
                badge = '<span class="badge badge-malicious">PERSISTENCE</span>'
            elif is_tamper:
                badge = '<span class="badge badge-suspicious">TAMPERING</span>'
            else:
                badge = '<span class="badge badge-clean">INFO</span>'

            reg_rows.append(f"""
            <tr>
              <td>+{rel_t:.2f}s</td>
              <td class="mono"><strong>{pid}</strong> {exe}</td>
              <td><span class="tag">{act}</span></td>
              <td class="mono" style="font-size: 11px;"><strong>{k}</strong></td>
              <td class="mono" style="font-size: 11px; color: var(--color-suspicious);">{v}</td>
              <td>{badge}</td>
            </tr>
            """)
        reg_table = "".join(reg_rows)
        reg_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-suspicious);">
          <h2>🗄️ Windows Registry Modifications &amp; Persistence ({len(reg_data)})</h2>
          <table>
            <thead>
              <tr>
                <th style="width: 90px;">Time</th>
                <th style="width: 140px;">Process</th>
                <th style="width: 100px;">Action</th>
                <th>Target Registry Key</th>
                <th>Value &amp; Data</th>
                <th style="width: 120px;">Threat Tag</th>
              </tr>
            </thead>
            <tbody>
              {reg_table}
            </tbody>
          </table>
        </div>
        """

    # In-Memory Carved Payloads section
    carve_data = report_data.get("carved_payloads", [])
    carve_section = ""
    if carve_data:
        carve_rows = []
        for c in carve_data:
            rel_t = float(c.get("relative_sec", 0.0))
            pid = html.escape(str(c.get("pid", 0)))
            raw_exe = str(c.get("exe", "pe-sieve"))
            exe = html.escape(raw_exe.split("\\")[-1] if "\\" in raw_exe else raw_exe.split("/")[-1])
            path = html.escape(str(c.get("path", "")))
            finding = html.escape(str(c.get("finding", "injected_pe")).replace("_", " ").upper())
            size = html.escape(str(c.get("size", 0)))
            sha256 = html.escape(str(c.get("sha256", "")))

            carve_rows.append(f"""
            <tr>
              <td>+{rel_t:.2f}s</td>
              <td class="mono"><strong>{pid}</strong> {exe}</td>
              <td><span class="badge badge-malicious">{finding}</span></td>
              <td class="mono" style="font-size: 11px;">{path}</td>
              <td class="mono">{size} bytes</td>
              <td class="mono" style="font-size: 10px;">{sha256}</td>
            </tr>
            """)
        carve_table = "".join(carve_rows)
        carve_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-malicious);">
          <h2>🧠 In-Memory Carved Payloads &amp; Shellcode ({len(carve_data)})</h2>
          <table>
            <thead>
              <tr>
                <th style="width: 90px;">Time</th>
                <th style="width: 140px;">Target Process</th>
                <th style="width: 140px;">Technique</th>
                <th>Dump Artifact Path</th>
                <th style="width: 100px;">Size</th>
                <th>SHA-256 Hash</th>
              </tr>
            </thead>
            <tbody>
              {carve_table}
            </tbody>
          </table>
        </div>
        """

    # Section 5: Analyst Field Notes & Observations section
    notes_data = report_data.get("notes", []) or report_data.get("analyst_notes", [])
    notes_section = ""
    if notes_data:
        notes_rows = []
        for n in notes_data:
            n_time = html.escape(str(n.get("created_at", "-")))
            n_author = html.escape(str(n.get("author", "Analyst")))
            n_title = html.escape(str(n.get("title", "Field Note")))
            n_content = html.escape(str(n.get("content", "")))
            n_sev = str(n.get("severity", "info")).upper()
            sev_class = "badge-malicious" if n_sev in ("CRITICAL", "MALICIOUS") else ("badge-suspicious" if n_sev in ("HIGH", "MEDIUM") else "badge-clean")
            notes_rows.append(f"""
            <tr>
              <td class="mono">{n_time}</td>
              <td><strong>{n_author}</strong></td>
              <td><span class="badge {sev_class}">{n_sev}</span></td>
              <td><strong>{n_title}</strong><br/><span style="color: var(--text-muted); font-size: 11px;">{n_content}</span></td>
            </tr>
            """)
        notes_table = "".join(notes_rows)
        notes_section = f"""
        <div class="card" style="border-left: 4px solid var(--color-info);">
          <h2>📝 Section 5: Analyst Field Notes &amp; Forensic Annotations ({len(notes_data)})</h2>
          <table>
            <thead>
              <tr>
                <th style="width: 140px;">Timestamp</th>
                <th style="width: 120px;">Author</th>
                <th style="width: 100px;">Severity</th>
                <th>Note &amp; Observations</th>
              </tr>
            </thead>
            <tbody>
              {notes_table}
            </tbody>
          </table>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>MalVim Forensic Report - {session_id}</title>
  <style>{CSS_DARK_THEME}</style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>MalVim Analysis Report</h1>
        <span>SESSION: {session_id}</span>
      </div>
      <div>
        <span class="badge {badge_cls}">{verdict} (SCORE: {score}/100)</span>
      </div>
    </header>

    {cfg_section}
    {phish_section}

    <div class="card">
      <h2>Target Sample Metadata</h2>
      <table>
        <tr><th style="width: 200px;">Filename</th><td>{sample_name}</td></tr>
        <tr><th>File Size</th><td>{size} bytes</td></tr>
        <tr><th>Architecture</th><td>{arch}</td></tr>
        <tr><th>SHA256</th><td>{sha256}</td></tr>
        <tr><th>MD5</th><td>{md5}</td></tr>
        <tr><th>SHA1</th><td>{sha1}</td></tr>
      </table>
    </div>

    {capa_section}

    <div class="card">
      <h2>Dropped File Artifacts (In-Flight Static Scans)</h2>
      <table>
        <thead>
          <tr>
            <th>Path</th>
            <th>SHA-256</th>
            <th>Size</th>
            <th>Verdict</th>
            <th>YARA Rules</th>
          </tr>
        </thead>
        <tbody>
          {dropped_table}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Network Indicators of Compromise (IOCs)</h2>
      <table>
        <thead>
          <tr>
            <th>Type</th>
            <th>Indicator Value</th>
            <th>Protocol</th>
            <th>First Seen</th>
          </tr>
        </thead>
        <tbody>
          {ioc_table}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>MITRE ATT&CK Matrix Findings</h2>
      <table>
        <thead>
          <tr>
            <th>Technique ID</th>
            <th>Name</th>
            <th>Tactic</th>
            <th>Detections</th>
          </tr>
        </thead>
        <tbody>
          {mitre_table}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Process Causality Tree (DAG)</h2>
      {process_tree_html}
    </div>

    {keyframe_gallery_html}

    {ids_section}

    {reg_section}

    {carve_section}

    {notes_section}

    <div class="card">
      <h2>Network Interceptions & Sinks</h2>
      <table>
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Type</th>
            <th>Request / Domain</th>
            <th>Response</th>
            <th>Bytes</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {network_table}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def generate_forensic_report(
    session_id: str,
    events: list[GuestEvent],
    network_sinks: list[NetworkSinkEntry],
    static_result: StaticAnalysisResult | None = None,
    duration_sec: int = 120,
    output_dir: Path | None = None,
    dropped_artifacts: list[dict[str, Any]] | None = None,
    iocs: dict[str, Any] | None = None,
    keyframes: list[dict[str, Any]] | None = None,
    phishing_result: dict[str, Any] | None = None,
    sample_name: str | None = None,
    honey_vault: dict[str, Any] | None = None,
    os_profile: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Generate both JSON and standalone HTML reports and write to disk."""
    # 1. Process tree
    process_nodes = build_process_tree(events, network_sinks=network_sinks)
    process_tree_dicts = [n.to_dict() for n in process_nodes]

    # 2. Unified timeline
    timeline = build_unified_timeline(events, network_sinks=network_sinks)

    # 3. Verdict
    resolved_sample_name = sample_name or (static_result.name if static_result else None)
    verdict = calculate_verdict(
        events,
        network_sinks=network_sinks,
        static_result=static_result,
        phishing_result=phishing_result,
        sample_name=resolved_sample_name,
    )

    # 4. Target sample metadata
    if static_result:
        sample_meta = {
            "name": static_result.name,
            "size_bytes": static_result.size_bytes,
            "mime_type": static_result.mime_type,
            "architecture": static_result.architecture,
            "hashes": static_result.hashes,
        }
        static_dict = static_result.to_dict()
    else:
        sample_meta = {
            "name": "sample.bin",
            "size_bytes": 0,
            "mime_type": "application/octet-stream",
            "architecture": "Unknown",
            "hashes": {"md5": "", "sha1": "", "sha256": ""},
        }
        static_dict = {}

    # 5. Windows Registry modifications & persistence
    registry_events: list[dict[str, Any]] = []
    for ev in events:
        if ev.category == "registry" or (ev.target and ev.target.type == "registry") or ev.action == "persistence":
            p = ev.target.path if ev.target else ""
            details = ev.target.details if ev.target else {}
            val = details.get("value") or details.get("details") or ""
            is_persist = any(k in p.lower() for k in (r"\run", r"\runonce", "winlogon", "services", "startup", r"policies\explorer\run")) or "T1547.001" in ev.tags
            is_tamper = any(k in p.lower() for k in ("windows defender", "policies\\system", "uac", "firewall", "security")) or "defense-evasion" in ev.tags
            registry_events.append({
                "pid": ev.actor.pid,
                "exe": ev.actor.exe,
                "action": ev.action,
                "key": p,
                "value": str(val),
                "is_persistence": is_persist,
                "is_tampering": is_tamper,
                "severity": ev.severity,
                "tags": ev.tags,
                "relative_sec": ev.relative_sec,
            })

    # 6. In-memory carved payloads (pe-sieve)
    carved_payloads: list[dict[str, Any]] = []
    for ev in events:
        if ev.category == "memory" and ev.action in ("carve", "dump"):
            p = ev.target.path if ev.target else ""
            details = ev.target.details if ev.target else {}
            carved_payloads.append({
                "pid": ev.actor.pid,
                "exe": ev.actor.exe,
                "path": p,
                "finding": details.get("finding", "injected_pe"),
                "scanner": details.get("scanner", "pe-sieve64"),
                "size": details.get("size", 0),
                "sha256": details.get("sha256", ""),
                "content_b64": details.get("content_b64", ""),
                "tags": ev.tags,
                "severity": ev.severity,
                "relative_sec": ev.relative_sec,
            })

    # 7. Mandiant capa static capabilities
    capa_dict = {}
    if static_result and getattr(static_result, "capa_results", None):
        cr = static_result.capa_results
        capa_dict = cr.to_dict() if hasattr(cr, "to_dict") else cr
    elif verdict and verdict.capa:
        capa_dict = verdict.capa

    # 8. Reconstruct or include Honey-Vault breaches & Ransomware Canary alerts
    resolved_honey_vault = dict(honey_vault) if isinstance(honey_vault, dict) else {}
    if not resolved_honey_vault.get("breached"):
        from .honey_vault import HoneyVaultManager
        hv_mgr = HoneyVaultManager(session_id=session_id)
        for ev in events:
            hv_mgr.process_event(ev)
        if hv_mgr.is_breached or not resolved_honey_vault:
            resolved_honey_vault = hv_mgr.get_summary()

    ransomware_alerts: list[dict[str, Any]] = []
    seen_ransom_paths: set[str] = set()
    for ev in events:
        if ev.action == "ransomware_canary_tripped" or "data_encrypted" in ev.tags or "ransomware" in ev.tags:
            t_path = (ev.target.path if ev.target else "") or ""
            details = (ev.target.details if ev.target else {}) or {}
            key = f"{ev.action}:{t_path}:{details.get('rule', '')}"
            if key not in seen_ransom_paths:
                seen_ransom_paths.add(key)
                ransomware_alerts.append({
                    "action": ev.action,
                    "path": t_path,
                    "pid": ev.actor.pid if ev.actor else 0,
                    "exe": ev.actor.exe if ev.actor else "",
                    "cmdline": ev.actor.cmdline if ev.actor else "",
                    "entropy": details.get("entropy", 0.0),
                    "reason": details.get("reason") or details.get("rule") or ("Ransomware canary/extension encryption detected" if t_path else "Recovery inhibition command detected"),
                    "relative_sec": ev.relative_sec,
                    "tags": list(ev.tags),
                })

    report_data: dict[str, Any] = {
        "session_id": session_id,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "duration_sec": duration_sec,
        "os_profile": os_profile or "linux_alpine",
        "sample": sample_meta,
        "static_analysis": static_dict,
        "verdict": verdict.to_dict(),
        "capa": capa_dict,
        "process_tree": process_tree_dicts,
        "network_sinks": [s.to_dict() for s in network_sinks],
        "dropped_artifacts": dropped_artifacts or [],
        "registry_modifications": registry_events,
        "carved_payloads": carved_payloads,
        "honey_vault": resolved_honey_vault,
        "ransomware_alerts": ransomware_alerts,
        "iocs": iocs or {},
        "keyframes": keyframes or [],
        "phishing": phishing_result or {},
        "events_count": len(events),
        "timeline": timeline,
    }

    from .similarity import compute_attack_sequence_hash
    sim_hashes_dict = dict(static_dict.get("similarity_hashes") or {}) if static_dict else {}
    attack_seq_h, tech_seq = compute_attack_sequence_hash(verdict.mitreTechniques)
    sim_hashes_dict["attack_sequence_hash"] = attack_seq_h
    sim_hashes_dict["technique_sequence"] = tech_seq
    report_data["similarity_hashes"] = sim_hashes_dict

    html_content = generate_html_report(report_data)

    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "report.json"
        html_path = output_dir / "report.html"

        json_path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
        html_path.write_text(html_content, encoding="utf-8")
        logger.info("Forensic report saved to %s and %s", json_path, html_path)

    return report_data, html_content

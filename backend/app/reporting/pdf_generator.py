"""OpenWare Headless Server-Side PDF Dossier Generator.

Compiles an authoritative, print-ready executive forensic PDF dossier from
session report.json data. Operates 100% air-gapped with zero remote dependencies,
using headless Chromium / Playwright with ReportLab pure-python fallback.
"""

from __future__ import annotations

import html
import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger("malvim.reporting.pdf")


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    return str(val)


def _render_dossier_html(report_data: dict[str, Any]) -> str:
    """Generate self-contained, print-optimized HTML for executive PDF compilation."""
    session_id = html.escape(_safe_str(report_data.get("session_id"), "standby"))
    gen_time = html.escape(_safe_str(report_data.get("generated_at"), "N/A"))
    duration = _safe_str(report_data.get("duration_sec"), "0")

    # Sample metadata
    sample = report_data.get("sample") or {}
    sample_name = html.escape(_safe_str(sample.get("name") or report_data.get("sample_name"), "Unknown Sample"))
    sample_size = sample.get("size_bytes", 0)
    sample_arch = html.escape(_safe_str(sample.get("architecture"), "Unknown"))
    sample_mime = html.escape(_safe_str(sample.get("mime_type"), "application/octet-stream"))
    hashes = sample.get("hashes") or {}
    sha256 = html.escape(_safe_str(hashes.get("sha256") or sample.get("sha256"), "N/A"))
    md5 = html.escape(_safe_str(hashes.get("md5") or sample.get("md5"), "N/A"))
    sha1 = html.escape(_safe_str(hashes.get("sha1") or sample.get("sha1"), "N/A"))

    # Verdict metadata
    verdict_info = report_data.get("verdict") or {}
    verdict = html.escape(_safe_str(verdict_info.get("verdict"), "UNKNOWN").upper())
    score = int(verdict_info.get("score", 0))
    confidence = float(verdict_info.get("confidence", 1.0)) * 100

    if verdict == "MALICIOUS" or score >= 60:
        badge_bg = "#dc2626"
        badge_border = "#991b1b"
        badge_text = "#ffffff"
        verdict_label = "MALICIOUS THREAT DETECTED"
    elif verdict == "SUSPICIOUS" or score >= 30:
        badge_bg = "#d97706"
        badge_border = "#92400e"
        badge_text = "#ffffff"
        verdict_label = "SUSPICIOUS ACTIVITY DETECTED"
    else:
        badge_bg = "#16a34a"
        badge_border = "#166534"
        badge_text = "#ffffff"
        verdict_label = "BENIGN / CLEAN WORKFLOW"

    # Section 1: Process Tree
    process_tree = report_data.get("process_tree") or []
    process_rows = []
    for proc in process_tree:
        pid = html.escape(_safe_str(proc.get("pid"), "-"))
        ppid = html.escape(_safe_str(proc.get("ppid"), "-"))
        name = html.escape(_safe_str(proc.get("name") or proc.get("exe"), "unknown"))
        cmdline = html.escape(_safe_str(proc.get("cmdline") or proc.get("command_line"), "-"))
        spawn_t = f"+{float(proc.get('spawn_time', proc.get('relative_sec', 0.0))):.2f}s"
        severity = html.escape(_safe_str(proc.get("severity") or proc.get("threat_level"), "info").upper())
        sev_color = "#dc2626" if severity in ("MALICIOUS", "CRITICAL") else ("#d97706" if severity == "SUSPICIOUS" else "#2563eb")

        process_rows.append(f"""
        <tr>
          <td class="mono font-bold">{pid}</td>
          <td class="mono">{ppid}</td>
          <td class="mono"><strong>{name}</strong></td>
          <td class="mono cmd-cell">{cmdline}</td>
          <td>{spawn_t}</td>
          <td><span class="badge-mini" style="background:{sev_color};">{severity}</span></td>
        </tr>
        """)
    process_table = "".join(process_rows) or "<tr><td colspan='6' class='empty-cell'>No guest child processes spawned during analysis.</td></tr>"

    # Section 2: MITRE ATT&CK Matrix
    mitre_techniques = verdict_info.get("mitreTechniques") or report_data.get("iocs", {}).get("mitre_techniques") or []
    mitre_rows = []
    for m in mitre_techniques:
        tech_id = html.escape(_safe_str(m.get("id"), "T1059"))
        tech_name = html.escape(_safe_str(m.get("name"), "Generic Execution"))
        tactic = html.escape(_safe_str(m.get("tactic"), "Execution"))
        count = _safe_str(m.get("count", 1))
        conf_val = f"{int(float(m.get('confidence', 0.8)) * 100)}%"

        mitre_rows.append(f"""
        <tr>
          <td class="mono font-bold" style="color:#d97706;">{tech_id}</td>
          <td><strong>{tech_name}</strong></td>
          <td><span class="badge-tag">{tactic}</span></td>
          <td>{count}</td>
          <td>{conf_val}</td>
        </tr>
        """)
    mitre_table = "".join(mitre_rows) or "<tr><td colspan='5' class='empty-cell'>No specific MITRE ATT&amp;CK techniques identified.</td></tr>"

    # Section 3: Extracted Network IOCs & Dropped Files
    network_sinks = report_data.get("network_sinks") or []
    net_rows = []
    for s in network_sinks:
        proto = html.escape(_safe_str(s.get("type"), "TCP").upper())
        req = html.escape(_safe_str(s.get("request"), "-"))
        resp = html.escape(_safe_str(s.get("response"), "-"))
        status = html.escape(_safe_str(s.get("status"), "sinked"))
        rel_t = f"+{float(s.get('relative_sec', 0.0)):.2f}s"
        bytes_n = _safe_str(s.get("bytes", 0))

        net_rows.append(f"""
        <tr>
          <td>{rel_t}</td>
          <td><span class="badge-tag">{proto}</span></td>
          <td class="mono">{req}</td>
          <td class="mono">{resp}</td>
          <td>{bytes_n} B</td>
          <td>{status}</td>
        </tr>
        """)
    net_table = "".join(net_rows) or "<tr><td colspan='6' class='empty-cell'>No outbound network interceptions or DNS queries observed.</td></tr>"

    dropped_artifacts = report_data.get("dropped_artifacts") or report_data.get("iocs", {}).get("files") or []
    dropped_rows = []
    for art in dropped_artifacts:
        path = html.escape(_safe_str(art.get("path") or art.get("name"), "-"))
        d_sha256 = html.escape(_safe_str(art.get("sha256"), "-"))
        sz = _safe_str(art.get("size_bytes") or art.get("size"), 0)
        threat = html.escape(_safe_str(art.get("threat_verdict") or art.get("threat"), "info").upper())
        threat_color = "#dc2626" if threat == "MALICIOUS" else ("#d97706" if threat == "SUSPICIOUS" else "#16a34a")

        dropped_rows.append(f"""
        <tr>
          <td class="mono"><strong>{path}</strong></td>
          <td class="mono text-xs">{d_sha256}</td>
          <td>{sz} B</td>
          <td><span class="badge-mini" style="background:{threat_color};">{threat}</span></td>
        </tr>
        """)
    dropped_table = "".join(dropped_rows) or "<tr><td colspan='4' class='empty-cell'>No secondary payloads dropped on guest filesystem.</td></tr>"

    # Section 4: Verdict Provenance & Score Breakdown
    score_breakdown = verdict_info.get("score_breakdown") or []
    provenance_rows = []
    for item in score_breakdown:
        rule = html.escape(_safe_str(item.get("rule"), "Behavior Trigger"))
        tid = html.escape(_safe_str(item.get("technique_id"), "-"))
        pts = item.get("points", 0)
        cat = html.escape(_safe_str(item.get("category"), "telemetry"))
        reason = html.escape(_safe_str(item.get("reason"), "Observed indicator"))

        provenance_rows.append(f"""
        <tr>
          <td><strong>{rule}</strong></td>
          <td class="mono" style="color:#d97706;">{tid}</td>
          <td class="font-bold" style="color:#dc2626;">+{pts} pts</td>
          <td><span class="badge-tag">{cat}</span></td>
          <td class="text-sm">{reason}</td>
        </tr>
        """)
    provenance_table = "".join(provenance_rows) or "<tr><td colspan='5' class='empty-cell'>Baseline heuristic score with zero high-confidence triggers.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>OpenWare Forensic Dossier - {session_id}</title>
  <style>
    @page {{
      size: A4 portrait;
      margin: 10mm 12mm 10mm 12mm;
    }}
    @media print {{
      body {{
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }}
      .no-break {{
        page-break-inside: avoid;
      }}
    }}
    * {{
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }}
    body {{
      font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      font-size: 11px;
      line-height: 1.4;
      color: #0f172a;
      background: #ffffff;
      padding: 0;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }}
    .header-banner {{
      background: #091a2b;
      color: #ffffff;
      padding: 16px 20px;
      border-bottom: 3px solid #00b4d8;
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }}
    .brand-title {{
      font-size: 18px;
      font-weight: 800;
      letter-spacing: -0.5px;
      color: #00b4d8;
    }}
    .brand-sub {{
      font-size: 10px;
      color: #94a3b8;
      font-family: ui-monospace, monospace;
      margin-top: 2px;
    }}
    .header-meta {{
      text-align: right;
      font-family: ui-monospace, monospace;
      font-size: 10px;
      color: #cbd5e1;
    }}
    .verdict-card {{
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-left: 6px solid {badge_bg};
      padding: 12px 16px;
      margin-bottom: 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }}
    .verdict-main {{
      display: flex;
      flex-direction: column;
      gap: 3px;
    }}
    .verdict-title {{
      font-size: 14px;
      font-weight: 800;
      color: {badge_bg};
      letter-spacing: 0.5px;
    }}
    .verdict-sub {{
      font-size: 11px;
      color: #475569;
    }}
    .score-badge {{
      background: {badge_bg};
      color: {badge_text};
      padding: 8px 16px;
      border-radius: 6px;
      font-weight: 800;
      font-size: 20px;
      font-family: ui-monospace, monospace;
      text-align: center;
      border: 1px solid {badge_border};
    }}
    .score-sub {{
      font-size: 9px;
      font-weight: normal;
      display: block;
      opacity: 0.9;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 14px;
    }}
    .card {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 4px;
      padding: 10px 12px;
      margin-bottom: 12px;
    }}
    .section-title {{
      font-size: 12px;
      font-weight: 700;
      color: #0f172a;
      border-bottom: 1px solid #e2e8f0;
      padding-bottom: 4px;
      margin-bottom: 8px;
      display: flex;
      align-items: center;
      gap: 6px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 10px;
      margin-top: 4px;
    }}
    th {{
      background: #f1f5f9;
      color: #334155;
      font-weight: 700;
      text-align: left;
      padding: 5px 8px;
      border: 1px solid #e2e8f0;
      font-family: ui-monospace, monospace;
      font-size: 9px;
      text-transform: uppercase;
    }}
    td {{
      padding: 5px 8px;
      border: 1px solid #e2e8f0;
      color: #1e293b;
    }}
    tr:nth-child(even) {{
      background: #f8fafc;
    }}
    .cmd-cell {{
      max-width: 260px;
      word-break: break-all;
      font-size: 9px;
    }}
    .empty-cell {{
      color: #64748b;
      font-style: italic;
      text-align: center;
      padding: 8px !important;
    }}
    .badge-mini {{
      display: inline-block;
      color: #ffffff;
      font-size: 8px;
      font-weight: 700;
      padding: 2px 5px;
      border-radius: 3px;
      font-family: ui-monospace, monospace;
    }}
    .badge-tag {{
      display: inline-block;
      background: #e2e8f0;
      color: #334155;
      font-size: 8px;
      font-weight: 600;
      padding: 1px 4px;
      border-radius: 2px;
      font-family: ui-monospace, monospace;
    }}
    .footer-bar {{
      margin-top: 16px;
      padding-top: 8px;
      border-top: 1px solid #cbd5e1;
      display: flex;
      justify-content: space-between;
      color: #64748b;
      font-size: 9px;
      font-family: ui-monospace, monospace;
    }}
  </style>
</head>
<body>
  <div class="header-banner">
    <div>
      <div class="brand-title">🛡️ OPENWARE MALWARE ANALYSIS DOSSIER</div>
      <div class="brand-sub">AIR-GAPPED KVM/QEMU MICROVM HYPERVISOR · ZERO CLOUD LEAKS</div>
    </div>
    <div class="header-meta">
      <div>SESSION: <strong>{session_id}</strong></div>
      <div>GENERATED: {gen_time}</div>
      <div>DURATION: {duration}s</div>
    </div>
  </div>

  <div class="verdict-card no-break">
    <div class="verdict-main">
      <div class="verdict-title">{verdict_label}</div>
      <div class="verdict-sub">Target Sample: <strong>{sample_name}</strong> · Confidence: <strong>{confidence:.1f}%</strong> · Sandbox Engine: QEMU KVM</div>
    </div>
    <div class="score-badge">
      {score}<span style="font-size:12px;">/100</span>
      <span class="score-sub">{verdict}</span>
    </div>
  </div>

  <div class="card no-break">
    <div class="section-title">Target Sample Metadata &amp; Cryptographic Hashes</div>
    <table>
      <tr>
        <th style="width:140px;">Sample Name</th><td class="mono font-bold">{sample_name}</td>
        <th style="width:140px;">File Size</th><td>{sample_size} bytes</td>
      </tr>
      <tr>
        <th>MIME Classification</th><td>{sample_mime}</td>
        <th>Target Architecture</th><td>{sample_arch}</td>
      </tr>
      <tr>
        <th>SHA-256</th><td colspan="3" class="mono text-xs">{sha256}</td>
      </tr>
      <tr>
        <th>SHA-1</th><td colspan="3" class="mono text-xs">{sha1}</td>
      </tr>
      <tr>
        <th>MD5</th><td colspan="3" class="mono text-xs">{md5}</td>
      </tr>
    </table>
  </div>

  <div class="card no-break">
    <div class="section-title">Section 1: Dynamic Process Tree &amp; Execution Hierarchy</div>
    <table>
      <thead>
        <tr>
          <th style="width:50px;">PID</th>
          <th style="width:50px;">PPID</th>
          <th style="width:110px;">Executable</th>
          <th>Spawn Command Line</th>
          <th style="width:65px;">Time</th>
          <th style="width:75px;">Threat</th>
        </tr>
      </thead>
      <tbody>
        {process_table}
      </tbody>
    </table>
  </div>

  <div class="card no-break">
    <div class="section-title">Section 2: MITRE ATT&amp;CK Matrix Behavioral Mapping</div>
    <table>
      <thead>
        <tr>
          <th style="width:85px;">Technique ID</th>
          <th>Technique Name</th>
          <th style="width:140px;">ATT&amp;CK Tactic</th>
          <th style="width:60px;">Events</th>
          <th style="width:75px;">Confidence</th>
        </tr>
      </thead>
      <tbody>
        {mitre_table}
      </tbody>
    </table>
  </div>

  <div class="card no-break">
    <div class="section-title">Section 3: Extracted Network IOCs &amp; Interceptions</div>
    <table>
      <thead>
        <tr>
          <th style="width:65px;">Time</th>
          <th style="width:65px;">Proto</th>
          <th>Target Flow / Request</th>
          <th>Synthetic Sink Response</th>
          <th style="width:65px;">Payload</th>
          <th style="width:75px;">Status</th>
        </tr>
      </thead>
      <tbody>
        {net_table}
      </tbody>
    </table>
  </div>

  <div class="card no-break">
    <div class="section-title">Section 3b: Dropped Files &amp; Extracted Artifacts</div>
    <table>
      <thead>
        <tr>
          <th>Artifact Filesystem Path</th>
          <th>SHA-256 Checksum</th>
          <th style="width:75px;">File Size</th>
          <th style="width:85px;">Static Verdict</th>
        </tr>
      </thead>
      <tbody>
        {dropped_table}
      </tbody>
    </table>
  </div>

  <div class="card no-break">
    <div class="section-title">Section 4: Deterministic Verdict Provenance &amp; Scoring Logic</div>
    <table>
      <thead>
        <tr>
          <th>Detection Rule / Signature</th>
          <th style="width:85px;">Technique</th>
          <th style="width:75px;">Impact</th>
          <th style="width:90px;">Category</th>
          <th>Trigger Evidence &amp; Provenance</th>
        </tr>
      </thead>
      <tbody>
        {provenance_table}
      </tbody>
    </table>
  </div>

  <div class="footer-bar">
    <div>OpenWare Autonomous Malware Analysis Sandbox · Version 1.6-prod</div>
    <div>CONFIDENTIAL &amp; PROPRIETARY FORENSIC INTELLIGENCE</div>
  </div>
</body>
</html>
"""


def _generate_reportlab_pdf(report_data: dict[str, Any], output_path: Path | None = None) -> bytes:
    """Fallback pure-Python PDF generator utilizing ReportLab."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    except ImportError as err:
        raise RuntimeError("Neither Chromium nor ReportLab is available for PDF compilation") from err

    import io

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=30,
        rightMargin=30,
        topMargin=30,
        bottomMargin=30,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=18,
        textColor=colors.HexColor("#091a2b"),
    )
    subtitle_style = ParagraphStyle(
        "DocSubTitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=11,
        textColor=colors.HexColor("#64748b"),
    )
    h2_style = ParagraphStyle(
        "DocH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=8,
        spaceAfter=4,
    )
    cell_style = ParagraphStyle(
        "DocCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10,
    )
    cell_mono = ParagraphStyle(
        "DocCellMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7,
        leading=9,
    )

    session_id = _safe_str(report_data.get("session_id"), "standby")
    sample_name = _safe_str(report_data.get("sample", {}).get("name"), "Unknown Sample")
    verdict = _safe_str(report_data.get("verdict", {}).get("verdict"), "UNKNOWN").upper()
    score = int(report_data.get("verdict", {}).get("score", 0))

    story = []
    story.append(Paragraph("OPENWARE MALWARE ANALYSIS EXECUTIVE DOSSIER", title_style))
    story.append(Paragraph(f"Session: {session_id} | Sample: {sample_name} | Generated via OutPost KVM Sandbox", subtitle_style))
    story.append(Spacer(1, 10))

    # Verdict Box
    verdict_color = colors.HexColor("#dc2626") if verdict == "MALICIOUS" or score >= 60 else colors.HexColor("#16a34a")
    v_data = [
        [
            Paragraph(f"<b>THREAT VERDICT:</b> {verdict}<br/>Score: <b>{score}/100</b>", cell_style),
            Paragraph(f"<b>Target Sample:</b> {sample_name}<br/><b>Session ID:</b> {session_id}", cell_style),
        ]
    ]
    v_table = Table(v_data, colWidths=[260, 260])
    v_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 1.5, verdict_color),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(v_table)
    story.append(Spacer(1, 10))

    # Section 1: Process Hierarchy
    story.append(Paragraph("Section 1: Dynamic Process Tree &amp; Execution Hierarchy", h2_style))
    proc_rows = [["PID", "PPID", "Executable", "Command Line", "Time", "Threat"]]
    for proc in (report_data.get("process_tree") or [])[:15]:
        proc_rows.append([
            _safe_str(proc.get("pid"), "-"),
            _safe_str(proc.get("ppid"), "-"),
            _safe_str(proc.get("name") or proc.get("exe"), "-"),
            _safe_str(proc.get("cmdline") or proc.get("command_line"), "-")[:45],
            f"+{float(proc.get('spawn_time', 0.0)):.1f}s",
            _safe_str(proc.get("severity"), "info").upper(),
        ])
    if len(proc_rows) == 1:
        proc_rows.append(["-", "-", "No child processes spawned", "-", "-", "-"])
    p_tab = Table([[Paragraph(c, cell_mono if i in (0, 1, 3) else cell_style) for i, c in enumerate(r)] for r in proc_rows], colWidths=[35, 35, 90, 240, 50, 70])
    p_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(p_tab)
    story.append(Spacer(1, 10))

    # Section 2: MITRE ATT&CK
    story.append(Paragraph("Section 2: MITRE ATT&amp;CK Matrix Mapping", h2_style))
    mitre_rows = [["Technique ID", "Technique Name", "Tactic", "Count"]]
    for m in (report_data.get("verdict", {}).get("mitreTechniques") or [])[:12]:
        mitre_rows.append([
            _safe_str(m.get("id"), "-"),
            _safe_str(m.get("name"), "-"),
            _safe_str(m.get("tactic"), "-"),
            _safe_str(m.get("count", 1)),
        ])
    if len(mitre_rows) == 1:
        mitre_rows.append(["-", "No techniques detected", "-", "-"])
    m_tab = Table([[Paragraph(c, cell_mono if i == 0 else cell_style) for i, c in enumerate(r)] for r in mitre_rows], colWidths=[80, 220, 150, 70])
    m_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(m_tab)
    story.append(Spacer(1, 10))

    # Section 3: Network IOCs & Dropped Artifacts
    story.append(Paragraph("Section 3: Network Interceptions &amp; Dropped Files", h2_style))
    net_rows = [["Time", "Type", "Request", "Response", "Bytes"]]
    for s in (report_data.get("network_sinks") or [])[:10]:
        net_rows.append([
            f"+{float(s.get('relative_sec', 0.0)):.1f}s",
            _safe_str(s.get("type"), "TCP").upper(),
            _safe_str(s.get("request"), "-")[:50],
            _safe_str(s.get("response"), "-")[:30],
            f"{s.get('bytes', 0)} B",
        ])
    if len(net_rows) == 1:
        net_rows.append(["-", "-", "No network sinks intercepted", "-", "-"])
    n_tab = Table([[Paragraph(c, cell_mono if i in (2, 3) else cell_style) for i, c in enumerate(r)] for r in net_rows], colWidths=[45, 45, 230, 130, 70])
    n_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(n_tab)
    story.append(Spacer(1, 10))

    # Section 4: Provenance
    story.append(Paragraph("Section 4: Deterministic Verdict Provenance Breakdown", h2_style))
    prov_rows = [["Detection Rule", "Technique", "Points", "Reason"]]
    for item in (report_data.get("verdict", {}).get("score_breakdown") or [])[:10]:
        prov_rows.append([
            _safe_str(item.get("rule"), "-")[:35],
            _safe_str(item.get("technique_id"), "-"),
            f"+{item.get('points', 0)}",
            _safe_str(item.get("reason"), "-")[:60],
        ])
    if len(prov_rows) == 1:
        prov_rows.append(["-", "-", "0", "Baseline clean session"])
    pr_tab = Table([[Paragraph(c, cell_mono if i == 1 else cell_style) for i, c in enumerate(r)] for r in prov_rows], colWidths=[150, 70, 50, 250])
    pr_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(pr_tab)

    doc.build(story)
    pdf_bytes = buffer.getvalue()

    if output_path:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(pdf_bytes)

    return pdf_bytes


def generate_pdf_report(
    report_data: dict[str, Any],
    output_path: Path | str | None = None,
    force_regenerate: bool = False,
) -> bytes:
    """Generate an executive PDF dossier from session report data.

    Attempts compilation via headless Chromium for pixel-perfect fidelity;
    falls back cleanly to ReportLab if Chromium is absent.
    Caches output at output_path if provided.
    """
    if output_path and not force_regenerate:
        out_p = Path(output_path)
        if out_p.exists() and out_p.stat().st_size > 0:
            logger.info("Serving cached PDF dossier from %s", out_p)
            return out_p.read_bytes()

    html_content = _render_dossier_html(report_data)

    # Locate Chromium or Chrome
    browser_bin = (
        shutil.which("chromium")
        or shutil.which("google-chrome")
        or shutil.which("chromium-browser")
        or os.environ.get("CHROMIUM_PATH")
    )

    if browser_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as f_html:
            f_html.write(html_content)
            tmp_html = f_html.name

        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f_pdf:
            tmp_pdf = f_pdf.name

        try:
            cmd = [
                browser_bin,
                "--headless",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--no-pdf-header-footer",
                f"--print-to-pdf={tmp_pdf}",
                tmp_html,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if res.returncode == 0 and os.path.exists(tmp_pdf) and os.path.getsize(tmp_pdf) > 0:
                pdf_bytes = Path(tmp_pdf).read_bytes()
                if output_path:
                    out_p = Path(output_path)
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_bytes(pdf_bytes)
                return pdf_bytes
            else:
                logger.warning("Chromium PDF export exited %s (%s). Falling back to ReportLab.", res.returncode, res.stderr)
        except Exception as exc:
            logger.warning("Chromium PDF rendering error: %s. Falling back to ReportLab.", exc)
        finally:
            try:
                os.unlink(tmp_html)
            except Exception:
                pass
            try:
                os.unlink(tmp_pdf)
            except Exception:
                pass

    # Fallback to ReportLab pure-python engine
    logger.info("Compiling executive PDF dossier using ReportLab pure-python engine")
    return _generate_reportlab_pdf(report_data, output_path=Path(output_path) if output_path else None)


def generate_session_pdf(
    session_dir: Path,
    session_id: str,
    report_data: dict[str, Any] | None = None,
    force_regenerate: bool = False,
) -> Path:
    """Ensure report.pdf exists inside the session directory and return its path."""
    pdf_path = session_dir / "report.pdf"
    if pdf_path.exists() and pdf_path.stat().st_size > 0 and not force_regenerate:
        return pdf_path

    if not report_data:
        report_json_path = session_dir / "report.json"
        if report_json_path.exists():
            report_data = json.loads(report_json_path.read_text(encoding="utf-8"))
        else:
            report_data = {
                "session_id": session_id,
                "generated_at": "N/A",
                "sample": {"name": "sample.bin", "hashes": {}},
                "verdict": {"verdict": "UNKNOWN", "score": 0},
            }

    generate_pdf_report(report_data, output_path=pdf_path, force_regenerate=force_regenerate)
    return pdf_path

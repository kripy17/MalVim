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
from xml.sax.saxutils import escape as xml_escape

logger = logging.getLogger("malvim.reporting.pdf")


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    return str(val)


def _flatten_process_tree(
    nodes: list[dict[str, Any]] | None,
    depth: int = 0,
) -> list[dict[str, Any]]:
    """Flatten hierarchical ProcessNodeData trees depth-first while preserving depth."""
    flat: list[dict[str, Any]] = []
    if not nodes:
        return flat
    for node in nodes:
        if not isinstance(node, dict):
            continue
        flat.append({**node, "_depth": depth})
        children = node.get("children") or []
        if isinstance(children, list) and children:
            flat.extend(_flatten_process_tree(children, depth=depth + 1))
    return flat


def _extract_proc_fields(proc: dict[str, Any]) -> dict[str, Any]:
    """Normalize process node fields across canonical ProcessNodeData.to_dict() and legacy schemas."""
    depth = int(proc.get("_depth", 0))
    exe = _safe_str(proc.get("exe") or proc.get("name"), "unknown")
    cmdline = _safe_str(proc.get("cmdline") or proc.get("command_line"), "-")

    raw_time = proc.get("startTimeSec")
    if raw_time is None:
        raw_time = proc.get("spawn_time")
    if raw_time is None:
        raw_time = proc.get("relative_sec", 0.0)
    try:
        start_time_sec = float(raw_time)
    except (TypeError, ValueError):
        start_time_sec = 0.0

    risk_raw = proc.get("risk") or proc.get("severity") or proc.get("threat_level") or "info"
    severity = _safe_str(risk_raw, "info").upper()
    return {
        "depth": depth,
        "pid": _safe_str(proc.get("pid"), "-"),
        "ppid": _safe_str(proc.get("ppid"), "-"),
        "exe": exe,
        "indented_exe": f"{'  ' * depth}{exe}",
        "cmdline": cmdline,
        "start_time_sec": start_time_sec,
        "severity": severity,
    }


def _normalize_report_data(report_data: dict[str, Any]) -> dict[str, Any]:
    """Normalize top-level report_data and nested report_data['session'] schemas."""
    session_block = report_data.get("session") if isinstance(report_data.get("session"), dict) else {}

    session_id = _safe_str(
        report_data.get("session_id") or session_block.get("session_id") or session_block.get("id"),
        "standby",
    )
    gen_time = _safe_str(
        report_data.get("generated_at")
        or session_block.get("generated_at")
        or session_block.get("created_at_iso"),
        "N/A",
    )
    raw_duration = (
        report_data.get("duration_sec")
        if report_data.get("duration_sec") is not None
        else session_block.get("duration_sec", 0)
    )
    duration = _safe_str(raw_duration, "0")

    sample = report_data.get("sample") or session_block.get("sample") or {}
    if not isinstance(sample, dict):
        sample = {}
    sample_name = _safe_str(
        sample.get("name") or report_data.get("sample_name") or session_block.get("sample_name"),
        "Unknown Sample",
    )
    raw_size = sample.get("size_bytes")
    if raw_size is None:
        raw_size = sample.get("size")
    if raw_size is None:
        raw_size = report_data.get("sample_size")
    if raw_size is None:
        raw_size = session_block.get("sample_size", 0)
    sample_size = raw_size if raw_size is not None else 0

    sample_arch = _safe_str(
        sample.get("architecture") or report_data.get("architecture") or session_block.get("os_profile"),
        "Unknown",
    )
    sample_mime = _safe_str(sample.get("mime_type"), "application/octet-stream")
    hashes = sample.get("hashes") if isinstance(sample.get("hashes"), dict) else {}
    sha256 = _safe_str(
        hashes.get("sha256") or sample.get("sha256") or report_data.get("sample_sha256") or session_block.get("sample_sha256"),
        "N/A",
    )
    md5 = _safe_str(
        hashes.get("md5") or sample.get("md5") or report_data.get("sample_md5") or session_block.get("sample_md5"),
        "N/A",
    )
    sha1 = _safe_str(hashes.get("sha1") or sample.get("sha1"), "N/A")

    verdict_info = report_data.get("verdict") or session_block.get("verdict") or {}
    if not isinstance(verdict_info, dict):
        verdict_info = {}
    verdict = _safe_str(verdict_info.get("verdict"), "UNKNOWN").upper()
    try:
        score = int(verdict_info.get("score", 0))
    except (TypeError, ValueError):
        score = 0
    try:
        confidence = float(verdict_info.get("confidence", 1.0)) * 100
    except (TypeError, ValueError):
        confidence = 0.0

    iocs = report_data.get("iocs") if isinstance(report_data.get("iocs"), dict) else {}
    mitre_techniques = (
        verdict_info.get("mitreTechniques")
        or iocs.get("mitre_techniques")
        or []
    )
    process_tree = report_data.get("process_tree") or session_block.get("process_tree") or []
    network_sinks = report_data.get("network_sinks") or session_block.get("network_sinks") or []
    dropped_artifacts = (
        report_data.get("dropped_artifacts")
        or session_block.get("dropped_artifacts")
        or iocs.get("files")
        or []
    )
    score_breakdown = list(verdict_info.get("score_breakdown") or [])
    if not score_breakdown and score > 0:
        detected_sigs = verdict_info.get("detectedSignatures") or []
        sig_note = (
            f"Detected signatures: {', '.join(_safe_str(s) for s in detected_sigs)}"
            if detected_sigs
            else f"Archive/heuristic composite threat score {score}/100 ({verdict})"
        )
        lead_tid = (
            _safe_str(mitre_techniques[0].get("id"), "-")
            if mitre_techniques and isinstance(mitre_techniques[0], dict)
            else "-"
        )
        score_breakdown = [
            {
                "rule": f"Composite Verdict ({verdict})",
                "technique_id": lead_tid,
                "points": score,
                "category": "verdict",
                "reason": sig_note,
            }
        ]

    return {
        "session_id": session_id,
        "gen_time": gen_time,
        "duration": duration,
        "sample_name": sample_name,
        "sample_size": sample_size,
        "sample_arch": sample_arch,
        "sample_mime": sample_mime,
        "sha256": sha256,
        "md5": md5,
        "sha1": sha1,
        "verdict": verdict,
        "score": score,
        "confidence": confidence,
        "mitre_techniques": mitre_techniques,
        "flat_processes": _flatten_process_tree(process_tree),
        "network_sinks": network_sinks,
        "dropped_artifacts": dropped_artifacts,
        "score_breakdown": score_breakdown,
        "notes": report_data.get("notes") or report_data.get("analyst_notes") or [],
    }


def _render_dossier_html(report_data: dict[str, Any]) -> str:
    """Generate self-contained, print-optimized HTML for executive PDF compilation."""
    norm = _normalize_report_data(report_data)
    session_id = html.escape(norm["session_id"])
    gen_time = html.escape(norm["gen_time"])
    duration = html.escape(norm["duration"])

    sample_name = html.escape(norm["sample_name"])
    sample_size = norm["sample_size"]
    sample_arch = html.escape(norm["sample_arch"])
    sample_mime = html.escape(norm["sample_mime"])
    sha256 = html.escape(norm["sha256"])
    md5 = html.escape(norm["md5"])
    sha1 = html.escape(norm["sha1"])

    verdict = html.escape(norm["verdict"])
    score = norm["score"]
    confidence = norm["confidence"]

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

    # Section 1: Process Tree (flattened recursively to include nested children)
    process_rows = []
    for proc in norm["flat_processes"]:
        pf = _extract_proc_fields(proc)
        pid = html.escape(pf["pid"])
        ppid = html.escape(pf["ppid"])
        depth = pf["depth"]
        indent_html = "&nbsp;&nbsp;" * depth if depth > 0 else ""
        exe_display = html.escape(pf["exe"])
        cmdline = html.escape(pf["cmdline"])
        spawn_t = f"+{pf['start_time_sec']:.2f}s"
        severity = html.escape(pf["severity"])
        sev_color = (
            "#dc2626"
            if severity in ("MALICIOUS", "CRITICAL", "HIGH")
            else ("#d97706" if severity in ("SUSPICIOUS", "MEDIUM") else "#2563eb")
        )

        process_rows.append(f"""
        <tr>
          <td class="mono font-bold">{pid}</td>
          <td class="mono">{ppid}</td>
          <td class="mono">{indent_html}<strong>{exe_display}</strong></td>
          <td class="mono cmd-cell">{cmdline}</td>
          <td>{spawn_t}</td>
          <td><span class="badge-mini" style="background:{sev_color};">{severity}</span></td>
        </tr>
        """)
    process_table = "".join(process_rows) or "<tr><td colspan='6' class='empty-cell'>No guest child processes spawned during analysis.</td></tr>"

    # Section 2: MITRE ATT&CK Matrix
    mitre_techniques = norm["mitre_techniques"]
    mitre_rows = []
    for m in mitre_techniques:
        tech_id = html.escape(_safe_str(m.get("id"), "T1059"))
        tech_name = html.escape(_safe_str(m.get("name"), "Generic Execution"))
        tactic = html.escape(_safe_str(m.get("tactic"), "Execution"))
        count = html.escape(_safe_str(m.get("count", 1)))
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
    network_sinks = norm["network_sinks"]
    net_rows = []
    for s in network_sinks:
        proto = html.escape(_safe_str(s.get("type"), "TCP").upper())
        req = html.escape(_safe_str(s.get("request"), "-"))
        resp = html.escape(_safe_str(s.get("response"), "-"))
        status = html.escape(_safe_str(s.get("status"), "sinked"))
        rel_t = f"+{float(s.get('relative_sec', 0.0)):.2f}s"
        bytes_n = html.escape(_safe_str(s.get("bytes", 0)))

        net_rows.append(f"""
        <tr>
          <td>{rel_t}</td>
          <td><span class="badge-tag">{proto}</span></td>
          <td class="mono">{req}</td>
          <td class="mono">{resp}</td>
          <td style="white-space:nowrap;">{bytes_n} B</td>
          <td>{status}</td>
        </tr>
        """)
    net_table = "".join(net_rows) or "<tr><td colspan='6' class='empty-cell'>No outbound network interceptions or DNS queries observed.</td></tr>"

    dropped_artifacts = norm["dropped_artifacts"]
    dropped_rows = []
    for art in dropped_artifacts:
        path = html.escape(_safe_str(art.get("path") or art.get("name"), "-"))
        d_sha256 = html.escape(_safe_str(art.get("sha256"), "-"))
        sz = html.escape(_safe_str(art.get("size_bytes") if art.get("size_bytes") is not None else art.get("size", 0)))
        threat = html.escape(_safe_str(art.get("threat_verdict") or art.get("threat"), "info").upper())
        threat_color = "#dc2626" if threat == "MALICIOUS" else ("#d97706" if threat == "SUSPICIOUS" else "#16a34a")

        dropped_rows.append(f"""
        <tr>
          <td class="mono"><strong>{path}</strong></td>
          <td class="mono text-xs">{d_sha256}</td>
          <td style="white-space:nowrap;">{sz} B</td>
          <td><span class="badge-mini" style="background:{threat_color};">{threat}</span></td>
        </tr>
        """)
    dropped_table = "".join(dropped_rows) or "<tr><td colspan='4' class='empty-cell'>No secondary payloads dropped on guest filesystem.</td></tr>"

    # Section 4: Verdict Provenance & Score Breakdown
    score_breakdown = norm["score_breakdown"]
    provenance_rows = []
    for item in score_breakdown:
        rule = html.escape(_safe_str(item.get("rule"), "Behavior Trigger"))
        tid = html.escape(_safe_str(item.get("technique_id"), "-"))
        pts = html.escape(_safe_str(item.get("points", 0)))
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
    provenance_table = "".join(provenance_rows) or "<tr><td colspan='5' class='empty-cell'>Baseline clean session with zero malicious triggers.</td></tr>"

    # Section 5: Analyst Field Notes & Forensic Annotations
    notes_list = norm.get("notes", [])
    notes_rows = []
    for n in notes_list:
        n_dict = n if isinstance(n, dict) else (n.to_dict() if hasattr(n, "to_dict") else {})
        n_time = html.escape(_safe_str(n_dict.get("created_at"), "-"))
        n_author = html.escape(_safe_str(n_dict.get("author"), "Analyst"))
        n_title = html.escape(_safe_str(n_dict.get("title"), "Field Note"))
        n_content = html.escape(_safe_str(n_dict.get("content"), ""))
        n_sev = _safe_str(n_dict.get("severity"), "info").upper()
        sev_color = "#dc2626" if n_sev in ("MALICIOUS", "CRITICAL") else ("#d97706" if n_sev in ("SUSPICIOUS", "HIGH", "MEDIUM") else "#16a34a")

        notes_rows.append(f"""
        <tr>
          <td class="mono text-xs">{n_time}</td>
          <td><strong>{n_author}</strong></td>
          <td><span class="badge-mini" style="background:{sev_color};">{n_sev}</span></td>
          <td><strong>{n_title}</strong><br/><span class="text-xs text-muted">{n_content}</span></td>
        </tr>
        """)
    notes_table = "".join(notes_rows) or "<tr><td colspan='4' class='empty-cell'>No analyst notes recorded for this investigation.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>OpenWare Forensic Dossier - MalVim Analysis Report - {session_id}</title>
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
      <div class="brand-sub">AIR-GAPPED KVM/QEMU MICROVM HYPERVISOR · ZERO CLOUD LEAKS · MalVim Analysis Report</div>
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
          <th style="min-width:90px; white-space:nowrap;">File Size</th>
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

  <div class="card no-break">
    <div class="section-title">Section 5: Analyst Field Notes &amp; Forensic Annotations</div>
    <table>
      <thead>
        <tr>
          <th style="width:130px;">Timestamp</th>
          <th style="width:100px;">Author</th>
          <th style="width:85px;">Severity</th>
          <th>Note Title &amp; Findings</th>
        </tr>
      </thead>
      <tbody>
        {notes_table}
      </tbody>
    </table>
  </div>

  <div class="footer-bar">
    <div>OpenWare Autonomous Malware Analysis Sandbox · Version 1.10-prod</div>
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
        from reportlab.platypus import KeepTogether, SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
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
        keepWithNext=True,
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

    norm = _normalize_report_data(report_data)
    session_id = norm["session_id"]
    sample_name = norm["sample_name"]
    verdict = norm["verdict"]
    score = norm["score"]

    story = []
    story.append(Paragraph("OPENWARE MALWARE ANALYSIS EXECUTIVE DOSSIER", title_style))
    story.append(
        Paragraph(
            f"Session: {xml_escape(session_id)} | Sample: {xml_escape(sample_name)} | Generated via OpenWare KVM Sandbox",
            subtitle_style,
        )
    )
    story.append(Spacer(1, 10))

    # Verdict Box
    verdict_color = (
        colors.HexColor("#dc2626")
        if verdict == "MALICIOUS" or score >= 60
        else (colors.HexColor("#d97706") if verdict == "SUSPICIOUS" or score >= 30 else colors.HexColor("#16a34a"))
    )
    mal = report_data.get("verdict", {}).get("malpedia") or {}
    mal_text = f"<br/><b>Malpedia Family:</b> {xml_escape(mal.get('canonical_name', ''))} [{xml_escape(mal.get('category', ''))}]" if mal.get("canonical_name") else ""
    v_data = [
        [
            Paragraph(f"<b>THREAT VERDICT:</b> {xml_escape(verdict)}<br/>Score: <b>{score}/100</b>{mal_text}", cell_style),
            Paragraph(f"<b>Target Sample:</b> {xml_escape(sample_name)}<br/><b>Session ID:</b> {xml_escape(session_id)}", cell_style),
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

    def _p(text: str, style: Any, nbsp_prefix_len: int = 0) -> Paragraph:
        prefix = "&#160;" * nbsp_prefix_len if nbsp_prefix_len > 0 else ""
        return Paragraph(f"{prefix}{xml_escape(text)}", style)

    # Section 1: Process Hierarchy
    story.append(Paragraph("Section 1: Dynamic Process Tree &amp; Execution Hierarchy", h2_style))
    proc_table_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("PID", "PPID", "Executable", "Command Line", "Time", "Threat")]
    ]
    for proc in norm["flat_processes"][:60]:
        pf = _extract_proc_fields(proc)
        depth = pf["depth"]
        proc_table_rows.append([
            _p(pf["pid"], cell_mono),
            _p(pf["ppid"], cell_mono),
            _p(pf["exe"], cell_style, nbsp_prefix_len=depth * 2),
            _p(pf["cmdline"][:90], cell_mono),
            _p(f"+{pf['start_time_sec']:.2f}s", cell_style),
            _p(pf["severity"], cell_style),
        ])
    if len(proc_table_rows) == 1:
        proc_table_rows.append([
            _p("-", cell_mono),
            _p("-", cell_mono),
            _p("No child processes spawned", cell_style),
            _p("-", cell_mono),
            _p("-", cell_style),
            _p("-", cell_style),
        ])
    p_tab = Table(proc_table_rows, colWidths=[35, 35, 95, 235, 50, 70])
    p_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(p_tab)
    story.append(Spacer(1, 10))

    # Section 2: MITRE ATT&CK
    story.append(Paragraph("Section 2: MITRE ATT&amp;CK Matrix Mapping", h2_style))
    mitre_table_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("Technique ID", "Technique Name", "Tactic", "Count")]
    ]
    for m in norm["mitre_techniques"][:15]:
        mitre_table_rows.append([
            _p(_safe_str(m.get("id"), "-"), cell_mono),
            _p(_safe_str(m.get("name"), "-"), cell_style),
            _p(_safe_str(m.get("tactic"), "-"), cell_style),
            _p(_safe_str(m.get("count", 1)), cell_style),
        ])
    if len(mitre_table_rows) == 1:
        mitre_table_rows.append([
            _p("-", cell_mono),
            _p("No techniques detected", cell_style),
            _p("-", cell_style),
            _p("-", cell_style),
        ])
    m_tab = Table(mitre_table_rows, colWidths=[80, 220, 150, 70])
    m_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(m_tab)
    story.append(Spacer(1, 10))

    # Section 3: Network IOCs
    story.append(Paragraph("Section 3: Extracted Network IOCs &amp; Interceptions", h2_style))
    net_table_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("Time", "Type", "Request", "Response", "Bytes")]
    ]
    for s in norm["network_sinks"][:15]:
        net_table_rows.append([
            _p(f"+{float(s.get('relative_sec', 0.0)):.2f}s", cell_style),
            _p(_safe_str(s.get("type"), "TCP").upper(), cell_style),
            _p(_safe_str(s.get("request"), "-")[:60], cell_mono),
            _p(_safe_str(s.get("response"), "-")[:35], cell_mono),
            _p(f"{_safe_str(s.get('bytes', 0))} B", cell_style),
        ])
    if len(net_table_rows) == 1:
        net_table_rows.append([
            _p("-", cell_style),
            _p("-", cell_style),
            _p("No network sinks intercepted", cell_mono),
            _p("-", cell_mono),
            _p("-", cell_style),
        ])
    n_tab = Table(net_table_rows, colWidths=[45, 45, 230, 130, 70])
    n_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(n_tab)
    story.append(Spacer(1, 10))

    # Section 3b: Dropped Files & Artifacts
    story.append(Paragraph("Section 3b: Dropped Files &amp; Extracted Artifacts", h2_style))
    drop_table_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("Artifact Path", "SHA-256 Checksum", "File Size", "Static Verdict")]
    ]
    for art in norm["dropped_artifacts"][:15]:
        sz = _safe_str(art.get("size_bytes") if art.get("size_bytes") is not None else art.get("size", 0))
        threat = _safe_str(art.get("threat_verdict") or art.get("threat"), "info").upper()
        drop_table_rows.append([
            _p(_safe_str(art.get("path") or art.get("name"), "-"), cell_mono),
            _p(_safe_str(art.get("sha256"), "-"), cell_mono),
            _p(f"{sz} B", cell_style),
            _p(threat, cell_style),
        ])
    if len(drop_table_rows) == 1:
        drop_table_rows.append([
            _p("No secondary payloads dropped on guest filesystem", cell_style),
            _p("-", cell_mono),
            _p("-", cell_style),
            _p("-", cell_style),
        ])
    d_tab = Table(drop_table_rows, colWidths=[180, 195, 65, 80])
    d_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(d_tab)
    story.append(Spacer(1, 10))

    # Section 4: Provenance
    prov_table_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("Detection Rule", "Technique", "Points", "Reason")]
    ]
    for item in norm["score_breakdown"][:15]:
        prov_table_rows.append([
            _p(_safe_str(item.get("rule"), "-")[:45], cell_style),
            _p(_safe_str(item.get("technique_id"), "-"), cell_mono),
            _p(f"+{_safe_str(item.get('points', 0))}", cell_style),
            _p(_safe_str(item.get("reason"), "-")[:80], cell_style),
        ])
    if len(prov_table_rows) == 1:
        prov_table_rows.append([
            _p("-", cell_style),
            _p("-", cell_mono),
            _p("0", cell_style),
            _p("Baseline clean session with zero malicious triggers", cell_style),
        ])
    pr_tab = Table(prov_table_rows, colWidths=[150, 70, 50, 250], repeatRows=1)
    pr_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(
        KeepTogether([
            Paragraph("Section 4: Deterministic Verdict Provenance Breakdown", h2_style),
            pr_tab,
        ])
    )

    # Section 5: Analyst Field Notes & Annotations
    notes_rows: list[list[Paragraph]] = [
        [_p(h, cell_style) for h in ("Timestamp", "Author", "Severity", "Note & Findings")]
    ]
    for n in norm.get("notes", []):
        n_dict = n if isinstance(n, dict) else (n.to_dict() if hasattr(n, "to_dict") else {})
        notes_rows.append([
            _p(_safe_str(n_dict.get("created_at"), "-")[:19], cell_mono),
            _p(_safe_str(n_dict.get("author"), "Analyst")[:20], cell_style),
            _p(_safe_str(n_dict.get("severity"), "info").upper(), cell_style),
            _p(f"<b>{_safe_str(n_dict.get('title'), '')}</b>: {_safe_str(n_dict.get('content'), '')}"[:120], cell_style),
        ])
    if len(notes_rows) == 1:
        notes_rows.append([
            _p("-", cell_mono),
            _p("-", cell_style),
            _p("-", cell_style),
            _p("No analyst notes recorded for this investigation", cell_style),
        ])
    notes_tab = Table(notes_rows, colWidths=[100, 80, 60, 280], repeatRows=1)
    notes_tab.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(
        KeepTogether([
            Paragraph("Section 5: Analyst Field Notes &amp; Forensic Annotations", h2_style),
            notes_tab,
        ])
    )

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

    # Dynamically inject analyst notes from notes.json if present
    try:
        from ..telemetry.annotations import load_notes
        notes = load_notes(session_dir, session_id=session_id)
        if notes:
            report_data["notes"] = [n.to_dict() for n in notes]
    except Exception:
        pass

    generate_pdf_report(report_data, output_path=pdf_path, force_regenerate=force_regenerate)
    return pdf_path

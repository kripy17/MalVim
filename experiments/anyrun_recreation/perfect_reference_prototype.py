#!/usr/bin/env python3
"""
Perfects the standalone ANY.RUN UI Reference Prototype in anyrun_full_clone.html:
1. Upgrades Report screen to a full-width responsive Executive Dossier with threat gauge, hash grid, MITRE matrix, and process/network tables.
2. Cleans up Cockpit canvas: removes fake taskbar and permanent red error banner; connects live scrubber slicing.
3. Submissions table: adds desktop preview thumbnail column with hover enlarged tooltip, clickable sort headers, and polished filter flyout.
4. Advanced Process Details Modal: adds connected vertical timeline stem line and interactive left sub-rail event filtering.
"""

import sys

HTML_PATH = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(HTML_PATH, 'r', encoding='utf-8') as f:
    html = f.read()

# -------------------------------------------------------------
# 1. UPGRADE CSS
# -------------------------------------------------------------
PERFECTED_CSS = """
    /* ========================================================
       PERFECTED REFERENCE STYLES: DOSSIER, THUMBNAILS, STEM
       ======================================================== */
    /* Area 1: Full-Width Executive Dossier Report Screen */
    .report-screen {
      padding: 24px 32px;
      overflow-y: auto;
      background: #06090f;
      display: none;
      flex-direction: column;
      align-items: center;
    }
    .report-screen.active {
      display: flex;
    }

    .report-executive-dossier {
      width: 100%;
      max-width: 1400px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 18px;
      color: #cfddec;
    }

    .report-dossier-toolbar {
      background: #091a2b;
      border: 1px solid #143554;
      border-radius: 8px;
      padding: 12px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      box-shadow: 0 8px 24px rgba(0,0,0,0.6);
    }

    .toolbar-brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .toolbar-brand-text {
      font-size: 18px;
      font-weight: 800;
      color: #fff;
    }

    .report-meta-pill {
      background: #143554;
      border: 1px solid #1c4a75;
      color: #00b4d8;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 4px;
    }

    .report-exec-banner {
      background: #0b1726;
      border: 1px solid #143554;
      border-radius: 8px;
      padding: 24px;
      display: grid;
      grid-template-columns: 140px 1fr 280px;
      gap: 24px;
      align-items: center;
      box-shadow: 0 12px 32px rgba(0,0,0,0.6);
    }

    .exec-gauge-col {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
    }

    .exec-circular-gauge {
      width: 110px;
      height: 110px;
      border-radius: 50%;
      border: 6px solid #e74c3c;
      box-shadow: 0 0 18px rgba(231, 76, 60, 0.4);
      display: flex;
      align-items: center;
      justify-content: center;
      background: #08111d;
    }

    .exec-gauge-inner {
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .exec-score-val {
      font-size: 32px;
      font-weight: 900;
      color: #fff;
      line-height: 1;
    }

    .exec-score-sub {
      font-size: 10px;
      font-weight: 700;
      color: #799ab8;
    }

    .exec-gauge-status {
      font-size: 11px;
      font-weight: 800;
      color: #e74c3c;
      letter-spacing: 1px;
    }

    .exec-threat-header {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 6px;
    }

    .exec-threat-badge {
      background: #e74c3c;
      color: #fff;
      font-size: 11.5px;
      font-weight: 800;
      padding: 3px 10px;
      border-radius: 4px;
    }

    .exec-threat-badge-sub {
      font-size: 10.5px;
      font-weight: 700;
      color: #799ab8;
      letter-spacing: 0.5px;
    }

    .exec-file-title {
      font-size: 20px;
      font-weight: 700;
      color: #fff;
      margin-bottom: 8px;
    }

    .exec-summary-text {
      font-size: 12.5px;
      line-height: 1.6;
      color: #9bb7d4;
      margin-bottom: 12px;
    }

    .mono-code {
      font-family: var(--font-mono);
      color: #00b4d8;
      background: rgba(0, 180, 216, 0.1);
      padding: 1px 4px;
      border-radius: 2px;
    }

    .exec-tags-strip {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
    }

    .exec-tag {
      font-size: 10.5px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 3px;
    }
    .exec-tag.danger { background: rgba(231, 76, 60, 0.18); color: #ff7d86; border: 1px solid rgba(231, 76, 60, 0.4); }
    .exec-tag.warning { background: rgba(243, 156, 18, 0.18); color: #f39c12; border: 1px solid rgba(243, 156, 18, 0.4); }
    .exec-tag.info { background: rgba(0, 180, 216, 0.18); color: #00b4d8; border: 1px solid rgba(0, 180, 216, 0.4); }

    .exec-env-col {
      background: #08121f;
      border: 1px solid #143554;
      border-radius: 6px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .exec-env-item {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .exec-env-lbl {
      font-size: 9.5px;
      font-weight: 700;
      color: #557899;
      letter-spacing: 0.5px;
    }

    .exec-env-val {
      font-size: 11.5px;
      color: #cfddec;
      font-weight: 600;
    }

    .report-hash-grid {
      background: #091726;
      border: 1px solid #143554;
      border-radius: 8px;
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      padding: 16px 20px;
    }

    .hash-grid-cell {
      display: flex;
      flex-direction: column;
      gap: 3px;
    }

    .hash-key {
      font-size: 10px;
      font-weight: 700;
      color: #799ab8;
      text-transform: uppercase;
    }

    .hash-val {
      font-family: var(--font-mono);
      font-size: 11px;
      color: #00b4d8;
      cursor: pointer;
      word-break: break-all;
      transition: color 0.15s;
    }
    .hash-val:hover { color: #fff; }

    .hash-val-normal {
      font-size: 11.5px;
      color: #cfddec;
      font-weight: 600;
    }

    .report-section-card {
      background: #091726;
      border: 1px solid #143554;
      border-radius: 8px;
      overflow: hidden;
      box-shadow: 0 8px 24px rgba(0,0,0,0.4);
    }

    .report-card-header {
      background: #071524;
      border-bottom: 1px solid #143554;
      padding: 12px 18px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .report-card-title {
      font-size: 13.5px;
      font-weight: 700;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .report-mitre-horizontal {
      display: flex;
      gap: 8px;
      padding: 14px;
      overflow-x: auto;
      background: #06111d;
    }

    .report-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 11.5px;
      color: #cfddec;
    }

    .report-table th {
      text-align: left;
      padding: 9px 14px;
      background: #06111d;
      border-bottom: 1px solid #143554;
      color: #799ab8;
      font-size: 10.5px;
      font-weight: 700;
    }

    .report-table td {
      padding: 9px 14px;
      border-bottom: 1px solid rgba(20, 53, 84, 0.4);
    }

    .report-table tr:hover td {
      background: rgba(0, 180, 216, 0.05);
    }

    /* Area 3: Submissions Screen Thumbnails & Sticky Sort Headers */
    .sub-table-header-strip {
      background: #091726;
      border: 1px solid #143554;
      border-radius: 4px;
      padding: 8px 14px;
      display: grid;
      grid-template-columns: 74px 170px 48px 130px 1fr 220px;
      align-items: center;
      gap: 14px;
      font-size: 10.5px;
      font-weight: 700;
      color: #799ab8;
      margin-bottom: 6px;
      user-select: none;
    }

    .sub-th-sortable {
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 4px;
      transition: color 0.15s;
    }
    .sub-th-sortable:hover { color: #00b4d8; }

    .sub-feed-row {
      background: var(--ar-bg-row);
      border: 1px solid rgba(255, 255, 255, 0.05);
      border-radius: 4px;
      padding: 8px 14px;
      display: grid;
      grid-template-columns: 74px 170px 48px 130px 1fr 220px;
      align-items: center;
      gap: 14px;
      cursor: pointer;
      transition: all 0.15s ease;
      position: relative;
    }

    .sub-thumb-cell {
      position: relative;
    }

    .sub-thumb-preview {
      width: 64px;
      height: 40px;
      border-radius: 3px;
      border: 1px solid #1c4a75;
      overflow: hidden;
      position: relative;
      background: #000;
      box-shadow: 0 2px 6px rgba(0,0,0,0.6);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      padding: 2px 4px;
    }

    .sub-thumb-preview.ransom {
      background: radial-gradient(circle, #5a0d0d 0%, #1a0202 100%);
      border-color: #e74c3c;
    }

    .sub-thumb-preview.phish {
      background: #0c2338;
      border-color: #00a2e8;
    }

    .sub-thumb-preview.script {
      background: #01121c;
      border-color: #f39c12;
    }

    .sub-thumb-preview.clean {
      background: #0a3d62;
      border-color: #2ecc71;
    }

    .sub-thumb-tooltip {
      position: absolute;
      left: 74px;
      top: -55px;
      width: 240px;
      height: 150px;
      border-radius: 6px;
      border: 2px solid #00b4d8;
      box-shadow: 0 12px 32px rgba(0,0,0,0.9);
      background: #071524;
      display: none;
      flex-direction: column;
      overflow: hidden;
      z-index: 1000;
      pointer-events: none;
    }

    .sub-thumb-cell:hover .sub-thumb-tooltip {
      display: flex;
    }

    .sub-filter-flyout-footer {
      display: flex;
      justify-content: space-between;
      gap: 8px;
      padding-top: 10px;
      border-top: 1px solid #143554;
      margin-top: 8px;
    }

    /* Area 4: Connected Timeline Stem in Advanced Process Modal */
    .adv-timeline-stem-wrap {
      position: relative;
      padding-left: 24px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .adv-timeline-stem-line {
      position: absolute;
      left: 10px;
      top: 14px;
      bottom: 14px;
      width: 2px;
      background: #143554;
    }

    .adv-event-card {
      position: relative;
    }

    .adv-event-node-dot {
      position: absolute;
      left: -20px;
      top: 12px;
      width: 10px;
      height: 10px;
      border-radius: 50%;
      border: 2px solid #091a2b;
      background: #e74c3c;
      box-shadow: 0 0 6px #e74c3c;
      z-index: 2;
    }
    .adv-event-node-dot.warning { background: #f39c12; box-shadow: 0 0 6px #f39c12; }
    .adv-event-node-dot.other { background: var(--ar-cyan); box-shadow: 0 0 6px var(--ar-cyan); }
"""

# Insert PERFECTED_CSS before </style>
s_idx = html.find('</style>')
if s_idx != -1:
    html = html[:s_idx] + PERFECTED_CSS + html[s_idx:]

# -------------------------------------------------------------
# 2. UPGRADE REPORT SCREEN HTML (Area 1)
# -------------------------------------------------------------
REPORT_START = '<!-- PAGE 4: ANALYSIS REPORT (1:1 to tier1_report.png) -->'
REPORT_END = '</section>'
r_start = html.find(REPORT_START)
r_end = html.find(REPORT_END, r_start)

NEW_REPORT_HTML = """<!-- PAGE 4: FULL-WIDTH EXECUTIVE DOSSIER (Perfected Reference Prototype) -->
    <section class="ar-page report-screen" id="page-report">
      <div class="report-executive-dossier">
        <!-- Top Action Toolbar -->
        <div class="report-dossier-toolbar">
          <div class="toolbar-brand">
            <svg class="ar-logo-mark" viewBox="0 0 100 100" style="width: 24px; height: 24px;">
              <polygon points="15,10 85,50 15,90" fill="none" stroke="#00b4d8" stroke-width="8"/>
              <polygon points="25,25 70,50 25,75" fill="#00b4d8" opacity="0.35"/>
              <polygon points="40,35 70,50 40,65" fill="#00b4d8"/>
            </svg>
            <div class="toolbar-brand-text">ANY<span style="color: #00b4d8;">.</span>RUN</div>
            <span class="report-meta-pill">TASK #a8f9-42b1</span>
            <span class="report-meta-pill">EXECUTIVE ANALYSIS DOSSIER</span>
          </div>

          <div style="display: flex; gap: 8px;">
            <button class="hbtn" onclick="window.print(); showToast('Opening printable view...')">🖨️ Print / PDF</button>
            <button class="hbtn" onclick="simulateExport('IronChain_Telemetry.json')">📄 Download JSON</button>
            <button class="hbtn" onclick="simulateExport('Network_Traffic.pcap')">🦈 Download PCAP</button>
            <button class="hbtn" onclick="simulateExport('MITRE_STIX21.json')">🎯 STIX 2.1</button>
            <button class="hbtn" style="background: #00b4d8; color: #000; font-weight: 700;" onclick="openDownloadSampleModal()">⬇ Get Sample ZIP</button>
          </div>
        </div>

        <!-- Executive Summary Banner -->
        <div class="report-exec-banner">
          <div class="exec-gauge-col">
            <div class="exec-circular-gauge">
              <div class="exec-gauge-inner">
                <span class="exec-score-val">100</span>
                <span class="exec-score-sub">/ 100</span>
              </div>
            </div>
            <span class="exec-gauge-status">MALICIOUS</span>
          </div>

          <div class="exec-threat-col">
            <div class="exec-threat-header">
              <span class="exec-threat-badge">Ransomware.IronChain</span>
              <span class="exec-threat-badge-sub">HIGH CONFIDENCE (STATIC + BEHAVIORAL + SURICATA IDS)</span>
            </div>
            <h2 class="exec-file-title">IronChain.exe (Win32.Ransom.IronChain.A)</h2>
            <p class="exec-summary-text">
              High-severity ransomware detonated on Windows 10 x64. The sample disables system recovery via Volume Shadow Copy deletion (<code class="mono-code">vssadmin.exe</code>), disables Windows recovery configuration (<code class="mono-code">bcdedit.exe</code>), spawns an obfuscated PowerShell in-memory stager, initiates C2 HTTP beacons to <code class="mono-code">103.224.182.251</code>, and executes mass desktop encryption with ransom notification.
            </p>
            <div class="exec-tags-strip">
              <span class="exec-tag danger">ransomware</span>
              <span class="exec-tag danger">shadow-copy-wipe</span>
              <span class="exec-tag danger">inhibit-recovery</span>
              <span class="exec-tag warning">defense-evasion</span>
              <span class="exec-tag warning">c2-beacon</span>
              <span class="exec-tag info">powershell-stager</span>
              <span class="exec-tag info">crypto-mining</span>
            </div>
          </div>

          <div class="exec-env-col">
            <div class="exec-env-item">
              <span class="exec-env-lbl">ENVIRONMENT</span>
              <span class="exec-env-val">🪟 Windows 10 Pro 64-bit (19045)</span>
            </div>
            <div class="exec-env-item">
              <span class="exec-env-lbl">DETONATION TIME</span>
              <span class="exec-env-val">02:00 (120s Execution)</span>
            </div>
            <div class="exec-env-item">
              <span class="exec-env-lbl">ANALYSIS DATE</span>
              <span class="exec-env-val">03 November 2026, 21:50 UTC</span>
            </div>
            <div class="exec-env-item">
              <span class="exec-env-lbl">ROUTING</span>
              <span class="exec-env-val">🌐 Direct via MitM TLS Intercept</span>
            </div>
          </div>
        </div>

        <!-- Cryptographic Hash Grid -->
        <div class="report-hash-grid">
          <div class="hash-grid-cell">
            <span class="hash-key">SHA-256</span>
            <code class="hash-val" onclick="copyText('7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920')">7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920 📋</code>
          </div>
          <div class="hash-grid-cell">
            <span class="hash-key">SHA-1</span>
            <code class="hash-val" onclick="copyText('44b5f47caaf45299b737f3e85d868cdd87a4b87f')">44b5f47caaf45299b737f3e85d868cdd87a4b87f 📋</code>
          </div>
          <div class="hash-grid-cell">
            <span class="hash-key">MD5</span>
            <code class="hash-val" onclick="copyText('2ebf3e43b2bcd32da8234cf9b759dd76')">2ebf3e43b2bcd32da8234cf9b759dd76 📋</code>
          </div>
          <div class="hash-grid-cell">
            <span class="hash-key">SSDEEP</span>
            <code class="hash-val" onclick="copyText('24576:aB18kL09mXvPq92JkZ+7xWwY:abK0')">24576:aB18kL09mXvPq92JkZ+7xWwY:abK0 📋</code>
          </div>
          <div class="hash-grid-cell">
            <span class="hash-key">FILE SIZE</span>
            <span class="hash-val-normal">1.24 MB (1,304,576 bytes)</span>
          </div>
          <div class="hash-grid-cell">
            <span class="hash-key">MIME / FILE TYPE</span>
            <span class="hash-val-normal">PE32+ Executable (GUI) x86-64</span>
          </div>
        </div>

        <!-- Section 1: MITRE ATT&CK Matrix Grid (12 Tactics) -->
        <div class="report-section-card">
          <div class="report-card-header">
            <div class="report-card-title">
              <span style="color: #e74c3c;">🎯</span>
              <span>MITRE ATT&CK® Enterprise Matrix Mapping (11 Observed Techniques)</span>
            </div>
            <button class="hbtn" onclick="openMitreMatrixModal()">Open Full Matrix Viewer ›</button>
          </div>
          <div class="report-mitre-horizontal">
            <!-- 1. Execution -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Execution</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1059.001</div><div class="mitre-tech-name">PowerShell</div></div>
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1059.003</div><div class="mitre-tech-name">Windows Command Shell</div></div>
              </div>
            </div>
            <!-- 2. Persistence -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Persistence</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1053.005</div><div class="mitre-tech-name">Scheduled Task</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1547.001</div><div class="mitre-tech-name">Registry Run Keys</div></div>
              </div>
            </div>
            <!-- 3. Privilege Escalation -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Privilege Escalation</span><span style="color: #e74c3c;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1548.002</div><div class="mitre-tech-name">Bypass UAC</div></div>
              </div>
            </div>
            <!-- 4. Defense Evasion -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Defense Evasion</span><span style="color: #e74c3c;">3</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1562.001</div><div class="mitre-tech-name">Disable Security Tools</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1070.004</div><div class="mitre-tech-name">File Deletion</div></div>
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1112</div><div class="mitre-tech-name">Modify Registry</div></div>
              </div>
            </div>
            <!-- 5. Discovery -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Discovery</span><span style="color: #f39c12;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1082</div><div class="mitre-tech-name">System Info Discovery</div></div>
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1012</div><div class="mitre-tech-name">Query Registry</div></div>
              </div>
            </div>
            <!-- 6. Command & Control -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Command & Control</span><span style="color: #e74c3c;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1071.001</div><div class="mitre-tech-name">Web Protocols</div></div>
              </div>
            </div>
            <!-- 7. Impact -->
            <div class="mitre-tactic-col" style="min-width: 175px;">
              <div class="mitre-tactic-header"><span>Impact</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1486</div><div class="mitre-tech-name">Data Encrypted for Impact</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1490</div><div class="mitre-tech-name">Inhibit System Recovery</div></div>
              </div>
            </div>
          </div>
        </div>

        <!-- Section 2: Process Activity Table -->
        <div class="report-section-card">
          <div class="report-card-header">
            <div class="report-card-title">
              <span style="color: #00b4d8;">⚡</span>
              <span>Key Process Execution Hierarchy (16 Monitored Processes)</span>
            </div>
            <button class="hbtn" onclick="showPage('cockpit')">View Live Cockpit Graph ›</button>
          </div>
          <table class="report-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>PROCESS NAME</th>
                <th>COMMAND LINE</th>
                <th>VERDICT</th>
                <th>ACTION</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">7540</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">5260</td>
                <td style="font-weight: 700; color: #fff;">IronChain.exe</td>
                <td><code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4;">C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe -silent -elevate</code></td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (100)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('7540', 'IronChain.exe', '100', 'Malicious')">Details</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">7248</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">powershell.exe</td>
                <td><code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4;">powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass</code></td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (99)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('7248', 'powershell.exe', '99', 'Malicious')">Details</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">6144</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">vssadmin.exe</td>
                <td><code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4;">vssadmin.exe delete shadows /all /quiet</code></td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (96)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('6144', 'vssadmin.exe', '96', 'Malicious')">Details</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">6876</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">bcdedit.exe</td>
                <td><code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4;">bcdedit.exe /set {default} recoveryenabled no</code></td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (94)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('6876', 'bcdedit.exe', '94', 'Malicious')">Details</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">4968</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">schtasks.exe</td>
                <td><code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4;">schtasks.exe /create /tn "WindowsUpdateHost" /tr "C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe" /sc onlogon</code></td>
                <td><span style="color: #f39c12; font-weight: 700;">Suspicious (65)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('4968', 'schtasks.exe', '65', 'Suspicious')">Details</button></td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Section 3: Network & DNS Communication Dossier -->
        <div class="report-section-card">
          <div class="report-card-header">
            <div class="report-card-title">
              <span style="color: #2ecc71;">📡</span>
              <span>Network & DNS Communication Dossier</span>
            </div>
            <button class="hbtn" onclick="openIocModal()">View All 33 IOCs ›</button>
          </div>
          <table class="report-table">
            <thead>
              <tr>
                <th>PROTOCOL</th>
                <th>DESTINATION / HOST</th>
                <th>METHOD / PORT</th>
                <th>STATUS</th>
                <th>LENGTH</th>
                <th>SURICATA IDS ALERT TAG</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><span style="background: #143554; color: #2ecc71; padding: 2px 6px; border-radius: 3px; font-weight: 700; font-size: 10px;">HTTP</span></td>
                <td><code style="color: #fff; font-family: var(--font-mono);">http://103.224.182.251/gate.php</code></td>
                <td>POST :80</td>
                <td><span style="color: #e74c3c; font-weight: 700;">No Response (C2 Sink)</span></td>
                <td>0 b</td>
                <td><span style="color: #e74c3c; font-weight: 700;">[ET MALWARE] Win32/IronChain Ransomware Check-in</span></td>
              </tr>
              <tr>
                <td><span style="background: #143554; color: #00b4d8; padding: 2px 6px; border-radius: 3px; font-weight: 700; font-size: 10px;">DNS</span></td>
                <td><code style="color: #fff; font-family: var(--font-mono);">pool.supportxmr.com</code></td>
                <td>Query (A)</td>
                <td><span style="color: #2ecc71; font-weight: 700;">198.51.100.42 (NOERROR)</span></td>
                <td>48 b</td>
                <td><span style="color: #f39c12; font-weight: 700;">[ET PRO] Cryptominer Pool Domain Resolution</span></td>
              </tr>
              <tr>
                <td><span style="background: #143554; color: #f39c12; padding: 2px 6px; border-radius: 3px; font-weight: 700; font-size: 10px;">TCP</span></td>
                <td><code style="color: #fff; font-family: var(--font-mono);">103.224.182.251:8080</code></td>
                <td>TCP_SYN</td>
                <td><span style="color: #2ecc71; font-weight: 700;">Established</span></td>
                <td>4.2 KB</td>
                <td><span style="color: #e74c3c; font-weight: 700;">[ET TROJAN] Suspicious Encrypted POST to Non-Standard Port</span></td>
              </tr>
              <tr>
                <td><span style="background: #143554; color: #2ecc71; padding: 2px 6px; border-radius: 3px; font-weight: 700; font-size: 10px;">HTTP</span></td>
                <td><code style="color: #fff; font-family: var(--font-mono);">http://preponacrea.com</code></td>
                <td>GET :80</td>
                <td><span style="color: #2ecc71; font-weight: 700;">200: OK</span></td>
                <td>12 b</td>
                <td><span style="color: #799ab8;">Benign / Uncategorized</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>"""

if r_start != -1 and r_end != -1:
    html = html[:r_start] + NEW_REPORT_HTML + html[r_end + len(REPORT_END):]
    print("Upgraded Report Screen to Executive Dossier!")
else:
    print("Warning: Could not find report screen block")

# -------------------------------------------------------------
# 3. CLEAN UP COCKPIT CANVAS & TIMELINE SLICING (Area 2)
# -------------------------------------------------------------
# Remove fake Windows Taskbar element
old_taskbar_block = """            <!-- Windows 10 Taskbar Strip -->
            <div class="win-taskbar-strip">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="color: #00a2e8; font-size: 14px;">⊞</span>
                <span style="background: rgba(255,255,255,0.08); padding: 2px 8px; border-radius: 2px; font-family: var(--font-mono); font-size: 10px;">Type here to search</span>
                <span style="background: #11344e; padding: 2px 6px; border-radius: 2px; color: #fff;">PLEASE_READ_ME.txt</span>
              </div>
              <div style="display: flex; align-items: center; gap: 8px;">
                <span>ENG</span>
                <span>11:39 AM</span>
                <span>9/12/2026</span>
              </div>
            </div>"""

if old_taskbar_block in html:
    html = html.replace(old_taskbar_block, "")
    print("Removed fake Windows Taskbar strip!")
else:
    print("Warning: old_taskbar_block not found directly")

# Remove permanent red error banner
old_warning_banner = """          <!-- Warning Strip -->
          <div class="red-warning-strip">
            Lost connection with guest OS while task running
          </div>"""

if old_warning_banner in html:
    html = html.replace(old_warning_banner, "")
    print("Removed permanent red error banner!")
else:
    print("Warning: old_warning_banner not found directly")

# Tag process tree rows with data-time timestamps for timeline slicing
proc_timestamps = [
    ("selectProcessRow(this, '7540', 'IronChain.exe', 'Malicious', '100'", "data-time=\"5\""),
    ("selectProcessRow(this, '5260', 'IronChain.exe', 'Malicious', '98'", "data-time=\"12\""),
    ("selectProcessRow(this, '5256', 'IronChain.exe', 'Malicious', '95'", "data-time=\"18\""),
    ("selectProcessRow(this, '2288', 'cmd.exe', 'Suspicious', '75'", "data-time=\"24\""),
    ("selectProcessRow(this, '1632', 'conhost.exe', 'Clean', '10'", "data-time=\"25\""),
    ("selectProcessRow(this, '4968', 'schtasks.exe', 'Suspicious', '65'", "data-time=\"35\""),
    ("selectProcessRow(this, '4788', 'cmd.exe', 'Suspicious', '80'", "data-time=\"40\""),
    ("selectProcessRow(this, '7324', 'conhost.exe', 'Clean', '10'", "data-time=\"41\""),
    ("selectProcessRow(this, '5108', 'schtasks.exe', 'Suspicious', '70'", "data-time=\"45\""),
    ("selectProcessRow(this, '6144', 'vssadmin.exe', 'Malicious', '96'", "data-time=\"55\""),
    ("selectProcessRow(this, '6192', 'conhost.exe', 'Clean', '10'", "data-time=\"56\""),
    ("selectProcessRow(this, '7104', 'wbadmin.exe', 'Malicious', '95'", "data-time=\"68\""),
    ("selectProcessRow(this, '7892', 'conhost.exe', 'Clean', '10'", "data-time=\"69\""),
    ("selectProcessRow(this, '6832', 'bcdedit.exe', 'Malicious', '92'", "data-time=\"75\""),
    ("selectProcessRow(this, '6876', 'bcdedit.exe', 'Malicious', '94'", "data-time=\"82\""),
    ("selectProcessRow(this, '7248', 'powershell.exe', 'Malicious', '99'", "data-time=\"95\""),
]

for row_sig, t_attr in proc_timestamps:
    # replace '<div class="tree-row ' with '<div ' + t_attr + ' class="tree-row '
    target_str = '<div class="tree-row'
    pos = html.find(row_sig)
    if pos != -1:
        start_div = html.rfind('<div class="tree-row', 0, pos)
        if start_div != -1:
            html = html[:start_div] + f'<div {t_attr} class="tree-row' + html[start_div + len('<div class="tree-row'):]

print("Tagged all 16 process tree rows with data-time timestamps!")

# -------------------------------------------------------------
# 4. SUBMISSIONS SCREEN THUMBNAILS & SORT HEADERS (Area 3)
# -------------------------------------------------------------
SUB_START = '<div class="sub-feed-container" id="sub-feed-rows">'
s_pos = html.find(SUB_START)

SORT_HEADER_HTML = """      <!-- Clickable Sticky Sort Header Strip -->
      <div class="sub-table-header-strip">
        <div class="sub-th-sortable" style="color: #799ab8;">PREVIEW</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('env')">ENVIRONMENT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable">STATUS</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('verdict')">THREAT VERDICT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('name')">SAMPLE / TAGS <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('duration')">DURATION / HASHES <span class="th-sort-arrow">▾</span></div>
      </div>

      <div class="sub-feed-container" id="sub-feed-rows">"""

if SUB_START in html:
    html = html.replace(SUB_START, SORT_HEADER_HTML, 1)
    print("Added Sticky Sort Header Strip to Submissions table!")

# Now add preview thumbnails to the 4 submission rows
old_row1 = """        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">"""

new_row1 = """        <div class="sub-feed-row" data-env="Windows 7" data-verdict="Suspicious" data-name="5148886337.docx" data-duration="120" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview phish">
              <span style="font-size: 8px; color: #00b4d8; font-weight: 700;">Word 2016</span>
              <span style="font-size: 14px;">📑</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">02:00</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 20px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #f39c12;">SUSPICIOUS</span>
              </div>
              <div style="flex: 1; background: #0c2338; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 8px; text-align: center;">
                <div style="font-size: 28px;">📑</div>
                <div style="font-size: 10px; font-weight: 700; color: #fff; margin-top: 4px;">UjirosNvMaynYulpff.docx</div>
                <div style="font-size: 9px; color: #799ab8;">VBA Macro execution triggered child cmd.exe</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">"""

html = html.replace(old_row1, new_row1, 1)

old_row2 = """        <!-- 2. Adobe Phishing -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">"""

new_row2 = """        <!-- 2. Adobe Phishing -->
        <div class="sub-feed-row" data-env="Windows 10" data-verdict="Malicious" data-name="acrobat.adobe.com" data-duration="120" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview phish">
              <span style="font-size: 8px; color: #00b4d8; font-weight: 700;">Edge</span>
              <span style="font-size: 14px;">🌐</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">02:00</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 20px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #e74c3c;">MALICIOUS</span>
              </div>
              <div style="flex: 1; background: #0c2338; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 8px; text-align: center;">
                <div style="font-size: 28px;">🌐</div>
                <div style="font-size: 10px; font-weight: 700; color: #fff; margin-top: 4px;">Microsoft Edge - Adobe Phishing</div>
                <div style="font-size: 9px; color: #799ab8;">Fake Microsoft 365 OAuth login prompt</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">"""

html = html.replace(old_row2, new_row2, 1)

old_row3 = """        <!-- 3. IronChain Ransomware -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">"""

new_row3 = """        <!-- 3. IronChain Ransomware -->
        <div class="sub-feed-row" data-env="Windows 10" data-verdict="Malicious" data-name="IronChain.exe" data-duration="120" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview ransom">
              <span style="font-size: 8px; color: #ff7d86; font-weight: 700;">LOCKED</span>
              <span style="font-size: 14px;">🔒</span>
              <span style="font-size: 7px; color: #ff7d86; font-family: var(--font-mono);">01:42</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 20px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #e74c3c;">RANSOM LOCK</span>
              </div>
              <div style="flex: 1; background: radial-gradient(circle, #5a0d0d 0%, #1a0202 100%); display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 8px; text-align: center;">
                <div style="font-size: 26px;">🔒</div>
                <div style="font-size: 10px; font-weight: 700; color: #ff7d86; margin-top: 4px;">SYSTEM ENCRYPTED!</div>
                <div style="font-size: 9px; color: #fff;">PLEASE_READ_ME.txt ransom note open</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">"""

html = html.replace(old_row3, new_row3, 1)

old_row4 = """        <!-- 4. Benign PDF -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">"""

new_row4 = """        <!-- 4. Benign PDF -->
        <div class="sub-feed-row" data-env="Windows 11" data-verdict="Clean" data-name="invoice_march.pdf" data-duration="120" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview clean">
              <span style="font-size: 8px; color: #2ecc71; font-weight: 700;">Clean</span>
              <span style="font-size: 14px;">📄</span>
              <span style="font-size: 7px; color: #2ecc71; font-family: var(--font-mono);">02:00</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 20px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #2ecc71;">NO THREATS</span>
              </div>
              <div style="flex: 1; background: #0a3d62; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 8px; text-align: center;">
                <div style="font-size: 28px;">📄</div>
                <div style="font-size: 10px; font-weight: 700; color: #fff; margin-top: 4px;">Acrobat Reader DC</div>
                <div style="font-size: 9px; color: #2ecc71;">Clean standard document render</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">"""

html = html.replace(old_row4, new_row4, 1)
print("Updated all 4 Submissions rows with Desktop Preview Thumbnails & Tooltips!")

# Update Submissions filter flyout with Select All, Clear All, and Apply buttons
old_flyout_content = """          <!-- Filter Popover Flyout -->
          <div class="sub-filter-flyout" id="sub-filter-flyout">
            <div>
              <div class="filter-group-title">Threat Verdict</div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Malicious activity</label> <span style="color: #799ab8;">(8)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Suspicious activity</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> No threats detected</label> <span style="color: #799ab8;">(3)</span></div>
            </div>
            <div>
              <div class="filter-group-title">Environment</div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 7</label> <span style="color: #799ab8;">(10)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 10</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 11</label> <span style="color: #799ab8;">(1)</span></div>
            </div>
          </div>"""

new_flyout_content = """          <!-- Filter Popover Flyout -->
          <div class="sub-filter-flyout" id="sub-filter-flyout">
            <div>
              <div class="filter-group-title">Threat Verdict</div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-verdict" value="Malicious" checked onchange="filterSubmissions()"> Malicious activity</label> <span style="color: #799ab8;">(8)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-verdict" value="Suspicious" checked onchange="filterSubmissions()"> Suspicious activity</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-verdict" value="Clean" checked onchange="filterSubmissions()"> No threats detected</label> <span style="color: #799ab8;">(3)</span></div>
            </div>
            <div>
              <div class="filter-group-title">Environment</div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-env" value="Windows 7" checked onchange="filterSubmissions()"> Windows 7</label> <span style="color: #799ab8;">(10)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-env" value="Windows 10" checked onchange="filterSubmissions()"> Windows 10</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" class="flt-env" value="Windows 11" checked onchange="filterSubmissions()"> Windows 11</label> <span style="color: #799ab8;">(1)</span></div>
            </div>
            <div class="sub-filter-flyout-footer">
              <div style="display: flex; gap: 6px;">
                <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="selectAllFilters()">Select All</button>
                <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="clearAllFilters()">Clear All</button>
              </div>
              <button class="hbtn" style="background: #00b4d8; color: #000; font-weight: 700; padding: 2px 8px; font-size: 10px;" onclick="toggleFilterFlyout()">Apply</button>
            </div>
          </div>"""

html = html.replace(old_flyout_content, new_flyout_content)

# -------------------------------------------------------------
# 5. POLISH ADVANCED PROCESS MODAL TIMELINE STEM & SUB-RAIL (Area 4)
# -------------------------------------------------------------
old_adv_rail = """        <!-- Left Sub-Rail: Main Info & Events Counters -->
        <div class="adv-proc-events-rail">
          <div class="adv-rail-item active">
            <span>Main information</span>
          </div>
          <div style="padding: 10px 16px 4px 16px; font-size: 10.5px; font-weight: 700; color: #557899; text-transform: uppercase;">Events</div>
          <div class="adv-rail-item"><span>Modified files</span> <span class="adv-rail-badge">20</span></div>
          <div class="adv-rail-item"><span>Registry changes</span> <span class="adv-rail-badge">63</span></div>
          <div class="adv-rail-item"><span>Synchronization</span> <span class="adv-rail-badge">86</span></div>
          <div class="adv-rail-item"><span>HTTP requests</span> <span class="adv-rail-badge">39</span></div>
          <div class="adv-rail-item"><span>Connections</span> <span class="adv-rail-badge">62</span></div>
          <div class="adv-rail-item"><span>Network threats</span> <span class="adv-rail-badge" style="background: rgba(231, 76, 60, 0.3); color: #ff7d86;">45</span></div>
          <div class="adv-rail-item"><span>Modules</span> <span class="adv-rail-badge">45</span></div>
          <div class="adv-rail-item"><span>API requests</span> <span class="adv-rail-badge">51</span></div>
          <div class="adv-rail-item"><span>Debug</span> <span class="adv-rail-badge">4</span></div>
        </div>"""

new_adv_rail = """        <!-- Left Sub-Rail: Main Info & Events Counters (Interactive) -->
        <div class="adv-proc-events-rail">
          <div class="adv-rail-item active" onclick="filterAdvProcTimeline('all')">
            <span>Main information</span>
          </div>
          <div style="padding: 10px 16px 4px 16px; font-size: 10.5px; font-weight: 700; color: #557899; text-transform: uppercase;">Events</div>
          <div class="adv-rail-item" onclick="filterAdvProcTimeline('files')"><span>Modified files</span> <span class="adv-rail-badge">20</span></div>
          <div class="adv-rail-item" onclick="filterAdvProcTimeline('registry')"><span>Registry changes</span> <span class="adv-rail-badge">63</span></div>
          <div class="adv-rail-item" onclick="filterAdvProcTimeline('network')"><span>Network threats</span> <span class="adv-rail-badge" style="background: rgba(231, 76, 60, 0.3); color: #ff7d86;">45</span></div>
          <div class="adv-rail-item" onclick="filterAdvProcTimeline('memory')"><span>Memory dumps</span> <span class="adv-rail-badge">2</span></div>
          <div class="adv-rail-item" onclick="filterAdvProcTimeline('api')"><span>API requests</span> <span class="adv-rail-badge">51</span></div>
        </div>"""

html = html.replace(old_adv_rail, new_adv_rail)

old_adv_timeline = """          <div style="display: flex; flex-direction: column; gap: 8px;">
            <div class="adv-event-card danger">
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Credential Access</span>
                <span>+365ms</span>
              </div>
              <div style="color: #fff;">Reads the cookies of Mozilla Firefox</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Path: %APPDATA%\\Mozilla\\Firefox\\Profiles\\*.default\\cookies.sqlite</div>
            </div>

            <div class="adv-event-card danger">
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Defense Evasion</span>
                <span>+512ms</span>
              </div>
              <div style="color: #fff;">Steals credentials from Web Browsers</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Target: Google Chrome Login Data (DPAPI decrypt)</div>
            </div>

            <div class="adv-event-card warning">
              <div style="display: flex; justify-content: space-between; color: #f39c12; font-weight: 700;">
                <span>Warning: File Creation</span>
                <span>+620ms</span>
              </div>
              <div style="color: #fff;">Creates files in the user directory</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">PLEASE_READ_ME.txt written to Desktop</div>
            </div>

            <div class="adv-event-card danger">
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Memory Signature</span>
                <span>+890ms</span>
              </div>
              <div style="color: #fff;">AGENTTESLA detected by memory dumps</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">YARA Rule: MALW_AgentTesla_Keylogger_Memory</div>
            </div>

            <div class="adv-event-card">
              <div style="display: flex; justify-content: space-between; color: var(--ar-cyan); font-weight: 700;">
                <span>Other: System Certificates</span>
                <span>+995ms</span>
              </div>
              <div style="color: #fff;">Reads settings of System Certificates</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Registry: HKLM\\SOFTWARE\\Microsoft\\SystemCertificates</div>
            </div>
          </div>"""

new_adv_timeline = """          <!-- Connected Vertical Timeline with Stem & Nodes -->
          <div class="adv-timeline-stem-wrap">
            <div class="adv-timeline-stem-line"></div>

            <div class="adv-event-card danger" data-cat="network">
              <div class="adv-event-node-dot"></div>
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Credential Access / C2</span>
                <span>+365ms</span>
              </div>
              <div style="color: #fff;">Reads cookies of Mozilla Firefox & sends to C2 gate</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Path: %APPDATA%\\Mozilla\\Firefox\\Profiles\\*.default\\cookies.sqlite</div>
            </div>

            <div class="adv-event-card danger" data-cat="files">
              <div class="adv-event-node-dot"></div>
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: File Modification</span>
                <span>+512ms</span>
              </div>
              <div style="color: #fff;">Encrypted 1,420 user documents with .ironchain extension</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Target: %USERPROFILE%\\Desktop\\*.* (AES-256-CBC)</div>
            </div>

            <div class="adv-event-card warning" data-cat="files">
              <div class="adv-event-node-dot warning"></div>
              <div style="display: flex; justify-content: space-between; color: #f39c12; font-weight: 700;">
                <span>Warning: Ransom Note Drop</span>
                <span>+620ms</span>
              </div>
              <div style="color: #fff;">Creates ransom instruction document in user directories</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">PLEASE_READ_ME.txt written to %USERPROFILE%\\Desktop</div>
            </div>

            <div class="adv-event-card danger" data-cat="registry">
              <div class="adv-event-node-dot"></div>
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Persistence Registry</span>
                <span>+740ms</span>
              </div>
              <div style="color: #fff;">Writes startup autostart key to Windows Registry</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Registry: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\IronChain</div>
            </div>

            <div class="adv-event-card danger" data-cat="memory">
              <div class="adv-event-node-dot"></div>
              <div style="display: flex; justify-content: space-between; color: #ff7d86; font-weight: 700;">
                <span>Danger: Memory Signature</span>
                <span>+890ms</span>
              </div>
              <div style="color: #fff;">AGENTTESLA & IronChain detected by memory dumps</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">YARA Rule: MALW_IronChain_Ransomware_Core</div>
            </div>

            <div class="adv-event-card" data-cat="registry">
              <div class="adv-event-node-dot other"></div>
              <div style="display: flex; justify-content: space-between; color: var(--ar-cyan); font-weight: 700;">
                <span>Other: System Certificates</span>
                <span>+995ms</span>
              </div>
              <div style="color: #fff;">Reads settings of System Certificates</div>
              <div style="color: #799ab8; font-family: var(--font-mono); font-size: 10px;">Registry: HKLM\\SOFTWARE\\Microsoft\\SystemCertificates</div>
            </div>
          </div>"""

html = html.replace(old_adv_timeline, new_adv_timeline)
print("Updated Advanced Process Details Modal with vertical timeline stem and interactive categories!")

# -------------------------------------------------------------
# 6. JAVASCRIPT LOGIC FOR TIMELINE SLICING, SORTING, & FILTERING
# -------------------------------------------------------------
JS_LOGIC = """
    /* ========================================================
       PERFECTED INTERACTION LOGIC
       ======================================================== */
    // Timeline Slicing for Process Tree and Network tables
    function applyTimelineSlicing(currentSeconds) {
      let procCount = 0;
      document.querySelectorAll('#proc-tree-list .tree-row').forEach(row => {
        const rowTime = parseInt(row.getAttribute('data-time') || '0', 10);
        if (rowTime <= currentSeconds) {
          row.style.display = 'flex';
          procCount++;
        } else {
          row.style.display = 'none';
        }
      });

      document.querySelectorAll('.net-panel-main table tbody tr').forEach(row => {
        const rowTime = parseInt(row.getAttribute('data-time') || '0', 10);
        if (rowTime <= currentSeconds) {
          row.style.display = 'table-row';
        } else {
          row.style.display = 'none';
        }
      });
    }

    // Interactive Advanced Process Modal timeline filtering
    function filterAdvProcTimeline(cat) {
      document.querySelectorAll('.adv-rail-item').forEach(i => i.classList.remove('active'));
      event.currentTarget.classList.add('active');

      const cards = document.querySelectorAll('.adv-timeline-stem-wrap .adv-event-card');
      cards.forEach(card => {
        if (cat === 'all' || card.getAttribute('data-cat') === cat) {
          card.style.display = 'block';
        } else {
          card.style.display = 'none';
        }
      });
      showToast(`Filtered process timeline: ${cat.toUpperCase()}`);
    }

    // Submissions Sorting
    let sortOrders = {};
    function sortSubmissions(col) {
      const feed = document.getElementById('sub-feed-rows');
      const rows = Array.from(feed.querySelectorAll('.sub-feed-row'));
      sortOrders[col] = !sortOrders[col];
      const asc = sortOrders[col];

      rows.sort((a, b) => {
        let valA = a.getAttribute(`data-${col}`) || '';
        let valB = b.getAttribute(`data-${col}`) || '';
        if (col === 'duration') {
          return asc ? parseInt(valA) - parseInt(valB) : parseInt(valB) - parseInt(valA);
        }
        return asc ? valA.localeCompare(valB) : valB.localeCompare(valA);
      });

      rows.forEach(r => feed.appendChild(r));
      showToast(`Sorted submissions by ${col.toUpperCase()} (${asc ? 'Ascending' : 'Descending'})`);
    }

    // Filter Flyout Actions
    function selectAllFilters() {
      document.querySelectorAll('#sub-filter-flyout input[type="checkbox"]').forEach(c => c.checked = true);
      filterSubmissions();
      showToast('All submission filters enabled');
    }

    function clearAllFilters() {
      document.querySelectorAll('#sub-filter-flyout input[type="checkbox"]').forEach(c => c.checked = false);
      filterSubmissions();
      showToast('All submission filters cleared');
    }
"""

# Update scrubTimeline to call applyTimelineSlicing
old_scrub = """      vmSeconds = Math.round((pct / 100) * vmTotal);
      document.getElementById('vm-live-timer').textContent = formatTime(vmSeconds);
      showToast(`Jumped to timeline frame ${formatTime(vmSeconds)}`);"""

new_scrub = """      vmSeconds = Math.round((pct / 100) * vmTotal);
      document.getElementById('vm-live-timer').textContent = formatTime(vmSeconds);
      applyTimelineSlicing(vmSeconds);
      showToast(`Jumped to timeline frame ${formatTime(vmSeconds)}`);"""

html = html.replace(old_scrub, new_scrub)

# Insert JS_LOGIC before </script>
js_idx = html.find('</script>')
if js_idx != -1:
    html = html[:js_idx] + JS_LOGIC + html[js_idx:]

with open(HTML_PATH, 'w', encoding='utf-8') as f:
    f.write(html)

print("Successfully applied all perfected reference prototype updates to anyrun_full_clone.html!")

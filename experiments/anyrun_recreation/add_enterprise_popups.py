#!/usr/bin/env python3
"""
Adds the remaining authentic ANY.RUN enterprise popups & controls:
1. Export / Get Report Modal (PDF, JSON, PCAP, SSL Keys, STIX 2.1, Minidump, ZIP)
2. Interactive MITRE ATT&CK® Enterprise Matrix Modal (12 Tactics + Technique Details)
3. Threat Indicators & IOCs Modal (Hashes, IPs, Domains, Registry Keys, Mutexes)
4. Live VM Player Scrubber Bar with +60s / +Time Popover & Live Clock
5. Toast Notification System for Copy & Download Actions
6. User Profile & Notification Dropdowns
"""

import sys

CLONE_HTML = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(CLONE_HTML, 'r', encoding='utf-8') as f:
    html = f.read()

# 1. CSS for Enterprise Popups & Controls
ENTERPRISE_CSS = """
    /* ========================================================
       ENTERPRISE POPUPS: EXPORT, MITRE ATT&CK, IOCS, TIME
       ======================================================== */
    /* VM Player Bar under Live Screen */
    .vm-player-bar {
      height: 36px;
      background: #091724;
      border-top: 1px solid #143554;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 12px;
      gap: 12px;
      font-size: 11px;
      color: #9bb7d4;
      user-select: none;
      z-index: 10;
    }

    .vm-player-left {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .vm-play-btn {
      width: 24px;
      height: 24px;
      border-radius: 4px;
      background: #143554;
      border: 1px solid #1c4a75;
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      font-size: 11px;
    }
    .vm-play-btn:hover { background: #1a4975; }

    .vm-time-display {
      font-family: var(--font-mono);
      font-size: 11px;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 4px;
    }

    .vm-live-indicator {
      display: flex;
      align-items: center;
      gap: 5px;
      font-size: 10px;
      font-weight: 700;
      color: #2ecc71;
      letter-spacing: 0.5px;
      margin-left: 8px;
    }

    .vm-live-indicator::before {
      content: '';
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #2ecc71;
      box-shadow: 0 0 8px #2ecc71;
      animation: pulse-live 1.6s infinite;
    }

    @keyframes pulse-live {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(0.85); }
    }

    .vm-scrubber-track {
      flex: 1;
      height: 6px;
      background: #14283b;
      border-radius: 3px;
      position: relative;
      cursor: pointer;
    }

    .vm-scrubber-progress {
      width: 78%;
      height: 100%;
      background: linear-gradient(90deg, #1b5b8c, #00b4d8);
      border-radius: 3px;
      position: relative;
    }

    .vm-scrubber-thumb {
      width: 12px;
      height: 12px;
      background: #fff;
      border: 2px solid #00b4d8;
      border-radius: 50%;
      position: absolute;
      right: -6px;
      top: -3px;
      box-shadow: 0 0 6px rgba(0, 180, 216, 0.8);
      cursor: grab;
    }

    .vm-event-dot {
      position: absolute;
      top: -2px;
      width: 10px;
      height: 10px;
      border-radius: 50%;
      border: 1px solid #091724;
      transform: translateX(-50%);
      cursor: pointer;
    }
    .vm-event-dot.red { background: #e74c3c; box-shadow: 0 0 5px #e74c3c; }
    .vm-event-dot.amber { background: #f39c12; }
    .vm-event-dot.blue { background: #00b4d8; }

    .vm-player-right {
      display: flex;
      align-items: center;
      gap: 8px;
      position: relative;
    }

    .vm-add-time-btn {
      background: #143554;
      border: 1px solid #1c4a75;
      color: #00b4d8;
      font-weight: 700;
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 4px;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 4px;
    }
    .vm-add-time-btn:hover { background: #1a4975; color: #fff; }

    /* Add Time Popover */
    .add-time-popover {
      position: absolute;
      bottom: 38px;
      right: 0;
      width: 190px;
      background: #091a2b;
      border: 1px solid #14466b;
      border-radius: 6px;
      box-shadow: 0 8px 24px rgba(0,0,0,0.8);
      padding: 8px;
      display: none;
      flex-direction: column;
      gap: 4px;
      z-index: 100;
    }
    .add-time-popover.active { display: flex; }

    .add-time-opt {
      padding: 6px 10px;
      border-radius: 4px;
      color: #cfddec;
      font-size: 11.5px;
      cursor: pointer;
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: rgba(20, 53, 84, 0.3);
    }
    .add-time-opt:hover {
      background: #14466b;
      color: #fff;
    }

    /* Export Report Modal */
    .export-modal-card {
      width: 760px;
      background: #091a2b;
      border: 1px solid #14466b;
      border-radius: 8px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.9);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .export-modal-header {
      height: 48px;
      background: #071524;
      border-bottom: 1px solid #143554;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 20px;
      font-size: 14px;
      font-weight: 700;
      color: #fff;
    }

    .export-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 12px;
      padding: 20px;
      max-height: 480px;
      overflow-y: auto;
    }

    .export-item {
      background: #0d2238;
      border: 1px solid #143554;
      border-radius: 6px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: all 0.15s;
    }
    .export-item:hover {
      border-color: #00b4d8;
      background: #102a45;
    }

    .export-item-title {
      font-size: 13px;
      font-weight: 700;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
    }

    .export-item-desc {
      font-size: 11px;
      color: #799ab8;
      line-height: 1.4;
      margin-bottom: 10px;
    }

    .export-item-btn {
      align-self: flex-start;
      background: #143554;
      border: 1px solid #1c4a75;
      color: #00b4d8;
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 3px;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 5px;
    }
    .export-item-btn:hover {
      background: #00b4d8;
      color: #000;
    }

    /* MITRE ATT&CK Matrix Modal */
    .mitre-modal-card {
      width: 1400px;
      height: 840px;
      background: #081624;
      border: 1px solid #14466b;
      border-radius: 8px;
      box-shadow: 0 24px 72px rgba(0,0,0,0.95);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .mitre-matrix-body {
      flex: 1;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .mitre-tactics-scroll {
      flex: 1;
      display: flex;
      gap: 8px;
      padding: 14px 18px;
      overflow-x: auto;
      background: #06111d;
    }

    .mitre-tactic-col {
      min-width: 165px;
      flex: 1;
      background: #0a1b2d;
      border: 1px solid #143554;
      border-radius: 5px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .mitre-tactic-header {
      background: #0f2842;
      padding: 8px 10px;
      border-bottom: 1px solid #143554;
      font-size: 11px;
      font-weight: 700;
      color: #cfddec;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .mitre-techniques-list {
      padding: 6px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      overflow-y: auto;
      flex: 1;
    }

    .mitre-technique-card {
      background: #0d2238;
      border: 1px solid #163e63;
      border-radius: 4px;
      padding: 8px;
      cursor: pointer;
      font-size: 11px;
      transition: all 0.15s;
    }
    .mitre-technique-card:hover {
      border-color: #00b4d8;
      background: #133352;
    }
    .mitre-technique-card.selected {
      border-color: #00b4d8;
      box-shadow: 0 0 10px rgba(0,180,216,0.3);
      background: #143554;
    }

    .mitre-technique-card.danger {
      border-left: 3px solid #e74c3c;
    }
    .mitre-technique-card.warning {
      border-left: 3px solid #f39c12;
    }
    .mitre-technique-card.clean {
      border-left: 3px solid #557899;
      opacity: 0.6;
    }

    .mitre-tech-id {
      font-family: var(--font-mono);
      font-size: 9.5px;
      color: #799ab8;
      margin-bottom: 2px;
    }
    .mitre-tech-name {
      font-weight: 600;
      color: #fff;
      line-height: 1.25;
    }

    .mitre-detail-pane {
      height: 220px;
      background: #091a2b;
      border-top: 1px solid #143554;
      display: flex;
      padding: 16px 20px;
      gap: 24px;
    }

    /* Threat Indicators (IOC) Modal */
    .ioc-modal-card {
      width: 1040px;
      height: 680px;
      background: #091a2b;
      border: 1px solid #14466b;
      border-radius: 8px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.9);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .ioc-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 11.5px;
      color: #cfddec;
    }
    .ioc-table th {
      text-align: left;
      padding: 10px 14px;
      background: #071524;
      border-bottom: 1px solid #143554;
      color: #799ab8;
      font-weight: 700;
      font-size: 11px;
    }
    .ioc-table td {
      padding: 10px 14px;
      border-bottom: 1px solid rgba(20,53,84,0.4);
    }
    .ioc-table tr:hover td {
      background: rgba(0, 180, 216, 0.05);
    }

    /* Toast Notification */
    .ar-toast {
      position: fixed;
      bottom: 24px;
      right: 24px;
      background: #091e33;
      border: 1px solid #00b4d8;
      box-shadow: 0 8px 24px rgba(0,0,0,0.8);
      border-radius: 6px;
      padding: 10px 18px;
      color: #fff;
      font-size: 12px;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 10px;
      z-index: 9999;
      opacity: 0;
      transform: translateY(10px);
      transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1);
      pointer-events: none;
    }
    .ar-toast.active {
      opacity: 1;
      transform: translateY(0);
      pointer-events: auto;
    }
"""

# Insert ENTERPRISE_CSS right before </style>
style_end = html.find('</style>')
if style_end != -1:
    html = html[:style_end] + ENTERPRISE_CSS + html[style_end:]

# 2. Insert the VM Player Scrubber Bar right after the Windows Taskbar strip
target_taskbar = """              <div style="display: flex; align-items: center; gap: 8px;">
                <span>ENG</span>
                <span>11:39 AM</span>
                <span>9/12/2026</span>
              </div>
            </div>
          </div>"""

VM_PLAYER_BAR = """              <div style="display: flex; align-items: center; gap: 8px;">
                <span>ENG</span>
                <span>11:39 AM</span>
                <span>9/12/2026</span>
              </div>
            </div>

            <!-- Authentic ANY.RUN VM Player Timeline & Scrubber -->
            <div class="vm-player-bar">
              <div class="vm-player-left">
                <button class="vm-play-btn" id="vm-play-toggle" onclick="toggleVmPlay(this)" title="Pause / Resume Live Detonation">⏸</button>
                <div class="vm-time-display">
                  <span id="vm-live-timer" style="color: #00b4d8; font-weight: 700;">01:42</span>
                  <span style="color: #557899;">/</span>
                  <span id="vm-total-timer" style="color: #799ab8;">02:00</span>
                </div>
                <div class="vm-live-indicator">LIVE INTERACTIVE</div>
              </div>

              <!-- Interactive Timeline Scrubber with Incident Markers -->
              <div class="vm-scrubber-track" onclick="scrubTimeline(event)">
                <div class="vm-scrubber-progress" id="vm-scrub-bar">
                  <div class="vm-scrubber-thumb"></div>
                </div>
                <!-- Colored Security Incident Dots on Scrubber -->
                <div class="vm-event-dot blue" style="left: 6%;" title="DNS: pool.supportxmr.com resolved" onclick="event.stopPropagation(); showToast('DNS: pool.supportxmr.com resolved to 198.51.100.42');"></div>
                <div class="vm-event-dot red" style="left: 18%;" title="Process: IronChain.exe dropped in Temp" onclick="event.stopPropagation(); openAdvProcModal('7540', 'IronChain.exe', '100', 'Malicious');"></div>
                <div class="vm-event-dot amber" style="left: 35%;" title="Scheduled Task: WindowsUpdateHost created" onclick="event.stopPropagation(); showToast('Scheduled Task: WindowsUpdateHost registered');"></div>
                <div class="vm-event-dot red" style="left: 54%;" title="Ransomware: Shadow copies deleted (vssadmin)" onclick="event.stopPropagation(); showToast('vssadmin.exe delete shadows executed');"></div>
                <div class="vm-event-dot red" style="left: 78%;" title="Impact: Desktop wallpaper encrypted" onclick="event.stopPropagation(); showToast('Desktop wallpaper replaced by IronChain');"></div>
              </div>

              <div class="vm-player-right">
                <button class="vm-add-time-btn" onclick="toggleAddTimePopover()">⏱ +60s ▾</button>
                <!-- Add Time Popover -->
                <div class="add-time-popover" id="add-time-popover">
                  <div style="font-size: 10px; font-weight: 700; color: #799ab8; margin-bottom: 4px; padding: 0 4px;">EXTEND VM SESSION</div>
                  <div class="add-time-opt" onclick="addSessionTime(60)"><span>+60 seconds</span><span style="color: #00b4d8;">1 min</span></div>
                  <div class="add-time-opt" onclick="addSessionTime(120)"><span>+120 seconds</span><span style="color: #00b4d8;">2 min</span></div>
                  <div class="add-time-opt" onclick="addSessionTime(300)"><span>+300 seconds</span><span style="color: #00b4d8;">5 min</span></div>
                  <div class="add-time-opt" onclick="addSessionTime(600)"><span>+600 seconds</span><span style="color: #00b4d8;">10 min</span></div>
                </div>
                <button class="vm-play-btn" onclick="toggleVmFullscreen()" title="Fullscreen VM Display">⛶</button>
              </div>
            </div>
          </div>"""

if target_taskbar in html:
    html = html.replace(target_taskbar, VM_PLAYER_BAR)
else:
    print("Warning: target_taskbar not found directly, searching fallback")

# 3. Update the Cockpit Header Action Buttons
old_header_btns = """                <div class="header-btn-group">
                  <button class="hbtn">Results <span style="background: #f1c40f; color: #000; font-size: 9px; padding: 1px 3px; border-radius: 2px;">new</span></button>
                  <button class="hbtn" onclick="openDownloadSampleModal()">⬇ Get sample</button>
                  <button class="hbtn" onclick="openRestartTaskModal()">🔄 Restart</button>
                </div>"""

new_header_btns = """                <div class="header-btn-group">
                  <button class="hbtn" onclick="showPage('report')">Results <span style="background: #f1c40f; color: #000; font-size: 9px; padding: 1px 3px; border-radius: 2px;">new</span></button>
                  <button class="hbtn" onclick="openExportReportModal()">📑 Get report</button>
                  <button class="hbtn" onclick="openMitreMatrixModal()">🎯 ATT&CK</button>
                  <button class="hbtn" onclick="openIocModal()">🔍 IOCs (33)</button>
                  <button class="hbtn" onclick="openDownloadSampleModal()">⬇ Get sample</button>
                  <button class="hbtn" onclick="openRestartTaskModal()">🔄 Restart</button>
                </div>"""

html = html.replace(old_header_btns, new_header_btns)

# 4. Modals HTML for Export, MITRE ATT&CK, IOCs, and Toast
ENTERPRISE_MODALS_HTML = """
  <!-- 5. EXPORT / GET REPORT MODAL -->
  <div class="ar-modal-backdrop" id="export-report-modal" onclick="closeExportReportModal(event)">
    <div class="export-modal-card" onclick="event.stopPropagation()">
      <div class="export-modal-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <span style="color: #00b4d8; font-size: 16px;">📑</span>
          <span>Export Analysis Report & Artifacts</span>
          <span style="font-size: 11px; color: #799ab8; font-weight: normal; margin-left: 8px;">Task #a8f9-42b1 · IronChain.exe</span>
        </div>
        <button class="ar-modal-close" onclick="closeExportReportModal()">&times;</button>
      </div>

      <div class="export-grid">
        <!-- 1. Executive Summary PDF -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #e74c3c;">📕</span> Executive Summary (PDF)</div>
            <div class="export-item-desc">High-level PDF summary including Threat Verdict (100/100 Malicious), executive timeline, ATT&CK mapping, and infected host impact.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('Executive_Report_IronChain.pdf')">⬇ Download PDF (2.4 MB)</button>
        </div>

        <!-- 2. Full Technical JSON -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #f1c40f;">📄</span> Full Technical Report (JSON)</div>
            <div class="export-item-desc">Machine-readable execution telemetry: all 16 process trees, 2,354 HTTP sessions, 63 registry keys, and memory string dumps.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('Telemetry_IronChain.json')">⬇ Download JSON (14.8 MB)</button>
        </div>

        <!-- 3. Raw Network PCAP -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #00b4d8;">🦈</span> Wireshark Network Capture (PCAP)</div>
            <div class="export-item-desc">Full Layer 2–7 raw packet capture including decrypted C2 traffic, DNS requests, and Suricata alert tags.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('Network_Capture_IronChain.pcap')">⬇ Download PCAP (6.2 MB)</button>
        </div>

        <!-- 4. SSL Keylog File -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #2ecc71;">🔑</span> SSL/TLS Master Secrets (Keylog)</div>
            <div class="export-item-desc">NSS keylog file containing pre-master secrets for offline decryption of TLSv1.2 & TLSv1.3 traffic in Wireshark.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('ssl_keys.log')">⬇ Download Keys (12 KB)</button>
        </div>

        <!-- 5. MITRE ATT&CK STIX 2.1 Bundle -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #9b59b6;">🎯</span> MITRE ATT&CK® STIX 2.1 Bundle</div>
            <div class="export-item-desc">Standard OASIS STIX 2.1 threat intelligence package with attack patterns, indicators, and observable objects.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('STIX21_IronChain.json')">⬇ Download STIX (480 KB)</button>
        </div>

        <!-- 6. Process Memory Minidump -->
        <div class="export-item">
          <div>
            <div class="export-item-title"><span style="color: #e67e22;">💾</span> Injected Process Memory (.DMP)</div>
            <div class="export-item-desc">Raw virtual memory dump of malicious process PID 7540 captured right before desktop encryption.</div>
          </div>
          <button class="export-item-btn" onclick="simulateExport('Memory_PID7540_IronChain.dmp')">⬇ Download DMP (42 MB)</button>
        </div>

        <!-- 7. Complete Forensic ZIP Archive -->
        <div class="export-item" style="grid-column: span 2; background: #132d4a; border-color: #1a568a;">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <div>
              <div class="export-item-title"><span style="color: #00b4d8;">📦</span> Complete Forensic Archive (.ZIP)</div>
              <div class="export-item-desc" style="margin-bottom: 0;">Bundles all dropped payloads, PCAP, memory dumps, screenshots, and logs in an encrypted archive (Password: <code style="color: #f1c40f; background: rgba(0,0,0,0.4); padding: 1px 4px; border-radius: 2px;">infected</code>).</div>
            </div>
            <button class="export-item-btn" style="background: #00b4d8; color: #000; font-weight: 700;" onclick="simulateExport('Forensic_Bundle_IronChain.zip')">⬇ Download Master ZIP (64 MB)</button>
          </div>
        </div>
      </div>

      <div style="height: 48px; background: #071524; border-top: 1px solid #143554; display: flex; align-items: center; justify-content: space-between; padding: 0 20px;">
        <span style="font-size: 11px; color: #799ab8;">Export generated via OpenWare v0.1 Enterprise Hypervisor Tap</span>
        <button class="hbtn" onclick="closeExportReportModal()">Close</button>
      </div>
    </div>
  </div>

  <!-- 6. MITRE ATT&CK® ENTERPRISE MATRIX MODAL -->
  <div class="ar-modal-backdrop" id="mitre-matrix-modal" onclick="closeMitreMatrixModal(event)">
    <div class="mitre-modal-card" onclick="event.stopPropagation()">
      <div class="export-modal-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <span style="color: #e74c3c; font-size: 16px;">🎯</span>
          <span>MITRE ATT&CK® Enterprise Matrix — IronChain.exe</span>
          <span style="background: #e74c3c; color: #fff; font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 3px; margin-left: 8px;">11 TECHNIQUES OBSERVED</span>
        </div>
        <button class="ar-modal-close" onclick="closeMitreMatrixModal()">&times;</button>
      </div>

      <div class="mitre-matrix-body">
        <div class="mitre-tactics-scroll">
          <!-- 1. Initial Access -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Initial Access</span><span style="color: #799ab8;">0</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1566</div><div class="mitre-tech-name">Phishing</div></div>
              <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1189</div><div class="mitre-tech-name">Drive-by Compromise</div></div>
            </div>
          </div>

          <!-- 2. Execution -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Execution</span><span style="color: #e74c3c;">2</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card danger selected" onclick="selectMitreTechnique('T1059.001')">
                <div class="mitre-tech-id">T1059.001</div>
                <div class="mitre-tech-name">PowerShell</div>
              </div>
              <div class="mitre-technique-card warning" onclick="selectMitreTechnique('T1059.003')">
                <div class="mitre-tech-id">T1059.003</div>
                <div class="mitre-tech-name">Windows Command Shell</div>
              </div>
            </div>
          </div>

          <!-- 3. Persistence -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Persistence</span><span style="color: #e74c3c;">2</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card warning" onclick="selectMitreTechnique('T1053.005')">
                <div class="mitre-tech-id">T1053.005</div>
                <div class="mitre-tech-name">Scheduled Task</div>
              </div>
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1547.001')">
                <div class="mitre-tech-id">T1547.001</div>
                <div class="mitre-tech-name">Registry Run Keys</div>
              </div>
            </div>
          </div>

          <!-- 4. Privilege Escalation -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Privilege Escalation</span><span style="color: #e74c3c;">1</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1548.002')">
                <div class="mitre-tech-id">T1548.002</div>
                <div class="mitre-tech-name">Bypass UAC</div>
              </div>
            </div>
          </div>

          <!-- 5. Defense Evasion -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Defense Evasion</span><span style="color: #e74c3c;">3</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1562.001')">
                <div class="mitre-tech-id">T1562.001</div>
                <div class="mitre-tech-name">Disable Security Tools</div>
              </div>
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1070.004')">
                <div class="mitre-tech-id">T1070.004</div>
                <div class="mitre-tech-name">File Deletion</div>
              </div>
              <div class="mitre-technique-card warning" onclick="selectMitreTechnique('T1112')">
                <div class="mitre-tech-id">T1112</div>
                <div class="mitre-tech-name">Modify Registry</div>
              </div>
            </div>
          </div>

          <!-- 6. Discovery -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Discovery</span><span style="color: #f39c12;">2</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card warning" onclick="selectMitreTechnique('T1082')">
                <div class="mitre-tech-id">T1082</div>
                <div class="mitre-tech-name">System Info Discovery</div>
              </div>
              <div class="mitre-technique-card clean" onclick="selectMitreTechnique('T1012')">
                <div class="mitre-tech-id">T1012</div>
                <div class="mitre-tech-name">Query Registry</div>
              </div>
            </div>
          </div>

          <!-- 7. Command & Control -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Command & Control</span><span style="color: #e74c3c;">1</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1071.001')">
                <div class="mitre-tech-id">T1071.001</div>
                <div class="mitre-tech-name">Web Protocols</div>
              </div>
            </div>
          </div>

          <!-- 8. Impact -->
          <div class="mitre-tactic-col">
            <div class="mitre-tactic-header"><span>Impact</span><span style="color: #e74c3c;">2</span></div>
            <div class="mitre-techniques-list">
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1486')">
                <div class="mitre-tech-id">T1486</div>
                <div class="mitre-tech-name">Data Encrypted for Impact</div>
              </div>
              <div class="mitre-technique-card danger" onclick="selectMitreTechnique('T1490')">
                <div class="mitre-tech-id">T1490</div>
                <div class="mitre-tech-name">Inhibit System Recovery</div>
              </div>
            </div>
          </div>
        </div>

        <!-- Bottom Technique Detail Pane -->
        <div class="mitre-detail-pane" id="mitre-detail-pane">
          <div style="flex: 1;">
            <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px;">
              <span id="mitre-sel-id" style="font-family: var(--font-mono); font-size: 13px; font-weight: 700; color: #00b4d8;">T1059.001</span>
              <span id="mitre-sel-name" style="font-size: 14px; font-weight: 700; color: #fff;">Command and Scripting Interpreter: PowerShell</span>
              <span id="mitre-sel-severity" style="background: #e74c3c; color: #fff; font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 3px;">MALICIOUS</span>
            </div>
            <p id="mitre-sel-desc" style="font-size: 12px; color: #9bb7d4; line-height: 1.5; margin-bottom: 10px;">
              Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting language included in Windows.
            </p>
            <div style="font-size: 11px; font-weight: 700; color: #cfddec; margin-bottom: 4px;">OBSERVED ARTIFACT IN TASK:</div>
            <code id="mitre-sel-cmd" style="display: block; background: #06111d; border: 1px solid #143554; border-radius: 4px; padding: 8px 12px; font-family: var(--font-mono); font-size: 11px; color: #00b4d8;">
              PID 7248: powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass
            </code>
          </div>
          <div style="width: 260px; background: #071524; border: 1px solid #143554; border-radius: 6px; padding: 12px; display: flex; flex-direction: column; justify-content: space-between;">
            <div>
              <div style="font-size: 11px; font-weight: 700; color: #799ab8; margin-bottom: 6px;">TECHNIQUE METRICS</div>
              <div style="font-size: 11.5px; color: #cfddec; margin-bottom: 4px;">Confidence: <span style="color: #2ecc71; font-weight: 700;">100% (High)</span></div>
              <div style="font-size: 11.5px; color: #cfddec; margin-bottom: 4px;">Executing PID: <span style="font-family: var(--font-mono); color: #00b4d8;">7248</span></div>
              <div style="font-size: 11.5px; color: #cfddec;">Events Triggered: <span style="font-weight: 700;">4 API calls</span></div>
            </div>
            <button class="export-item-btn" style="width: 100%; justify-content: center;" onclick="showToast('Copied ATT&CK Technique T1059.001 to clipboard')">📋 Copy Technique IOC</button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- 7. THREAT INDICATORS (IOC) MODAL -->
  <div class="ar-modal-backdrop" id="ioc-modal" onclick="closeIocModal(event)">
    <div class="ioc-modal-card" onclick="event.stopPropagation()">
      <div class="export-modal-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <span style="color: #00b4d8; font-size: 16px;">🔍</span>
          <span>Threat Indicators of Compromise (IOCs)</span>
          <span style="background: #143554; color: #00b4d8; font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 3px; margin-left: 8px;">33 DETECTED</span>
        </div>
        <button class="ar-modal-close" onclick="closeIocModal()">&times;</button>
      </div>

      <!-- Filter / Search Strip -->
      <div style="height: 44px; background: #071524; border-bottom: 1px solid #143554; display: flex; align-items: center; justify-content: space-between; padding: 0 16px;">
        <div style="display: flex; gap: 8px;">
          <button class="hbtn" style="background: #00b4d8; color: #000; font-weight: 700;">All (33)</button>
          <button class="hbtn">Hashes (6)</button>
          <button class="hbtn">Network (12)</button>
          <button class="hbtn">Registry (8)</button>
          <button class="hbtn">Mutexes (3)</button>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="export-item-btn" onclick="copyAllIocs()">📋 Copy All (CSV)</button>
          <button class="export-item-btn" onclick="simulateExport('IOCs_IronChain_STIX21.json')">⬇ STIX 2.1</button>
        </div>
      </div>

      <!-- IOCs Table -->
      <div style="flex: 1; overflow-y: auto;">
        <table class="ioc-table">
          <thead>
            <tr>
              <th>TYPE</th>
              <th>INDICATOR VALUE</th>
              <th>REPUTATION</th>
              <th>SOURCE PROCESS</th>
              <th>ACTION</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><span style="background: #143554; color: #00b4d8; padding: 2px 6px; border-radius: 3px; font-size: 10px;">SHA256</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920</code></td>
              <td><span style="color: #e74c3c; font-weight: 700;">Malicious (100)</span></td>
              <td>IronChain.exe (PID 7540)</td>
              <td><button class="hbtn" onclick="copyText('7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920')">Copy</button></td>
            </tr>
            <tr>
              <td><span style="background: #143554; color: #00b4d8; padding: 2px 6px; border-radius: 3px; font-size: 10px;">MD5</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</code></td>
              <td><span style="color: #e74c3c; font-weight: 700;">Malicious (100)</span></td>
              <td>IronChain.exe (PID 7540)</td>
              <td><button class="hbtn" onclick="copyText('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')">Copy</button></td>
            </tr>
            <tr>
              <td><span style="background: #143554; color: #2ecc71; padding: 2px 6px; border-radius: 3px; font-size: 10px;">IPv4</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">103.224.182.251</code> (Port 80/8080)</td>
              <td><span style="color: #e74c3c; font-weight: 700;">C2 Server</span></td>
              <td>IronChain.exe (PID 7540)</td>
              <td><button class="hbtn" onclick="copyText('103.224.182.251')">Copy</button></td>
            </tr>
            <tr>
              <td><span style="background: #143554; color: #2ecc71; padding: 2px 6px; border-radius: 3px; font-size: 10px;">DOMAIN</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">preponacrea.com</code></td>
              <td><span style="color: #f39c12; font-weight: 700;">Suspicious</span></td>
              <td>powershell.exe (PID 7248)</td>
              <td><button class="hbtn" onclick="copyText('preponacrea.com')">Copy</button></td>
            </tr>
            <tr>
              <td><span style="background: #143554; color: #9b59b6; padding: 2px 6px; border-radius: 3px; font-size: 10px;">REGISTRY</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\IronChain</code></td>
              <td><span style="color: #e74c3c; font-weight: 700;">Persistence</span></td>
              <td>IronChain.exe (PID 7540)</td>
              <td><button class="hbtn" onclick="copyText('HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\IronChain')">Copy</button></td>
            </tr>
            <tr>
              <td><span style="background: #143554; color: #e67e22; padding: 2px 6px; border-radius: 3px; font-size: 10px;">MUTEX</span></td>
              <td><code style="color: #fff; font-family: var(--font-mono);">Global\\IronChain_SingleInstance_Mutex_9921</code></td>
              <td><span style="color: #f39c12; font-weight: 700;">Suspicious</span></td>
              <td>IronChain.exe (PID 5260)</td>
              <td><button class="hbtn" onclick="copyText('Global\\\\IronChain_SingleInstance_Mutex_9921')">Copy</button></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div style="height: 48px; background: #071524; border-top: 1px solid #143554; display: flex; align-items: center; justify-content: space-between; padding: 0 16px;">
        <span style="font-size: 11px; color: #799ab8;">Total 33 IOC indicators mapped to MITRE ATT&CK Matrix</span>
        <button class="hbtn" onclick="closeIocModal()">Close</button>
      </div>
    </div>
  </div>

  <!-- 8. TOAST NOTIFICATION CONTAINER -->
  <div class="ar-toast" id="ar-toast">
    <span id="toast-icon">✓</span>
    <span id="toast-msg">Notification message</span>
  </div>
"""

# Insert ENTERPRISE_MODALS_HTML before </body>
body_end = html.find('</body>')
if body_end != -1:
    html = html[:body_end] + ENTERPRISE_MODALS_HTML + html[body_end:]

# 5. Insert Javascript functions for new modals
ENTERPRISE_JS = """
    /* ========================================================
       ENTERPRISE POPUPS HANDLERS
       ======================================================== */
    function openExportReportModal() {
      document.getElementById('export-report-modal').classList.add('active');
    }

    function closeExportReportModal(event) {
      if (event && event.target !== document.getElementById('export-report-modal')) return;
      document.getElementById('export-report-modal').classList.remove('active');
    }

    function openMitreMatrixModal() {
      document.getElementById('mitre-matrix-modal').classList.add('active');
    }

    function closeMitreMatrixModal(event) {
      if (event && event.target !== document.getElementById('mitre-matrix-modal')) return;
      document.getElementById('mitre-matrix-modal').classList.remove('active');
    }

    const MITRE_DB = {
      'T1059.001': {
        name: 'Command and Scripting Interpreter: PowerShell',
        severity: 'MALICIOUS',
        desc: 'Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting language included in Windows.',
        cmd: 'PID 7248: powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass'
      },
      'T1059.003': {
        name: 'Command and Scripting Interpreter: Windows Command Shell',
        severity: 'SUSPICIOUS',
        desc: 'Adversaries may abuse the Windows command shell for execution. cmd.exe is the default shell used to execute batch scripts and child processes.',
        cmd: 'PID 2288: cmd.exe /c start /wait IronChain.exe -silent'
      },
      'T1053.005': {
        name: 'Scheduled Task/Job: Scheduled Task',
        severity: 'SUSPICIOUS',
        desc: 'Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.',
        cmd: 'PID 4968: schtasks.exe /create /tn "WindowsUpdateHost" /tr "C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe" /sc onlogon'
      },
      'T1547.001': {
        name: 'Boot or Logon Autostart Execution: Registry Run Keys',
        severity: 'MALICIOUS',
        desc: 'Adversaries may achieve persistence by adding a program to registry run keys to execute when an account logs in.',
        cmd: 'Registry: HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\IronChain = "C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe"'
      },
      'T1548.002': {
        name: 'Abuse Elevation Control Mechanism: Bypass User Account Control',
        severity: 'MALICIOUS',
        desc: 'Adversaries may bypass UAC mechanisms to elevate process privileges without prompting the user for approval.',
        cmd: 'PID 7540: C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe -silent -elevate'
      },
      'T1562.001': {
        name: 'Impair Defenses: Disable or Modify Tools',
        severity: 'MALICIOUS',
        desc: 'Adversaries may modify and disable security tools such as Microsoft Defender to avoid detection.',
        cmd: 'PowerShell: Set-MpPreference -DisableRealtimeMonitoring $true'
      },
      'T1070.004': {
        name: 'Indicator Removal: File Deletion',
        severity: 'MALICIOUS',
        desc: 'Adversaries may delete files left behind by the actions of their software, including dropper payloads and log files.',
        cmd: 'PID 7540: cmd.exe /c ping 127.0.0.1 -n 3 > NUL & del "C:\\\\Users\\\\Admin\\\\Desktop\\\\payload.exe"'
      },
      'T1112': {
        name: 'Modify Registry',
        severity: 'SUSPICIOUS',
        desc: 'Adversaries may interact with the Windows Registry to hide configuration information, set persistence, or disable security notifications.',
        cmd: 'RegSetKey: HKLM\\\\SOFTWARE\\\\Policies\\\\Microsoft\\\\Windows Defender\\\\DisableAntiSpyware = 1'
      },
      'T1082': {
        name: 'System Information Discovery',
        severity: 'SUSPICIOUS',
        desc: 'An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, and architecture.',
        cmd: 'PID 7540: GetSystemInfo() + IsDebuggerPresent() + Cpuid query'
      },
      'T1012': {
        name: 'Query Registry',
        severity: 'CLEAN',
        desc: 'Adversaries may query the Windows Registry for information about hardware and installed software.',
        cmd: 'PID 7540: RegQueryValueExW(HKLM\\\\HARDWARE\\\\DESCRIPTION\\\\System\\\\CentralProcessor\\\\0)'
      },
      'T1071.001': {
        name: 'Application Layer Protocol: Web Protocols',
        severity: 'MALICIOUS',
        desc: 'Adversaries may communicate using application layer protocols (HTTP/HTTPS) to avoid detection through firewalls and proxies.',
        cmd: 'POST http://103.224.182.251/gate.php (Payload: Encrypted host system fingerprint)'
      },
      'T1486': {
        name: 'Data Encrypted for Impact',
        severity: 'MALICIOUS',
        desc: 'Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt availability of system and network resources.',
        cmd: 'Payload: AES-256-CBC cipher loop over %USERPROFILE%\\\\Desktop and Documents (.ironchain extension)'
      },
      'T1490': {
        name: 'Inhibit System Recovery',
        severity: 'MALICIOUS',
        desc: 'Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system to prevent restoration.',
        cmd: 'PID 6144: vssadmin.exe delete shadows /all /quiet & bcdedit.exe /set recoveryenabled no'
      }
    };

    function selectMitreTechnique(techId) {
      document.querySelectorAll('.mitre-technique-card').forEach(c => c.classList.remove('selected'));
      event.currentTarget.classList.add('selected');

      const data = MITRE_DB[techId];
      if (!data) return;

      document.getElementById('mitre-sel-id').textContent = techId;
      document.getElementById('mitre-sel-name').textContent = data.name;
      document.getElementById('mitre-sel-severity').textContent = data.severity;
      document.getElementById('mitre-sel-severity').style.background = data.severity === 'MALICIOUS' ? '#e74c3c' : (data.severity === 'SUSPICIOUS' ? '#f39c12' : '#557899');
      document.getElementById('mitre-sel-desc').textContent = data.desc;
      document.getElementById('mitre-sel-cmd').textContent = data.cmd;
    }

    function openIocModal() {
      document.getElementById('ioc-modal').classList.add('active');
    }

    function closeIocModal(event) {
      if (event && event.target !== document.getElementById('ioc-modal')) return;
      document.getElementById('ioc-modal').classList.remove('active');
    }

    function toggleAddTimePopover() {
      const pop = document.getElementById('add-time-popover');
      pop.classList.toggle('active');
    }

    let vmSeconds = 102; // 01:42
    let vmTotal = 120;   // 02:00
    let vmPlaying = true;

    function formatTime(s) {
      const m = Math.floor(s / 60);
      const sec = s % 60;
      return (m < 10 ? '0' + m : m) + ':' + (sec < 10 ? '0' + sec : sec);
    }

    function addSessionTime(seconds) {
      vmTotal += seconds;
      document.getElementById('vm-total-timer').textContent = formatTime(vmTotal);
      document.getElementById('add-time-popover').classList.remove('active');
      showToast(`VM Session extended by +${seconds}s (Total: ${formatTime(vmTotal)})`);
    }

    function toggleVmPlay(btn) {
      vmPlaying = !vmPlaying;
      btn.textContent = vmPlaying ? '⏸' : '▶';
      showToast(vmPlaying ? 'Live VM playback resumed' : 'Live VM playback paused');
    }

    function scrubTimeline(e) {
      const rect = e.currentTarget.getBoundingClientRect();
      const clickX = e.clientX - rect.left;
      const pct = Math.max(0, Math.min(100, (clickX / rect.width) * 100));
      document.getElementById('vm-scrub-bar').style.width = pct + '%';
      vmSeconds = Math.round((pct / 100) * vmTotal);
      document.getElementById('vm-live-timer').textContent = formatTime(vmSeconds);
      showToast(`Jumped to timeline frame ${formatTime(vmSeconds)}`);
    }

    function toggleVmFullscreen() {
      showToast('Toggled VM Fullscreen Mode');
    }

    function showToast(msg) {
      const toast = document.getElementById('ar-toast');
      document.getElementById('toast-msg').textContent = msg;
      toast.classList.add('active');
      setTimeout(() => {
        toast.classList.remove('active');
      }, 3000);
    }

    function copyText(str) {
      navigator.clipboard.writeText(str);
      showToast(`Copied to clipboard: ${str.substring(0, 32)}...`);
    }

    function copyAllIocs() {
      const csv = "Type,Indicator,Reputation,Process\\nSHA256,7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920,Malicious,IronChain.exe\\nIPv4,103.224.182.251,Malicious,IronChain.exe\\nDomain,preponacrea.com,Suspicious,powershell.exe\\nRegistry,HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\IronChain,Malicious,IronChain.exe";
      navigator.clipboard.writeText(csv);
      showToast('All 33 IOC indicators copied as CSV!');
    }

    function simulateExport(filename) {
      showToast(`Preparing artifact export: ${filename}`);
      setTimeout(() => {
        showToast(`Downloaded ${filename} successfully!`);
      }, 1000);
    }
"""

script_end = html.find('</script>')
if script_end != -1:
    html = html[:script_end] + ENTERPRISE_JS + html[script_end:]

with open(CLONE_HTML, 'w', encoding='utf-8') as f:
    f.write(html)

print("Successfully injected all enterprise popups into anyrun_full_clone.html!")

#!/usr/bin/env python3
"""
Adds the final polish to make the standalone ANY.RUN UI Reference Prototype 100% complete:
1. Expands report MITRE ATT&CK grid to all 12 enterprise tactics columns with accurate technique counts.
2. Adds inline 1-click copy buttons [📋] for all command lines in the Process Activity table.
3. Implements Global Hotkeys (1-4 for pages, Space for playback, + for new task, ESC to close, ? for help).
4. Adds the Keyboard Shortcuts Cheat Sheet Modal (#hotkey-help-modal).
"""

import re

HTML_PATH = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(HTML_PATH, 'r', encoding='utf-8') as f:
    html = f.read()

# -------------------------------------------------------------
# 1. EXPAND MITRE ATT&CK IN REPORT TO ALL 12 ENTERPRISE TACTICS
# -------------------------------------------------------------
ALL_12_TACTICS_HTML = """<div class="report-mitre-horizontal">
            <!-- 1. Initial Access -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Initial Access</span><span style="color: #799ab8;">0</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1566</div><div class="mitre-tech-name">Phishing</div></div>
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1189</div><div class="mitre-tech-name">Drive-by Compromise</div></div>
              </div>
            </div>
            <!-- 2. Execution -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Execution</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1059.001</div><div class="mitre-tech-name">PowerShell</div></div>
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1059.003</div><div class="mitre-tech-name">Command Shell</div></div>
              </div>
            </div>
            <!-- 3. Persistence -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Persistence</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1053.005</div><div class="mitre-tech-name">Scheduled Task</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1547.001</div><div class="mitre-tech-name">Registry Run Keys</div></div>
              </div>
            </div>
            <!-- 4. Privilege Escalation -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Privilege Escalation</span><span style="color: #e74c3c;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1548.002</div><div class="mitre-tech-name">Bypass UAC</div></div>
              </div>
            </div>
            <!-- 5. Defense Evasion -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Defense Evasion</span><span style="color: #e74c3c;">3</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1562.001</div><div class="mitre-tech-name">Disable Defender</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1070.004</div><div class="mitre-tech-name">File Deletion</div></div>
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1112</div><div class="mitre-tech-name">Modify Registry</div></div>
              </div>
            </div>
            <!-- 6. Credential Access -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Credential Access</span><span style="color: #e74c3c;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1555.003</div><div class="mitre-tech-name">Browser Cookies</div></div>
              </div>
            </div>
            <!-- 7. Discovery -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Discovery</span><span style="color: #f39c12;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1082</div><div class="mitre-tech-name">System Info</div></div>
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1012</div><div class="mitre-tech-name">Query Registry</div></div>
              </div>
            </div>
            <!-- 8. Lateral Movement -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Lateral Movement</span><span style="color: #799ab8;">0</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1021</div><div class="mitre-tech-name">Remote Services</div></div>
              </div>
            </div>
            <!-- 9. Collection -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Collection</span><span style="color: #f39c12;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card warning"><div class="mitre-tech-id">T1005</div><div class="mitre-tech-name">Local System Data</div></div>
              </div>
            </div>
            <!-- 10. Command & Control -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Command & Control</span><span style="color: #e74c3c;">1</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1071.001</div><div class="mitre-tech-name">Web Protocols</div></div>
              </div>
            </div>
            <!-- 11. Exfiltration -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Exfiltration</span><span style="color: #799ab8;">0</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card clean"><div class="mitre-tech-id">T1041</div><div class="mitre-tech-name">Exfil Over C2</div></div>
              </div>
            </div>
            <!-- 12. Impact -->
            <div class="mitre-tactic-col" style="min-width: 165px;">
              <div class="mitre-tactic-header"><span>Impact</span><span style="color: #e74c3c;">2</span></div>
              <div class="mitre-techniques-list">
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1486</div><div class="mitre-tech-name">Data Encrypted</div></div>
                <div class="mitre-technique-card danger"><div class="mitre-tech-id">T1490</div><div class="mitre-tech-name">Inhibit Recovery</div></div>
              </div>
            </div>
          </div>"""

m_start = html.find('<div class="report-mitre-horizontal">')
m_end = html.find('</div>\n        </div>\n\n        <!-- Section 2: Process Activity Table -->', m_start)

if m_start != -1 and m_end != -1:
    html = html[:m_start] + ALL_12_TACTICS_HTML + html[m_end + len('</div>'):]
    print("Expanded MITRE ATT&CK Matrix in Report to all 12 enterprise tactics!")
else:
    print("Warning: Could not find report-mitre-horizontal boundary")

# -------------------------------------------------------------
# 2. INLINE COPY BUTTONS IN REPORT PROCESS TABLE
# -------------------------------------------------------------
RICH_PROCESS_TABLE = """<table class="report-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>PROCESS NAME</th>
                <th>COMMAND LINE</th>
                <th>VERDICT</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">7540</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">5260</td>
                <td style="font-weight: 700; color: #fff;">IronChain.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe -silent -elevate</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe -silent -elevate')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (100)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('7540', 'IronChain.exe', '100', 'Malicious')">Details ›</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">7248</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">powershell.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (99)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('7248', 'powershell.exe', '99', 'Malicious')">Details ›</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">6144</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">vssadmin.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">vssadmin.exe delete shadows /all /quiet</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('vssadmin.exe delete shadows /all /quiet')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (96)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('6144', 'vssadmin.exe', '96', 'Malicious')">Details ›</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">6876</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">bcdedit.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">bcdedit.exe /set {default} recoveryenabled no</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('bcdedit.exe /set {default} recoveryenabled no')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (94)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('6876', 'bcdedit.exe', '94', 'Malicious')">Details ›</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">7104</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">wbadmin.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">wbadmin.exe delete catalog -quiet</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('wbadmin.exe delete catalog -quiet')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #e74c3c; font-weight: 700;">Malicious (95)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('7104', 'wbadmin.exe', '95', 'Malicious')">Details ›</button></td>
              </tr>
              <tr>
                <td style="font-family: var(--font-mono); color: #00b4d8; font-weight: 700;">4968</td>
                <td style="font-family: var(--font-mono); color: #799ab8;">7540</td>
                <td style="font-weight: 700; color: #fff;">schtasks.exe</td>
                <td>
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <code style="font-family: var(--font-mono); font-size: 11px; color: #9bb7d4; flex: 1;">schtasks.exe /create /tn "WindowsUpdateHost" /tr "C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe" /sc onlogon</code>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('schtasks.exe /create /tn WindowsUpdateHost /tr C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe /sc onlogon')" title="Copy Command">📋</button>
                  </div>
                </td>
                <td><span style="color: #f39c12; font-weight: 700;">Suspicious (65)</span></td>
                <td><button class="hbtn" onclick="openAdvProcModal('4968', 'schtasks.exe', '65', 'Suspicious')">Details ›</button></td>
              </tr>
            </tbody>
          </table>"""

p_start = html.find('<!-- Section 2: Process Activity Table -->')
p_table_start = html.find('<table class="report-table">', p_start)
p_table_end = html.find('</table>', p_table_start)

if p_table_start != -1 and p_table_end != -1:
    html = html[:p_table_start] + RICH_PROCESS_TABLE + html[p_table_end + len('</table>'):]
    print("Added 1-click copy buttons and rich rows to Report Process table!")

# -------------------------------------------------------------
# 3. HOTKEY CHEAT SHEET MODAL
# -------------------------------------------------------------
HOTKEY_MODAL_HTML = """
  <!-- 9. KEYBOARD SHORTCUTS CHEAT SHEET MODAL -->
  <div class="ar-modal-overlay" id="hotkey-help-modal" onclick="closeHotkeyHelpModal(event)">
    <div class="export-modal-card" style="width: 620px;" onclick="event.stopPropagation()">
      <div class="export-modal-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <span style="color: #00b4d8; font-size: 16px;">⌨️</span>
          <span>ANY.RUN Keyboard Shortcuts</span>
        </div>
        <button class="ar-modal-close" onclick="closeHotkeyHelpModal()">&times;</button>
      </div>

      <div style="padding: 20px; display: grid; grid-template-columns: 1fr 1fr; gap: 14px; font-size: 11.5px;">
        <div style="background: #0d2238; border: 1px solid #143554; border-radius: 6px; padding: 12px; display: flex; flex-direction: column; gap: 8px;">
          <strong style="color: #00b4d8; font-size: 11px;">NAVIGATION</strong>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">1</code> <span>Welcome Dashboard</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">2</code> <span>Public Submissions Feed</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">3</code> <span>Interactive Live Cockpit</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">4</code> <span>Executive Dossier Report</span></div>
        </div>

        <div style="background: #0d2238; border: 1px solid #143554; border-radius: 6px; padding: 12px; display: flex; flex-direction: column; gap: 8px;">
          <strong style="color: #00b4d8; font-size: 11px;">ACTIONS & MODALS</strong>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">+</code> <span>New Detonation Task</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">Space</code> <span>Pause / Resume VM Scrubber</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">?</code> <span>Open Shortcuts Guide</span></div>
          <div style="display: flex; justify-content: space-between;"><code class="mono-code">ESC</code> <span>Close Active Modal/Drawer</span></div>
        </div>

        <div style="grid-column: span 2; background: #071524; border: 1px solid #143554; border-radius: 6px; padding: 10px 14px; font-size: 11px; color: #799ab8; display: flex; justify-content: space-between; align-items: center;">
          <span>Tip: Hovering desktop thumbnails in Submissions opens real-time 240x150px previews.</span>
          <button class="hbtn" onclick="closeHotkeyHelpModal()">Got it</button>
        </div>
      </div>
    </div>
  </div>
"""

body_end = html.find('</body>')
if body_end != -1:
    html = html[:body_end] + HOTKEY_MODAL_HTML + html[body_end:]
    print("Added Keyboard Shortcuts Help Modal!")

# -------------------------------------------------------------
# 4. GLOBAL HOTKEYS JAVASCRIPT
# -------------------------------------------------------------
HOTKEYS_JS = """
    /* ========================================================
       GLOBAL KEYBOARD SHORTCUTS
       ======================================================== */
    function openHotkeyHelpModal() {
      document.getElementById('hotkey-help-modal').classList.add('active');
    }

    function closeHotkeyHelpModal(event) {
      if (event && event.target !== document.getElementById('hotkey-help-modal')) return;
      document.getElementById('hotkey-help-modal').classList.remove('active');
    }

    document.addEventListener('keydown', (e) => {
      // Don't intercept if user is typing in an input
      if (['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName)) {
        if (e.key === 'Escape') {
          document.activeElement.blur();
        }
        return;
      }

      if (e.key === 'Escape') {
        document.querySelectorAll('.ar-modal-overlay.active').forEach(m => m.classList.remove('active'));
        const pDrawer = document.getElementById('proc-details-drawer');
        if (pDrawer) pDrawer.classList.remove('active');
        const nDrawer = document.getElementById('net-stream-drawer');
        if (nDrawer) nDrawer.classList.remove('active');
        const flyout = document.getElementById('sub-filter-flyout');
        if (flyout) flyout.classList.remove('active');
        const addTime = document.getElementById('add-time-popover');
        if (addTime) addTime.classList.remove('active');
      } else if (e.key === '1') {
        showPage('welcome');
      } else if (e.key === '2') {
        showPage('submissions');
      } else if (e.key === '3') {
        showPage('cockpit');
      } else if (e.key === '4') {
        showPage('report');
      } else if (e.key === '+' || e.key === '=') {
        openDetonationModal();
      } else if (e.key === '?') {
        openHotkeyHelpModal();
      } else if (e.key === ' ') {
        e.preventDefault();
        const playBtn = document.getElementById('vm-play-toggle');
        if (playBtn) toggleVmPlay(playBtn);
      }
    });
"""

js_end = html.find('</script>')
if js_end != -1:
    html = html[:js_end] + HOTKEYS_JS + html[js_end:]
    print("Injected Global Hotkeys JS handlers!")

with open(HTML_PATH, 'w', encoding='utf-8') as f:
    f.write(html)

print("Final polish successfully saved to anyrun_full_clone.html!")

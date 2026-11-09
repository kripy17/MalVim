#!/usr/bin/env python3
"""
Executes the 5 final refinements to anyrun_full_clone.html:
1. Fix duplicate Submissions header strip.
2. Wire Welcome screen action cards with mode parameters ('file', 'url', 'safebrowsing').
3. Add VM In-Guest Quick-Action Bar between video canvas and scrubber.
4. Populate Dropped Files Tab in lower-left cockpit deck.
5. Add Hex Payload and TLS/JA3 tabs to Network Stream Drawer.
"""

HTML_PATH = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(HTML_PATH, 'r', encoding='utf-8') as f:
    html = f.read()

# -------------------------------------------------------------------
# TASK 1: Remove Duplicate Submissions Header Strip & duplicate CSS
# -------------------------------------------------------------------
duplicate_header_pattern = """      <!-- Clickable Sticky Sort Header Strip -->
      <div class="sub-table-header-strip">
        <div class="sub-th-sortable" style="color: #799ab8;">PREVIEW</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('env')">ENVIRONMENT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable">STATUS</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('verdict')">THREAT VERDICT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('name')">SAMPLE / TAGS <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('duration')">DURATION / HASHES <span class="th-sort-arrow">▾</span></div>
      </div>

            <!-- Clickable Sticky Sort Header Strip -->
      <div class="sub-table-header-strip">
        <div class="sub-th-sortable" style="color: #799ab8;">PREVIEW</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('env')">ENVIRONMENT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable">STATUS</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('verdict')">THREAT VERDICT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('name')">SAMPLE / TAGS <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('duration')">DURATION / HASHES <span class="th-sort-arrow">▾</span></div>
      </div>"""

single_header = """      <!-- Clickable Sticky Sort Header Strip -->
      <div class="sub-table-header-strip">
        <div class="sub-th-sortable" style="color: #799ab8;">PREVIEW</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('env')">ENVIRONMENT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable">STATUS</div>
        <div class="sub-th-sortable" onclick="sortSubmissions('verdict')">THREAT VERDICT <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('name')">SAMPLE / TAGS <span class="th-sort-arrow">▾</span></div>
        <div class="sub-th-sortable" onclick="sortSubmissions('duration')">DURATION / HASHES <span class="th-sort-arrow">▾</span></div>
      </div>"""

if duplicate_header_pattern in html:
    html = html.replace(duplicate_header_pattern, single_header)
    print("Task 1: Removed duplicate Submissions header strip!")
else:
    print("Warning Task 1: exact duplicate_header_pattern not matched directly, checking fallback")
    # fallback search
    h_count = html.count('<div class="sub-table-header-strip">')
    print(f"sub-table-header-strip occurrences in HTML: {h_count}")

# -------------------------------------------------------------------
# TASK 2: Wire Welcome Screen Action Cards & Enhance Modal Selection
# -------------------------------------------------------------------
old_welcome_cards = """          <div class="action-cards-grid">
            <div class="ar-action-card" onclick="openDetonationModal()">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.6">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                  <polyline points="14 2 14 8 20 8"></polyline>
                  <polyline points="12 18 12 12"></polyline>
                  <polyline points="9 15 12 12 15 15"></polyline>
                </svg>
              </div>
              <div class="card-title">Submit File / Email</div>
              <div class="card-desc">Detonate an object to observe its malicious activity</div>
            </div>

            <div class="ar-action-card" onclick="openDetonationModal()">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.8">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
                </svg>
              </div>
              <div class="card-title">Submit URL</div>
              <div class="card-desc">Investigate malicious and phishing activity and inspect downloaded files</div>
            </div>

            <div class="ar-action-card gold-border" onclick="openDetonationModal()">"""

new_welcome_cards = """          <div class="action-cards-grid">
            <div class="ar-action-card" onclick="openDetonationModal('file')">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.6">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                  <polyline points="14 2 14 8 20 8"></polyline>
                  <polyline points="12 18 12 12"></polyline>
                  <polyline points="9 15 12 12 15 15"></polyline>
                </svg>
              </div>
              <div class="card-title">Submit File / Email</div>
              <div class="card-desc">Detonate an object to observe its malicious activity</div>
            </div>

            <div class="ar-action-card" onclick="openDetonationModal('url')">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.8">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
                </svg>
              </div>
              <div class="card-title">Submit URL</div>
              <div class="card-desc">Investigate malicious and phishing activity and inspect downloaded files</div>
            </div>

            <div class="ar-action-card gold-border" onclick="openDetonationModal('safebrowsing')">"""

if old_welcome_cards in html:
    html = html.replace(old_welcome_cards, new_welcome_cards)
    print("Task 2: Wired 3 Welcome cards to openDetonationModal('file'|'url'|'safebrowsing')!")
else:
    print("Warning Task 2: old_welcome_cards not matched directly")

# Add IDs to modal tabs for easy switching
old_modal_tabs = """        <div class="m-tabs-left">
          <div class="m-tab-item active">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="2" y1="12" x2="22" y2="12"></line>
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
            </svg>
            <span>Deep analysis</span>
          </div>
          <div class="m-tab-item" style="color: var(--ar-text-dim);">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="16" x2="12" y2="12"></line>
              <line x1="12" y1="8" x2="12.01" y2="8"></line>
            </svg>
            <span>Safebrowsing</span>
            <span class="beta-badge-gold">beta</span>
          </div>
        </div>"""

new_modal_tabs = """        <div class="m-tabs-left">
          <div class="m-tab-item active" id="mtab-deep" onclick="switchModalTab('deep')">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="2" y1="12" x2="22" y2="12"></line>
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
            </svg>
            <span>Deep analysis</span>
          </div>
          <div class="m-tab-item" id="mtab-safebrowsing" onclick="switchModalTab('safebrowsing')" style="color: var(--ar-text-dim);">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="16" x2="12" y2="12"></line>
              <line x1="12" y1="8" x2="12.01" y2="8"></line>
            </svg>
            <span>Safebrowsing</span>
            <span class="beta-badge-gold">beta</span>
          </div>
        </div>"""

html = html.replace(old_modal_tabs, new_modal_tabs)

# -------------------------------------------------------------------
# TASK 3: Add VM In-Guest Quick-Action Bar
# -------------------------------------------------------------------
old_vm_boundary = """              <!-- Bottom VM Screenshot Navigator Pill -->
              <div class="vm-floating-mouse-prompt">
                <span style="cursor: pointer;">◀</span>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <rect x="5" y="2" width="14" height="20" rx="7"></rect>
                  <line x1="12" y1="6" x2="12" y2="10" stroke="#e74c3c" stroke-width="3"></line>
                </svg>
                <span style="cursor: pointer;">▶</span>
                <span>MOVE YOUR MOUSE TO VIEW SCREENSHOTS</span>
              </div>
            </div>



            <!-- Authentic ANY.RUN VM Player Timeline & Scrubber -->"""

new_vm_boundary = """              <!-- Bottom VM Screenshot Navigator Pill -->
              <div class="vm-floating-mouse-prompt">
                <span style="cursor: pointer;">◀</span>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <rect x="5" y="2" width="14" height="20" rx="7"></rect>
                  <line x1="12" y1="6" x2="12" y2="10" stroke="#e74c3c" stroke-width="3"></line>
                </svg>
                <span style="cursor: pointer;">▶</span>
                <span>MOVE YOUR MOUSE TO VIEW SCREENSHOTS</span>
              </div>
            </div>

            <!-- VM In-Guest Quick-Action Bar -->
            <div class="vm-guest-toolbar">
              <div class="vm-guest-btn-group">
                <button class="vm-guest-btn" onclick="sendGuestAction('ctrl-alt-del')" title="Send Ctrl+Alt+Del interrupt to VM">⌨️ Ctrl+Alt+Del</button>
                <button class="vm-guest-btn" onclick="sendGuestAction('win-key')" title="Toggle Windows Start menu">🪟 Win Key</button>
                <button class="vm-guest-btn" onclick="sendGuestAction('paste-vm')" title="Inject clipboard text into VM">📋 Paste to VM</button>
                <button class="vm-guest-btn" onclick="sendGuestAction('skip-sleep')" title="Fast-forward active sleep delays (+60s)">⚡ Skip Sleep</button>
              </div>
              <div class="vm-guest-btn-group">
                <button class="vm-guest-btn" onclick="sendGuestAction('reboot')" title="Reboot virtual machine to clean state">🔄 Reboot</button>
                <button class="vm-guest-btn" onclick="sendGuestAction('snapshot')" title="Capture instant full-res screenshot">📸 Snapshot</button>
              </div>
            </div>

            <!-- Authentic ANY.RUN VM Player Timeline & Scrubber -->"""

if old_vm_boundary in html:
    html = html.replace(old_vm_boundary, new_vm_boundary)
    print("Task 3: Added VM In-Guest Quick-Action Bar below video screen!")
else:
    print("Warning Task 3: old_vm_boundary not found directly")

# -------------------------------------------------------------------
# TASK 4: Populate Dropped Files Tab in Lower-Left Cockpit Deck
# -------------------------------------------------------------------
old_net_panel = """          <!-- Lower Left Horizontal Network Telemetry Deck (4 Tabs) -->
          <div class="cockpit-network-panel">
            <div class="net-vertical-rail">
              <span class="net-vert-tab active" id="nvtab-net">NETWORK</span>
              <span class="net-vert-tab" id="nvtab-files">FILES</span>
              <span class="net-vert-tab" id="nvtab-debug">DEBUG</span>
            </div>

            <div class="net-panel-main">"""

new_net_panel = """          <!-- Lower Left Horizontal Network Telemetry Deck (4 Tabs) -->
          <div class="cockpit-network-panel">
            <div class="net-vertical-rail">
              <span class="net-vert-tab active" id="nvtab-net" onclick="switchDeckTab('net')">NETWORK</span>
              <span class="net-vert-tab" id="nvtab-files" onclick="switchDeckTab('files')">FILES</span>
              <span class="net-vert-tab" id="nvtab-debug" onclick="switchDeckTab('debug')">DEBUG</span>
            </div>

            <!-- DECK 1: NETWORK PANEL -->
            <div class="net-panel-main" id="deck-net-panel">"""

html = html.replace(old_net_panel, new_net_panel)

# Now insert #deck-files-panel right before the closing </div> of cockpit-network-panel
target_deck_end = """              <!-- Network Stream Drawer Overlay -->
              <div class="net-stream-drawer" id="net-stream-drawer">"""

DROPPED_FILES_PANEL = """            <!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->
            <div class="deck-files-panel" id="deck-files-panel" style="display: none; flex: 1; flex-direction: column; overflow: hidden; background: #0c1b2c;">
              <div class="net-tabs-bar" style="background: #091522; padding: 0 14px; height: 32px; display: flex; align-items: center; justify-content: space-between;">
                <div style="display: flex; align-items: center; gap: 8px;">
                  <span style="font-weight: 700; color: #fff; font-size: 11.5px;">📁 Dropped & Modified Artifacts</span>
                  <span class="net-count-pill" style="background: rgba(0, 180, 216, 0.2); color: #00b4d8;">4 Files Detected</span>
                </div>
                <div style="display: flex; gap: 6px;">
                  <button class="hbtn" style="padding: 2px 8px; font-size: 10px;" onclick="simulateExport('All_Dropped_Files.zip')">⬇ Download All ZIP</button>
                </div>
              </div>

              <div class="net-table-container" style="flex: 1; overflow-y: auto;">
                <table class="net-table" style="width: 100%; border-collapse: collapse; font-size: 11px;">
                  <thead>
                    <tr style="background: #081422; border-bottom: 1px solid #143554; color: #799ab8; text-align: left;">
                      <th style="padding: 8px 10px; width: 40px;">TYPE</th>
                      <th style="padding: 8px 10px; width: 180px;">FILE NAME</th>
                      <th style="padding: 8px 10px;">TARGET PATH</th>
                      <th style="padding: 8px 10px; width: 80px;">SIZE</th>
                      <th style="padding: 8px 10px; width: 140px;">THREAT VERDICT</th>
                      <th style="padding: 8px 10px; width: 140px;">ACTIONS</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td style="padding: 8px 10px; font-size: 14px;">📄</td>
                      <td style="padding: 8px 10px; font-weight: 700; color: #fff;">PLEASE_READ_ME.txt</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono); color: #79a6cb;">%USERPROFILE%\\Desktop\\PLEASE_READ_ME.txt</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono);">1.4 KB</td>
                      <td style="padding: 8px 10px;"><span style="background: rgba(243, 156, 18, 0.2); color: #f39c12; padding: 2px 6px; border-radius: 2px; font-weight: 700; font-size: 10px;">Warning: Ransom Note</span></td>
                      <td style="padding: 8px 10px;"><button class="hbtn" onclick="showToast('Downloaded PLEASE_READ_ME.txt.malware (Pass: infected)')">⬇ Download</button></td>
                    </tr>
                    <tr>
                      <td style="padding: 8px 10px; font-size: 14px;">⚙️</td>
                      <td style="padding: 8px 10px; font-weight: 700; color: #fff;">IronChain_decrypt.exe</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono); color: #79a6cb;">C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain_decrypt.exe</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono);">1.2 MB</td>
                      <td style="padding: 8px 10px;"><span style="background: rgba(231, 76, 60, 0.25); color: #ff7d86; padding: 2px 6px; border-radius: 2px; font-weight: 700; font-size: 10px;">Malicious (100)</span></td>
                      <td style="padding: 8px 10px; display: flex; gap: 4px;">
                        <button class="hbtn" onclick="showToast('Downloaded IronChain_decrypt.exe.malware (Pass: infected)')">⬇ Download</button>
                        <button class="hbtn" style="color: #00b4d8;" onclick="openAdvProcModal('7540', 'IronChain_decrypt.exe', '100', 'Malicious')">🔍 Triage</button>
                      </td>
                    </tr>
                    <tr>
                      <td style="padding: 8px 10px; font-size: 14px;">📜</td>
                      <td style="padding: 8px 10px; font-weight: 700; color: #fff;">c2_beacon.vbs</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono); color: #79a6cb;">C:\\Users\\Admin\\AppData\\Roaming\\c2_beacon.vbs</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono);">8.2 KB</td>
                      <td style="padding: 8px 10px;"><span style="background: rgba(231, 76, 60, 0.25); color: #ff7d86; padding: 2px 6px; border-radius: 2px; font-weight: 700; font-size: 10px;">Malicious (98)</span></td>
                      <td style="padding: 8px 10px;"><button class="hbtn" onclick="showToast('Downloaded c2_beacon.vbs.malware (Pass: infected)')">⬇ Download</button></td>
                    </tr>
                    <tr>
                      <td style="padding: 8px 10px; font-size: 14px;">🛠️</td>
                      <td style="padding: 8px 10px; font-weight: 700; color: #fff;">shadow_killer.bat</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono); color: #79a6cb;">C:\\Windows\\Temp\\shadow_killer.bat</td>
                      <td style="padding: 8px 10px; font-family: var(--font-mono);">420 B</td>
                      <td style="padding: 8px 10px;"><span style="background: rgba(231, 76, 60, 0.25); color: #ff7d86; padding: 2px 6px; border-radius: 2px; font-weight: 700; font-size: 10px;">Malicious (96)</span></td>
                      <td style="padding: 8px 10px;"><button class="hbtn" onclick="showToast('Downloaded shadow_killer.bat.malware (Pass: infected)')">⬇ Download</button></td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

"""

html = html.replace(target_deck_end, DROPPED_FILES_PANEL + target_deck_end)
print("Task 4: Added Dropped Files Panel to lower-left cockpit tray!")

# -------------------------------------------------------------------
# TASK 5: Add Hex Payload and TLS Tabs to Network Stream Drawer
# -------------------------------------------------------------------
old_net_stream_content = """              <!-- Network Stream Drawer Overlay -->
              <div class="net-stream-drawer" id="net-stream-drawer">
                <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #143554; padding-bottom: 8px; margin-bottom: 12px;">
                  <strong style="color: #fff; font-size: 13px;">Request ▴</strong>
                  <span class="drawer-close-btn" onclick="closeNetworkStreamDrawer()">✕</span>
                </div>
                <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 6px; color: #8bbdde;">
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Url ...........</span> <span id="nst-url" style="color: #fff;">http://103.224.182.251/gate.php</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Protocol ......</span> HTTP/1.1</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Method ........</span> <span id="nst-method" style="color: var(--ar-cyan);">POST</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">User-Agent ....</span> Mozilla/5.0 (Windows NT 10.0; Win64; x64)</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Host ..........</span> 103.224.182.251</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Connection ....</span> Keep-Alive 📋</div>
                </div>

                <div style="border-top: 1px solid #143554; padding-top: 10px; margin-top: 14px; margin-bottom: 8px;">
                  <strong style="color: #fff; font-size: 13px;">Response ▴</strong>
                </div>
                <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 6px; color: #8bbdde;">
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Status code ...</span> <span id="nst-status" style="color: #00d68f;">200: OK</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Length </span> <span id="nst-len">14.2 KB</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Type ..</span> application/octet-stream</div>
                </div>
              </div>"""

new_net_stream_content = """              <!-- Network Stream Drawer Overlay -->
              <div class="net-stream-drawer" id="net-stream-drawer">
                <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #143554; padding-bottom: 6px; margin-bottom: 8px;">
                  <div style="font-weight: 700; color: #fff; font-size: 13px; display: flex; align-items: center; gap: 6px;">
                    <span>📡 Stream Inspection</span>
                  </div>
                  <span class="drawer-close-btn" onclick="closeNetworkStreamDrawer()">✕</span>
                </div>

                <!-- Sub-Tabs Row: Headers | Raw/Hex Payload | TLS/JA3 -->
                <div class="nst-tabs-bar">
                  <button class="nst-tab-btn active" id="nst-tab-headers" onclick="switchNetStreamTab('headers')">Headers</button>
                  <button class="nst-tab-btn" id="nst-tab-hex" onclick="switchNetStreamTab('hex')">Raw / Hex Payload</button>
                  <button class="nst-tab-btn" id="nst-tab-tls" onclick="switchNetStreamTab('tls')">TLS / JA3</button>
                </div>

                <!-- 1. HEADERS VIEW -->
                <div id="nst-view-headers">
                  <div style="margin-top: 8px; margin-bottom: 6px;">
                    <strong style="color: #00b4d8; font-size: 12px;">Request Headers ▴</strong>
                  </div>
                  <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 5px; color: #8bbdde;">
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Url ...........</span> <span id="nst-url" style="color: #fff;">http://103.224.182.251/gate.php</span></div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Protocol ......</span> HTTP/1.1</div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Method ........</span> <span id="nst-method" style="color: var(--ar-cyan);">POST</span></div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">User-Agent ....</span> Mozilla/5.0 (Windows NT 10.0; Win64; x64)</div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Host ..........</span> 103.224.182.251</div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Connection ....</span> Keep-Alive 📋</div>
                  </div>

                  <div style="border-top: 1px solid #143554; padding-top: 8px; margin-top: 12px; margin-bottom: 6px;">
                    <strong style="color: #2ecc71; font-size: 12px;">Response Headers ▴</strong>
                  </div>
                  <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 5px; color: #8bbdde;">
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Status code ...</span> <span id="nst-status" style="color: #00d68f;">200: OK</span></div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Length </span> <span id="nst-len">14.2 KB</span></div>
                    <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Type ..</span> application/octet-stream</div>
                  </div>
                </div>

                <!-- 2. RAW / HEX PAYLOAD VIEW -->
                <div id="nst-view-hex" style="display: none; flex-direction: column; gap: 8px; margin-top: 8px;">
                  <div style="display: flex; justify-content: space-between; align-items: center;">
                    <span style="font-size: 11px; color: #799ab8;">Offset · Hex Bytes · ASCII Dump (14,540 bytes)</span>
                    <button class="hbtn" style="padding: 2px 6px; font-size: 10px;" onclick="copyText('4d5a90000300000004000000ffff0000')">Copy Raw Hex</button>
                  </div>
                  <pre style="background: #06111d; border: 1px solid #143554; border-radius: 4px; padding: 10px; font-family: var(--font-mono); font-size: 10px; line-height: 1.5; color: #00b4d8; overflow-x: auto;">
00000000  4d 5a 90 00 03 00 00 00  04 00 00 00 ff ff 00 00  |MZ..............|
00000010  b8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  |........@.......|
00000020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000030  00 00 00 00 00 00 00 00  00 00 00 00 e8 00 00 00  |................|
00000040  0e 1f ba 0e 00 b4 09 cd  21 b8 01 4c cd 21 54 68  |........!..L.!Th|
00000050  69 73 20 70 72 6f 67 72  61 6d 20 63 61 6e 6e 6f  |is program canno|
00000060  74 20 62 65 20 72 75 6e  20 69 6e 20 44 4f 53 20  |t be run in DOS |
00000070  6d 6f 64 65 2e 0d 0d 0a  24 00 00 00 00 00 00 00  |mode....$.......|
00000080  50 45 00 00 64 86 06 00  b2 c3 f4 65 00 00 00 00  |PE..d......e....|
00000090  00 00 00 00 f0 00 22 00  0b 02 0e 1e 00 70 00 00  |......"......p..|
000000a0  00 28 00 00 00 00 00 00  84 1b 00 00 00 10 00 00  |.(..............|
                  </pre>
                </div>

                <!-- 3. TLS / JA3 FINGERPRINT VIEW -->
                <div id="nst-view-tls" style="display: none; flex-direction: column; gap: 8px; margin-top: 8px;">
                  <div style="font-size: 11px; font-weight: 700; color: #fff;">TLS / Cryptographic Handshake Attributes</div>
                  <div style="background: #06111d; border: 1px solid #143554; border-radius: 4px; padding: 10px; font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 6px;">
                    <div><span style="color: #799ab8;">Protocol Version:</span> <strong style="color: #2ecc71;">TLSv1.3 (RFC 8446)</strong></div>
                    <div><span style="color: #799ab8;">Cipher Suite:</span> <code style="color: #fff;">TLS_AES_256_GCM_SHA384 (0x1302)</code></div>
                    <div><span style="color: #799ab8;">Key Exchange:</span> <span style="color: #fff;">X25519 (0x001d)</span></div>
                    <div><span style="color: #799ab8;">ALPN Protocols:</span> <span style="color: #00b4d8;">h2, http/1.1</span></div>
                    <div style="border-top: 1px solid #143554; padding-top: 6px; margin-top: 2px;">
                      <div style="color: #799ab8; margin-bottom: 2px;">JA3 Fingerprint (MD5: 51c64c77e60f3980ebd90979b940e61d):</div>
                      <code style="color: #00b4d8; font-size: 10px; word-break: break-all;">771,4865-4866,0-23-10-11,29-23,0</code>
                      <button class="hbtn" style="padding: 1px 5px; font-size: 9px; margin-top: 2px;" onclick="copyText('771,4865-4866,0-23-10-11,29-23,0')">📋 Copy JA3</button>
                    </div>
                    <div style="border-top: 1px solid #143554; padding-top: 6px;">
                      <div style="color: #799ab8; margin-bottom: 2px;">JA4+ Client Signature:</div>
                      <code style="color: #00b4d8; font-size: 10px; word-break: break-all;">t13d1516h2_8daaf6152771_b44081395982</code>
                      <button class="hbtn" style="padding: 1px 5px; font-size: 9px; margin-top: 2px;" onclick="copyText('t13d1516h2_8daaf6152771_b44081395982')">📋 Copy JA4</button>
                    </div>
                    <div style="border-top: 1px solid #143554; padding-top: 6px;">
                      <div style="color: #799ab8; margin-bottom: 2px;">Server Certificate Subject:</div>
                      <code style="color: #fff; font-size: 10px;">CN=*.preponacrea.com, O=Cloudflare Inc., C=US</code>
                    </div>
                  </div>
                </div>
              </div>"""

html = html.replace(old_net_stream_content, new_net_stream_content)
print("Task 5: Added Hex Payload and TLS/JA3 tabs to Network Stream Drawer!")

# -------------------------------------------------------------------
# CSS FOR NEW TOOLBAR & SUB-TABS
# -------------------------------------------------------------------
EXTRA_CSS = """
    /* ========================================================
       REFINEMENT CSS: GUEST TOOLBAR & STREAM SUB-TABS
       ======================================================== */
    .vm-guest-toolbar {
      height: 32px;
      background: #071524;
      border-top: 1px solid #143554;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 12px;
      font-family: var(--font-mono);
      font-size: 11px;
      z-index: 15;
    }

    .vm-guest-btn-group {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .vm-guest-btn {
      background: #0d2238;
      border: 1px solid #143554;
      color: #cfddec;
      padding: 3px 8px;
      border-radius: 3px;
      font-size: 10.5px;
      font-family: var(--font-mono);
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 4px;
      transition: all 0.15s;
    }

    .vm-guest-btn:hover {
      background: #143554;
      color: #00b4d8;
      border-color: #00b4d8;
    }

    /* Network Stream Drawer Sub-Tabs */
    .nst-tabs-bar {
      display: flex;
      gap: 4px;
      border-bottom: 1px solid #143554;
      padding-bottom: 6px;
      margin-bottom: 6px;
    }

    .nst-tab-btn {
      background: #081624;
      border: 1px solid #143554;
      color: #799ab8;
      padding: 3px 8px;
      border-radius: 3px;
      font-size: 10.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s;
    }

    .nst-tab-btn:hover {
      color: #fff;
      background: #0f2842;
    }

    .nst-tab-btn.active {
      background: #143554;
      border-color: #00b4d8;
      color: #00b4d8;
    }
"""

style_end = html.find('</style>')
if style_end != -1:
    html = html[:style_end] + EXTRA_CSS + html[style_end:]

# -------------------------------------------------------------------
# JAVASCRIPT HANDLERS FOR NEW FEATURES
# -------------------------------------------------------------------
EXTRA_JS = """
    /* ========================================================
       REFINEMENT JS HANDLERS
       ======================================================== */
    // Enhanced openDetonationModal with mode pre-selection
    function openDetonationModal(mode) {
      document.getElementById('ar-modal').classList.add('active');
      const mDeep = document.getElementById('mtab-deep');
      const mSafe = document.getElementById('mtab-safebrowsing');
      const urlInput = document.getElementById('m-url-input');
      const dropHint = document.getElementById('m-drop-hint');

      if (mode === 'file') {
        if (mDeep) mDeep.classList.add('active');
        if (mSafe) mSafe.classList.remove('active');
        const rFile = document.querySelectorAll('input[name="m-open"]')[1];
        if (rFile) rFile.checked = true;
        if (urlInput) urlInput.placeholder = 'Drag malware binary (.exe, .dll, .pdf, .sh)';
        if (dropHint) dropHint.innerText = 'Drag a file here or browse';
        showToast('Detonation modal opened: FILE UPLOAD mode');
      } else if (mode === 'safebrowsing') {
        if (mDeep) mDeep.classList.remove('active');
        if (mSafe) mSafe.classList.add('active');
        const rUrl = document.querySelectorAll('input[name="m-open"]')[0];
        if (rUrl) rUrl.checked = true;
        if (urlInput) urlInput.placeholder = 'https://suspicious-domain.com/landing';
        if (dropHint) dropHint.innerText = 'Fast SafeBrowsing URL scan';
        showToast('Detonation modal opened: SAFEBROWSING mode');
      } else {
        if (mDeep) mDeep.classList.add('active');
        if (mSafe) mSafe.classList.remove('active');
        const rUrl = document.querySelectorAll('input[name="m-open"]')[0];
        if (rUrl) rUrl.checked = true;
        if (urlInput) urlInput.placeholder = 'URL here (e.g. http://103.224.182.251/gate.php)';
        if (dropHint) dropHint.innerText = 'Type or copy URL';
        if (mode === 'url') showToast('Detonation modal opened: URL mode');
      }
    }

    function switchModalTab(tab) {
      const mDeep = document.getElementById('mtab-deep');
      const mSafe = document.getElementById('mtab-safebrowsing');
      if (tab === 'deep') {
        mDeep.classList.add('active');
        mSafe.classList.remove('active');
      } else {
        mDeep.classList.remove('active');
        mSafe.classList.add('active');
      }
    }

    // VM In-Guest Quick Actions
    function sendGuestAction(act) {
      if (act === 'ctrl-alt-del') {
        showToast('Dispatched Ctrl+Alt+Del interrupt to guest OS');
      } else if (act === 'win-key') {
        showToast('Toggled Windows Start menu in guest');
      } else if (act === 'paste-vm') {
        showToast('Pasted clipboard string into active guest window');
      } else if (act === 'skip-sleep') {
        showToast('Accelerated active sleep timers by +60s');
      } else if (act === 'reboot') {
        showToast('VM reboot command issued (re-provisioning clean state)');
      } else if (act === 'snapshot') {
        simulateExport('Desktop_Screenshot_01_42.png');
      }
    }

    // Cockpit Lower-Left Deck Tab Switcher (Network vs Files vs Debug)
    function switchDeckTab(tab) {
      document.querySelectorAll('.net-vert-tab').forEach(t => t.classList.remove('active'));
      const activeTabEl = document.getElementById('nvtab-' + tab);
      if (activeTabEl) activeTabEl.classList.add('active');

      const netPanel = document.getElementById('deck-net-panel');
      const filesPanel = document.getElementById('deck-files-panel');

      if (tab === 'files') {
        if (netPanel) netPanel.style.display = 'none';
        if (filesPanel) filesPanel.style.display = 'flex';
        showToast('Switched lower deck to Dropped Files view');
      } else {
        if (netPanel) netPanel.style.display = 'flex';
        if (filesPanel) filesPanel.style.display = 'none';
        if (tab === 'net') showToast('Switched lower deck to Network view');
      }
    }

    // Network Stream Drawer Sub-Tabs (Headers | Hex | TLS)
    function switchNetStreamTab(tab) {
      document.querySelectorAll('.nst-tab-btn').forEach(b => b.classList.remove('active'));
      const activeBtn = document.getElementById('nst-tab-' + tab);
      if (activeBtn) activeBtn.classList.add('active');

      const vHeaders = document.getElementById('nst-view-headers');
      const vHex = document.getElementById('nst-view-hex');
      const vTls = document.getElementById('nst-view-tls');

      if (vHeaders) vHeaders.style.display = tab === 'headers' ? 'block' : 'none';
      if (vHex) vHex.style.display = tab === 'hex' ? 'flex' : 'none';
      if (vTls) vTls.style.display = tab === 'tls' ? 'flex' : 'none';
    }
"""

script_end = html.find('</script>')
if script_end != -1:
    html = html[:script_end] + EXTRA_JS + html[script_end:]

with open(HTML_PATH, 'w', encoding='utf-8') as f:
    f.write(html)

print("Master refinements applied successfully to anyrun_full_clone.html!")

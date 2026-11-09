#!/usr/bin/env python3
"""
Final 4-task refinement for ANY.RUN reference clone:
1. Fix deck-files-panel DOM nesting (move out of deck-net-panel)
2. Add DEBUG hypervisor log panel
3. Make submission tag pills clickable
4. Wire VM reboot to modal + add paste clipboard popover
"""

import re

HTML_PATH = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(HTML_PATH, 'r') as f:
    html = f.read()

# ============================================================
# TASK 1: Fix deck-files-panel DOM nesting bug
# The problem: #deck-files-panel is INSIDE #deck-net-panel.
# Also the net-stream-drawer is inside deck-net-panel.
# We need to:
#   a) Close #deck-net-panel BEFORE #deck-files-panel
#   b) Close #deck-files-panel properly
#   c) Move net-stream-drawer outside too
# ============================================================

# The current structure around line 4289-4292 has:
#   </div>  (closes net-table-container)
#   <blank>
#   <!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->
#   <div ... id="deck-files-panel" ...>
#
# But deck-files-panel is still inside deck-net-panel.
# We need to close deck-net-panel first.

# Fix: Insert </div> to close deck-net-panel BEFORE the DECK 2 comment
old_deck2_marker = '''              </div>

            <!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->'''
new_deck2_marker = '''              </div>
            </div>

            <!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->'''
html = html.replace(old_deck2_marker, new_deck2_marker, 1)

# Now deck-files-panel's closing </div> at ~line 4354 used to serve double duty.
# After the files panel's closing </div>, the stream drawer starts.
# We need the stream drawer to be inside deck-net-panel OR at the cockpit-network-panel level.
# Let's move it to cockpit-network-panel level (sibling of all deck panels).

# The current structure after deck-files-panel close:
#   </div>  (closes deck-files-panel)
#   <blank>
#   <!-- Network Stream Drawer Overlay -->
#   <div class="net-stream-drawer" ...>
# And then after the drawer closes, there are extra </div>s that close cockpit-network-panel.

# Let's look at the end of the drawer area. Currently after the drawer:
#   </div>  closes net-stream-drawer
#   </div>  closes ??? (was closing deck-net-panel but we already closed it)
#   </div>  closes cockpit-network-panel

# After our fix, the extra </div> that was closing deck-net-panel is now orphaned.
# We need to remove it.

# Find the pattern: after net-stream-drawer closes and then the extra divs
old_end = '''              </div>
            </div>
          </div>
        </div>

        <!-- RIGHT HALF: Threat Banner + Header + Histogram + 16-Node Process Tree -->'''
new_end = '''              </div>
            </div>
          </div>
        </div>

        <!-- RIGHT HALF: Threat Banner + Header + Histogram + 16-Node Process Tree -->'''

# Actually let me re-analyze. After inserting the closing </div> for deck-net-panel,
# I created a new div that doesn't exist. Let me take a more surgical approach.

# Let me re-read the structure after my edit carefully.
# The original nesting was:
# <div cockpit-network-panel>           depth 0
#   <div net-vertical-rail>             depth 1
#   </div>                              depth 0
#   <div net-panel-main deck-net-panel> depth 1  (THIS IS THE KEY)
#     ... network content ...
#     </div> (closes net-table-container) depth 2→1
#     <!-- DECK 2 -->
#     <div deck-files-panel>            depth 2  ← PROBLEM: inside deck-net-panel
#     </div> (close deck-files-panel)   depth 1
#     <!-- Stream Drawer -->
#     <div net-stream-drawer>           depth 2
#     </div> (close drawer)             depth 1
#   </div> (close deck-net-panel)       depth 0
# </div> (close cockpit-network-panel)  depth -1 → BUT THIS IS TWO </div>s
# Nope that doesn't work either.

# Let me undo my first attempt and do it properly with a single replacement.
html = html.replace(new_deck2_marker, old_deck2_marker, 1)  # undo

# PROPER APPROACH: Replace the entire region from the end of net-table-container
# through to after deck-files-panel and net-stream-drawer closes.
# Goal structure:
#   <div cockpit-network-panel>
#     <div net-vertical-rail> ... </div>
#     <div deck-net-panel> ... network tables ... <div net-stream-drawer>...</div> </div>
#     <div deck-files-panel> ... files table ... </div>
#     <div deck-debug-panel> ... debug logs ... </div>  (NEW - Task 2)
#   </div>

# The issue is that the ENTIRE #deck-files-panel block is between the net-table-container
# closing and the net-stream-drawer. Let me extract these sections and reassemble.

# Find the exact boundaries:
# BOUNDARY A: end of network tables (the </table></div> before DECK 2 comment)
# BOUNDARY B: opening of deck-files-panel
# BOUNDARY C: closing of deck-files-panel (the </div> after </table></div>)
# BOUNDARY D: net-stream-drawer opening
# BOUNDARY E: after the last </div> of the stream drawer area

# Let me find these by searching for markers
marker_a = '            <!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->'
marker_c = '''              </div>
            </div>

              <!-- Network Stream Drawer Overlay -->'''

# Actually, simpler: the entire block from DECK 2 comment to before stream drawer
# needs to be moved out of deck-net-panel. Let me find the exact text.

# Look for the </div> that closes net-table-container, right before DECK 2
idx_deck2 = html.find('<!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->')

# Find the </div> right before DECK 2 comment - this closes net-table-container
# We need to also close deck-net-panel here
# Then deck-files-panel and stream drawer become siblings

# Find the closing </div> of deck-files-panel (after the </table></div>)
idx_files_close = html.find('</div>\n\n              <!-- Network Stream Drawer Overlay -->')

# The original layout after deck-files-panel close is:
# </div>           ← closes deck-files-panel
# 
# <!-- Network Stream Drawer Overlay -->
# <div stream-drawer>
# ... drawer content ...
# </div>            ← closes stream drawer
# </div>            ← closes deck-net-panel  
# </div>            ← closes cockpit-network-panel inner wrapper?
# </div>            ← ...

# OK, let me just do a careful surgical edit of the exact lines.
# Reading lines around the critical boundaries.

lines = html.split('\n')

# Find key line numbers (0-indexed)
for i, l in enumerate(lines):
    if '<!-- DECK 2: DROPPED & MODIFIED FILES PANEL -->' in l:
        deck2_comment_line = i
    if 'id="deck-files-panel"' in l:
        files_panel_open = i
    if '<!-- Network Stream Drawer Overlay -->' in l:
        stream_drawer_comment = i
    if 'id="net-stream-drawer"' in l:
        stream_drawer_open = i

# Insert </div> to close deck-net-panel right before DECK 2 comment
# The line before deck2_comment_line should be blank, and before that </div> closing net-table-container
lines.insert(deck2_comment_line, '            </div> <!-- close deck-net-panel -->')

# Now we need to remove the extra </div> that was closing deck-net-panel further down.
# After our insert, the stream drawer section starts at stream_drawer_comment+1.
# After the drawer closes, there are closing </div>s. One of them was closing deck-net-panel.
# We need to remove exactly one </div>.

# Find where the stream drawer closes
drawer_depth = 0
drawer_start = stream_drawer_open + 1  # +1 because we inserted a line
for i in range(drawer_start, len(lines)):
    l = lines[i]
    drawer_depth += l.count('<div')
    drawer_depth -= l.count('</div>')
    if drawer_depth <= -1:  # Found the closing </div> of net-stream-drawer
        stream_drawer_close = i
        break

# After stream_drawer_close, the next lines should be closing divs.
# We need to remove one </div> since we already closed deck-net-panel above.
# Find the sequence of closing </div>s after the stream drawer
post_drawer_idx = stream_drawer_close + 1
while post_drawer_idx < len(lines) and lines[post_drawer_idx].strip() == '':
    post_drawer_idx += 1

# Check what's there
if '</div>' in lines[post_drawer_idx]:
    # Remove this extra </div> - it was closing deck-net-panel
    lines.pop(post_drawer_idx)

html = '\n'.join(lines)

# ============================================================
# TASK 2: Add DEBUG hypervisor log panel
# Add as sibling after deck-files-panel, before stream drawer
# ============================================================

debug_panel_html = '''
            <!-- DECK 3: HYPERVISOR & VIRTIO DEBUG LOG PANEL -->
            <div class="deck-debug-panel" id="deck-debug-panel" style="display: none; flex: 1; flex-direction: column; overflow: hidden; background: #071524;">
              <div class="net-tabs-bar" style="background: #091522; padding: 0 14px; height: 32px; display: flex; align-items: center; justify-content: space-between;">
                <div style="display: flex; align-items: center; gap: 8px;">
                  <span style="width: 6px; height: 6px; border-radius: 50%; background: #2ecc71; display: inline-block; animation: pulse 1.4s infinite;"></span>
                  <span style="font-weight: 700; color: #fff; font-size: 11.5px;">⚙️ Hypervisor & VirtIO Agent Debug Logs</span>
                  <span class="net-count-pill" style="background: rgba(46, 204, 113, 0.2); color: #2ecc71;">LIVE</span>
                </div>
                <div style="display: flex; gap: 6px;">
                  <button class="hbtn" style="padding: 2px 8px; font-size: 10px;" onclick="clearDebugLog()">🗑️ Clear</button>
                  <button class="hbtn" style="padding: 2px 8px; font-size: 10px;" onclick="simulateExport('hypervisor_debug.log')">⬇ Export Log</button>
                </div>
              </div>

              <div id="debug-log-body" style="flex: 1; overflow-y: auto; padding: 10px 14px; font-family: var(--font-mono); font-size: 11px; line-height: 1.7; background: #040c14; color: #8bbdde;">
                <div style="color: #557899;">[14:26:00.102] <span style="color: #2ecc71; font-weight: 700;">QEMU</span> KVM micro-VM spawned with KVM acceleration (PID: 34182)</div>
                <div style="color: #557899;">[14:26:00.210] <span style="color: #2ecc71; font-weight: 700;">QEMU</span> Guest RAM: 4096 MB · vCPUs: 2 · Disk: qcow2 overlay (40 GB)</div>
                <div style="color: #557899;">[14:26:00.450] <span style="color: #00b4d8; font-weight: 700;">VIRTIO</span> Serial channel /dev/virtio-ports/malvim.agent established</div>
                <div style="color: #557899;">[14:26:00.612] <span style="color: #00b4d8; font-weight: 700;">VIRTIO</span> Guest agent binary injected via ISO mount (malvim-agent.exe v2.4.1)</div>
                <div style="color: #557899;">[14:26:01.012] <span style="color: #2ecc71; font-weight: 700;">AGENT</span> Heartbeat ACK received (OS: Windows 10 Pro 64-bit Build 19045.3324)</div>
                <div style="color: #557899;">[14:26:01.380] <span style="color: #2ecc71; font-weight: 700;">AGENT</span> Kernel tap driver loaded: malvim-ktap.sys (ETW + minifilter)</div>
                <div style="color: #557899;">[14:26:02.110] <span style="color: #e5a824; font-weight: 700;">NETWORK</span> Virtual bridge virbr0 configured (NAT mode, 10.0.2.0/24)</div>
                <div style="color: #557899;">[14:26:04.890] <span style="color: #e5a824; font-weight: 700;">MITM</span> Transparent HTTPS MitM proxy initialized on port 8080 (Root CA minted: MalVim-CA-2026)</div>
                <div style="color: #557899;">[14:26:05.340] <span style="color: #e5a824; font-weight: 700;">FAKEDNS</span> DNS sinkhole engine ready (upstream: 8.8.8.8 with selective passthrough)</div>
                <div style="color: #557899;">[14:26:08.120] <span style="color: #e74c3c; font-weight: 700;">SURICATA</span> IDS engine started with Emerging Threats Open ruleset (47,812 rules loaded)</div>
                <div style="color: #557899;">[14:26:08.540] <span style="color: #e74c3c; font-weight: 700;">SURICATA</span> Eve JSON logging to /var/log/suricata/eve.json</div>
                <div style="color: #557899;">[14:26:12.100] <span style="color: #9b59b6; font-weight: 700;">DECEPTION</span> Honeytoken canaries planted: AWS credentials, Chrome session cookies, KeePass DB</div>
                <div style="color: #557899;">[14:26:15.340] <span style="color: #9b59b6; font-weight: 700;">DECEPTION</span> Honeytokens initialized under %USERPROFILE% (6 canary files deployed)</div>
                <div style="color: #557899;">[14:26:18.010] <span style="color: #2ecc71; font-weight: 700;">AGENT</span> File injector: Depositing IronChain.exe to C:\\Users\\Admin\\Desktop\\</div>
                <div style="color: #557899;">[14:26:20.200] <span style="color: #2ecc71; font-weight: 700;">AGENT</span> Automated execution triggered: IronChain.exe --drop-note</div>
                <div style="color: #557899;">[14:26:24.512] <span style="color: #e74c3c; font-weight: 700;">KTAP</span> execve intercepted: C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe (PID: 7540, PPID: 4812)</div>
                <div style="color: #557899;">[14:26:25.814] <span style="color: #e74c3c; font-weight: 700;">KTAP</span> Child process spawn: vssadmin.exe Delete Shadows /All /Quiet (PID: 8912)</div>
                <div style="color: #557899;">[14:26:28.910] <span style="color: #e74c3c; font-weight: 700;">SURICATA</span> IDS alert: ET MALWARE Win32/IronChain Ransomware Check-in (SID: 2024891, Severity: 1)</div>
                <div style="color: #557899;">[14:26:32.120] <span style="color: #e5a824; font-weight: 700;">NETWORK</span> HTTP POST intercepted: 103.224.182.251/gate.php (420 bytes, C2 beacon payload)</div>
                <div style="color: #557899;">[14:26:45.600] <span style="color: #e74c3c; font-weight: 700;">KTAP</span> File system encryption loop detected: 1,248 files targeted across %USERPROFILE%</div>
                <div style="color: #557899;">[14:26:58.010] <span style="color: #9b59b6; font-weight: 700;">DECEPTION</span> ⚠ Honeytoken TRIPPED: PID 7540 read %USERPROFILE%\\.aws\\credentials</div>
                <div style="color: #557899;">[14:27:12.340] <span style="color: #2ecc71; font-weight: 700;">AGENT</span> Desktop screenshot captured (frame #142, 1920x1080 PNG)</div>
              </div>
            </div>
'''

# Insert debug panel after deck-files-panel close, before stream drawer
html = html.replace(
    '              <!-- Network Stream Drawer Overlay -->',
    debug_panel_html + '\n              <!-- Network Stream Drawer Overlay -->',
    1
)

# ============================================================
# TASK 2b: Update switchDeckTab to handle 'debug' tab
# ============================================================

old_switch = '''    // Cockpit Lower-Left Deck Tab Switcher (Network vs Files vs Debug)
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
    }'''

new_switch = '''    // Cockpit Lower-Left Deck Tab Switcher (Network vs Files vs Debug)
    function switchDeckTab(tab) {
      document.querySelectorAll('.net-vert-tab').forEach(t => t.classList.remove('active'));
      const activeTabEl = document.getElementById('nvtab-' + tab);
      if (activeTabEl) activeTabEl.classList.add('active');

      const netPanel = document.getElementById('deck-net-panel');
      const filesPanel = document.getElementById('deck-files-panel');
      const debugPanel = document.getElementById('deck-debug-panel');

      if (netPanel) netPanel.style.display = tab === 'net' ? 'flex' : 'none';
      if (filesPanel) filesPanel.style.display = tab === 'files' ? 'flex' : 'none';
      if (debugPanel) debugPanel.style.display = tab === 'debug' ? 'flex' : 'none';

      if (tab === 'net') showToast('Switched lower deck to Network view');
      else if (tab === 'files') showToast('Switched lower deck to Dropped Files view');
      else if (tab === 'debug') showToast('Switched lower deck to Hypervisor Debug Logs');
    }

    function clearDebugLog() {
      const body = document.getElementById('debug-log-body');
      if (body) body.innerHTML = '<div style="color: #557899; font-style: italic;">[Log cleared at ' + new Date().toLocaleTimeString() + ']</div>';
      showToast('Debug log buffer cleared');
    }'''

html = html.replace(old_switch, new_switch, 1)

# ============================================================
# TASK 3: Make submission tag pills clickable
# ============================================================

# Add filterByTag helper function near filterSubmissions
old_filter_fn = '''    function filterSubmissions() {'''
new_filter_fn = '''    function filterByTag(tagName) {
      const input = document.getElementById('sub-filter-input');
      if (input) input.value = tagName;
      filterSubmissions();
      showToast('Filtering submissions by tag: [' + tagName + ']');
    }

    function filterSubmissions() {'''

html = html.replace(old_filter_fn, new_filter_fn, 1)

# Make all .sub-tag elements clickable by adding onclick handlers
# Pattern: <span class="sub-tag" style="...">TAGNAME</span>
# Replace with onclick
def add_tag_onclick(match):
    tag_text = match.group(2)
    return f'<span class="sub-tag" style="{match.group(1)}" onclick="event.stopPropagation(); filterByTag(\'{tag_text}\')" style="cursor:pointer;" title="Click to filter by {tag_text}">{tag_text}</span>'

# Hmm, that would create duplicate style attrs. Let me fix the approach.
def add_tag_onclick(match):
    style = match.group(1)
    tag_text = match.group(2)
    return f'<span class="sub-tag" style="{style} cursor: pointer;" onclick="event.stopPropagation(); filterByTag(\'{tag_text}\')" title="Click to filter by {tag_text}">{tag_text}</span>'

html = re.sub(
    r'<span class="sub-tag" style="([^"]+)">([^<]+)</span>',
    add_tag_onclick,
    html
)

# Also handle tags without explicit style (like the generic tag in process tree area)
html = re.sub(
    r'<span class="sub-tag">([^<]+)</span>',
    lambda m: f'<span class="sub-tag" style="cursor: pointer;" onclick="event.stopPropagation(); filterByTag(\'{m.group(1)}\')" title="Click to filter by {m.group(1)}">{m.group(1)}</span>',
    html
)

# Add hover effect CSS for sub-tag
old_sub_tag_css = '''    .sub-tag {'''
new_sub_tag_css = '''    .sub-tag:hover {
      filter: brightness(1.3);
      transform: scale(1.05);
      box-shadow: 0 0 6px rgba(0, 180, 216, 0.3);
    }

    .sub-tag {'''
html = html.replace(old_sub_tag_css, new_sub_tag_css, 1)

# ============================================================
# TASK 4: Wire VM toolbar actions
# ============================================================

# 4a: Wire reboot button to openRestartTaskModal
html = html.replace(
    '''<button class="vm-guest-btn" onclick="sendGuestAction('reboot')" title="Reboot virtual machine to clean state">🔄 Reboot</button>''',
    '''<button class="vm-guest-btn" onclick="openRestartTaskModal()" title="Reboot virtual machine to clean state">🔄 Reboot</button>''',
    1
)

# 4b: Wire paste button to toggle clipboard popover
html = html.replace(
    '''<button class="vm-guest-btn" onclick="sendGuestAction('paste-vm')" title="Inject clipboard text into VM">📋 Paste to VM</button>''',
    '''<button class="vm-guest-btn" onclick="toggleVmPastePopover()" title="Inject clipboard text into VM">📋 Paste to VM</button>''',
    1
)

# 4c: Add paste popover HTML right after the vm-guest-toolbar
paste_popover_html = '''
            <!-- VM Clipboard Paste Popover -->
            <div id="vm-paste-popover" style="display: none; position: absolute; bottom: 92px; left: 16px; z-index: 50; width: 320px; background: #091a2b; border: 1px solid #14466b; border-radius: 6px; box-shadow: 0 8px 30px rgba(0,0,0,0.6); font-family: var(--font-mono); font-size: 11px;">
              <div style="padding: 8px 12px; border-bottom: 1px solid #143554; display: flex; align-items: center; justify-content: space-between;">
                <span style="color: #fff; font-weight: 700; font-size: 12px;">📋 Paste to Guest VM</span>
                <span style="color: #557899; cursor: pointer; font-size: 14px;" onclick="toggleVmPastePopover()">✕</span>
              </div>
              <div style="padding: 10px 12px;">
                <label style="color: #799ab8; font-size: 10px; display: block; margin-bottom: 4px;">Type text or URL to paste into guest:</label>
                <textarea id="vm-paste-textarea" rows="3" style="width: 100%; background: #040c14; border: 1px solid #143554; border-radius: 3px; color: #fff; font-family: var(--font-mono); font-size: 11px; padding: 6px 8px; resize: none; outline: none;" placeholder="e.g. http://malicious-url.com/payload"></textarea>
                <div style="display: flex; justify-content: flex-end; gap: 6px; margin-top: 6px;">
                  <button class="hbtn" style="padding: 4px 10px;" onclick="toggleVmPastePopover()">Cancel</button>
                  <button class="hbtn" style="padding: 4px 10px; background: rgba(0, 180, 216, 0.2); color: #00b4d8; font-weight: 700;" onclick="sendVmClipboard()">Send to VM</button>
                </div>
              </div>
            </div>'''

html = html.replace(
    '</div>\n\n            <!-- Authentic ANY.RUN VM Player Timeline & Scrubber -->',
    '</div>\n' + paste_popover_html + '\n\n            <!-- Authentic ANY.RUN VM Player Timeline & Scrubber -->',
    1
)

# 4d: Add JS handler functions for paste popover
old_guest_fn = '''    // VM In-Guest Quick Actions
    function sendGuestAction(act) {'''
new_guest_fn = '''    // VM Clipboard Paste Popover Toggle
    function toggleVmPastePopover() {
      const pop = document.getElementById('vm-paste-popover');
      if (!pop) return;
      if (pop.style.display === 'none' || pop.style.display === '') {
        pop.style.display = 'block';
        const ta = document.getElementById('vm-paste-textarea');
        if (ta) { ta.value = ''; ta.focus(); }
      } else {
        pop.style.display = 'none';
      }
    }

    function sendVmClipboard() {
      const ta = document.getElementById('vm-paste-textarea');
      const text = ta ? ta.value.trim() : '';
      if (!text) {
        showToast('⚠ Cannot paste empty clipboard to VM');
        return;
      }
      showToast('Injected clipboard payload into guest OS via VirtIO: "' + text.substring(0, 50) + (text.length > 50 ? '...' : '') + '"');
      toggleVmPastePopover();
    }

    // VM In-Guest Quick Actions
    function sendGuestAction(act) {'''

html = html.replace(old_guest_fn, new_guest_fn, 1)

# ============================================================
# Write final HTML
# ============================================================

with open(HTML_PATH, 'w') as f:
    f.write(html)

print("[DONE] All 4 tasks applied:")
print("  Task 1: deck-files-panel moved to sibling of deck-net-panel")
print("  Task 2: DEBUG hypervisor log panel added with clearDebugLog()")
print("  Task 3: All .sub-tag pills made clickable with filterByTag()")
print("  Task 4: Reboot wired to modal, Paste wired to clipboard popover")

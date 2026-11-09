#!/usr/bin/env python3
"""
Replaces #sub-feed-rows with 6 high-density authentic ANY.RUN submission rows,
each featuring desktop preview snapshots and enlarged 240x150px hover tooltips.
"""

HTML_PATH = '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html'

with open(HTML_PATH, 'r', encoding='utf-8') as f:
    html = f.read()

SUB_START = '<div class="sub-feed-container" id="sub-feed-rows">'
s_idx = html.find(SUB_START)
pag_idx = html.find('<div class="sub-pagination-strip">', s_idx)
# find the </div> right before pag_idx
close_idx = html.rfind('</div>', s_idx, pag_idx)

CLEAN_SUBMISSIONS_ROWS = """<div class="sub-feed-container" id="sub-feed-rows">
        <!-- 1. IronChain Ransomware -->
        <div class="sub-feed-row" data-env="Windows 10" data-verdict="Malicious" data-name="IronChain.exe" data-duration="102" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview ransom">
              <span style="font-size: 8px; color: #ff7d86; font-weight: 700;">LOCKED</span>
              <span style="font-size: 14px;">🔒</span>
              <span style="font-size: 7px; color: #ff7d86; font-family: var(--font-mono);">01:42</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #e74c3c; font-weight: 800;">MALICIOUS 100/100</span>
              </div>
              <div style="flex: 1; background: radial-gradient(circle, #5a0d0d 0%, #1a0202 100%); display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">🔒</div>
                <div style="font-size: 11px; font-weight: 700; color: #ff7d86; margin-top: 4px;">YOUR SYSTEM HAS BEEN ENCRYPTED!</div>
                <div style="font-size: 9.5px; color: #cfddec; margin-top: 2px;">PLEASE_READ_ME.txt ransom note open on desktop</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 10 Pro 64-bit</span><span class="sub-os-date">03 Nov 2026, 21:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #ff5252;">✕</span><span>☣️</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">IronChain.exe</span>
            <span class="sub-sample-type">PE32+ Executable GUI · 1.24 MB</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">ransomware</span>
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">vssadmin-wipe</span>
              <span class="sub-tag" style="background: rgba(0,180,216,0.15); color: #00b4d8;">c2-beacon</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">01:42</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">7A8F942B10EC9472D736A58BC28919F9...</span></div>
          </div>
        </div>

        <!-- 2. Adobe Phishing -->
        <div class="sub-feed-row" data-env="Windows 10" data-verdict="Malicious" data-name="acrobat.adobe.com" data-duration="120" onclick="showPage('report')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview phish">
              <span style="font-size: 8px; color: #00b4d8; font-weight: 700;">Edge</span>
              <span style="font-size: 14px;">🌐</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">02:00</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #e74c3c; font-weight: 800;">MALICIOUS</span>
              </div>
              <div style="flex: 1; background: #0c2338; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">🌐</div>
                <div style="font-size: 11px; font-weight: 700; color: #fff; margin-top: 4px;">Fake Adobe Cloud Sign-In</div>
                <div style="font-size: 9.5px; color: #cfddec; margin-top: 2px;">OAuth credential harvesting form intercepted</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 10 Pro 64-bit</span><span class="sub-os-date">26 Oct 2026, 06:10</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #ff5252;">✕</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">https://acrobat.adobe.com/id/urn:aaid:sc:US:c33b54e8...</span>
            <span class="sub-sample-type">URL Detonation · Microsoft Edge</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">brand-adobe</span>
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">phishing</span>
              <span class="sub-tag" style="background: rgba(243,156,18,0.2); color: #f39c12;">oauth-steal</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">02:00</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">EDDA1ED37F106FBC57778067CE1265CF...</span></div>
          </div>
        </div>

        <!-- 3. Word Macro Exploit -->
        <div class="sub-feed-row" data-env="Windows 7" data-verdict="Suspicious" data-name="5148886337.docx" data-duration="75" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview phish">
              <span style="font-size: 8px; color: #00b4d8; font-weight: 700;">Word 2016</span>
              <span style="font-size: 14px;">📑</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">01:15</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #f39c12; font-weight: 800;">SUSPICIOUS</span>
              </div>
              <div style="flex: 1; background: #0c2338; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">📑</div>
                <div style="font-size: 11px; font-weight: 700; color: #fff; margin-top: 4px;">UjirosNvMaynYulpff.docx</div>
                <div style="font-size: 9.5px; color: #cfddec; margin-top: 2px;">VBA Macro execution triggered child cmd.exe</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Pro 32-bit</span><span class="sub-os-date">16 Oct 2026, 10:51</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill suspicious">Suspicious activity</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">5148886337-UjirosNvMaynYulpffNMeMneHCpeF.docx</span>
            <span class="sub-sample-type">Microsoft Word 2007+ · 482 KB</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(243,156,18,0.2); color: #f39c12;">vba-macro</span>
              <span class="sub-tag" style="background: rgba(0,180,216,0.15); color: #00b4d8;">dropper</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">01:15</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">9354B46CE38942A980182C892348190B...</span></div>
          </div>
        </div>

        <!-- 4. PowerShell In-Memory Stager -->
        <div class="sub-feed-row" data-env="Windows 10" data-verdict="Malicious" data-name="deploy_loader.ps1" data-duration="45" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview script">
              <span style="font-size: 8px; color: #f39c12; font-weight: 700;">PS Core</span>
              <span style="font-size: 14px;">⚡</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">00:45</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #e74c3c; font-weight: 800;">MALICIOUS</span>
              </div>
              <div style="flex: 1; background: #01121c; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">⚡</div>
                <div style="font-size: 11px; font-weight: 700; color: #00b4d8; margin-top: 4px;">PowerShell Bypass Stager</div>
                <div style="font-size: 9.5px; color: #cfddec; margin-top: 2px;">In-memory reflective PE injection observed</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 10 Pro 64-bit</span><span class="sub-os-date">02 Nov 2026, 18:22</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #ff5252;">✕</span><span>⌨️</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">deploy_loader.ps1</span>
            <span class="sub-sample-type">PowerShell Script · 14 KB</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">in-memory</span>
              <span class="sub-tag" style="background: rgba(231,76,60,0.2); color: #ff7d86;">amsi-bypass</span>
              <span class="sub-tag" style="background: rgba(0,180,216,0.15); color: #00b4d8;">reflective-load</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">00:45</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">B28F901ACD384109EB82736192837419...</span></div>
          </div>
        </div>

        <!-- 5. Scheduled Task Persistence -->
        <div class="sub-feed-row" data-env="Windows 7" data-verdict="Suspicious" data-name="update_host.bat" data-duration="90" onclick="showPage('cockpit')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview script">
              <span style="font-size: 8px; color: #f39c12; font-weight: 700;">Batch</span>
              <span style="font-size: 14px;">⚙️</span>
              <span style="font-size: 7px; color: #799ab8; font-family: var(--font-mono);">01:30</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #f39c12; font-weight: 800;">SUSPICIOUS</span>
              </div>
              <div style="flex: 1; background: #01121c; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">⚙️</div>
                <div style="font-size: 11px; font-weight: 700; color: #f39c12; margin-top: 4px;">Task Scheduler Tampering</div>
                <div style="font-size: 9.5px; color: #cfddec; margin-top: 2px;">schtasks.exe /create with OnLogon trigger</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Pro 32-bit</span><span class="sub-os-date">01 Nov 2026, 14:10</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🛠️</span></div>
          <div><span class="sub-verdict-pill suspicious">Suspicious activity</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">update_host.bat</span>
            <span class="sub-sample-type">DOS/Windows Batch File · 2 KB</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(243,156,18,0.2); color: #f39c12;">persistence</span>
              <span class="sub-tag" style="background: rgba(243,156,18,0.2); color: #f39c12;">schtasks</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">01:30</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">C3928104820194820194820194820194...</span></div>
          </div>
        </div>

        <!-- 6. Clean Benign Invoice PDF -->
        <div class="sub-feed-row" data-env="Windows 11" data-verdict="Clean" data-name="invoice_march_2026.pdf" data-duration="120" onclick="showPage('report')">
          <div class="sub-thumb-cell" onclick="event.stopPropagation()">
            <div class="sub-thumb-preview clean">
              <span style="font-size: 8px; color: #2ecc71; font-weight: 700;">Clean</span>
              <span style="font-size: 14px;">📄</span>
              <span style="font-size: 7px; color: #2ecc71; font-family: var(--font-mono);">02:00</span>
            </div>
            <div class="sub-thumb-tooltip">
              <div style="height: 22px; background: #091724; border-bottom: 1px solid #143554; padding: 2px 8px; font-size: 9.5px; font-weight: 700; color: #fff; display: flex; justify-content: space-between; align-items: center;">
                <span>DESKTOP SNAPSHOT</span>
                <span style="color: #2ecc71; font-weight: 800;">CLEAN / NO THREATS</span>
              </div>
              <div style="flex: 1; background: #0a3d62; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 10px; text-align: center;">
                <div style="font-size: 26px;">📄</div>
                <div style="font-size: 11px; font-weight: 700; color: #fff; margin-top: 4px;">Acrobat Reader DC</div>
                <div style="font-size: 9.5px; color: #2ecc71; margin-top: 2px;">Standard benign document render with zero anomalies</div>
              </div>
            </div>
          </div>
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 11 Pro 64-bit</span><span class="sub-os-date">01 Nov 2026, 09:14</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #2ecc71;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill clean">No threats detected</span></div>
          <div class="sub-sample-cell">
            <span class="sub-sample-name">invoice_march_2026.pdf</span>
            <span class="sub-sample-type">PDF Document v1.7 · 180 KB</span>
            <div class="sub-tag-row">
              <span class="sub-tag" style="background: rgba(46,204,113,0.15); color: #2ecc71;">benign</span>
              <span class="sub-tag" style="background: rgba(46,204,113,0.15); color: #2ecc71;">signed</span>
            </div>
          </div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">TIME:</span><span style="color: #00b4d8; font-weight: 700;">02:00</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><span class="hash-val">88204918230194820194820194820194...</span></div>
          </div>
        </div>
      </div>"""

html = html[:s_idx] + CLEAN_SUBMISSIONS_ROWS + html[close_idx + len('</div>'):]

with open(HTML_PATH, 'w', encoding='utf-8') as f:
    f.write(html)

print("Successfully updated #sub-feed-rows with 6 clean authentic rows and thumbnails!")

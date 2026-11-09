import React, { useState } from 'react';

// =====================================================================
// 4. ADVANCED PROCESS DETAILS MODAL (1:1 to Advanceddetailsofprocess.png)
// =====================================================================
export interface AdvancedProcessModalProps {
  isOpen: boolean;
  onClose: () => void;
  pid?: string;
  exe?: string;
  score?: string;
  verdict?: string;
}

export const AdvancedProcessModal: React.FC<AdvancedProcessModalProps> = ({
  isOpen,
  onClose,
  pid = '7540',
  exe = 'IronChain.exe',
  score = '100',
  verdict = 'Malicious',
}) => {
  const [activeTab, setActiveTab] = useState('events');

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[1180px] h-[720px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8]">🔍</span>
            <span>Process Detailed View</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">PID: {pid} · {exe}</span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white text-lg cursor-pointer">&times;</button>
        </div>

        <div className="flex-1 grid grid-cols-[180px_340px_1fr] overflow-hidden">
          {/* Sub-rail */}
          <div className="bg-[#06121f] border-r border-[#143554] p-3 flex flex-col gap-1 text-xs">
            {[
              { id: 'events', label: 'Events' },
              { id: 'files', label: 'Modified files', count: 20 },
              { id: 'registry', label: 'Registry changes', count: 63 },
              { id: 'network', label: 'Network activity', count: 14 },
              { id: 'dropped', label: 'Dropped files', count: 5 },
              { id: 'debug', label: 'Debug / API logs', count: 142 },
              { id: 'memory', label: 'Memory dumps', count: 2 },
              { id: 'static', label: 'Static info' },
            ].map((tab) => (
              <div
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-2 rounded cursor-pointer flex justify-between items-center transition-colors ${
                  activeTab === tab.id ? 'bg-[#143554] text-[#00b4d8] font-bold' : 'text-[#799ab8] hover:bg-[#0c2035] hover:text-white'
                }`}
              >
                <span>{tab.label}</span>
                {tab.count !== undefined && (
                  <span className="font-mono text-[10px] bg-[#091724] px-1.5 py-0.5 rounded text-[#799ab8]">{tab.count}</span>
                )}
              </div>
            ))}
          </div>

          {/* Center Info Gauge */}
          <div className="bg-[#091a2b] border-r border-[#143554] p-5 flex flex-col gap-4 overflow-y-auto text-xs">
            <div className="flex items-center gap-3">
              <div className="w-14 h-14 rounded-full border-4 border-[#e74c3c] flex flex-col items-center justify-center font-bold text-white shadow-[0_0_12px_rgba(231,76,60,0.5)]">
                <span className="text-sm leading-none">{score}</span>
                <span className="text-[8px] text-[#799ab8] uppercase">/100</span>
              </div>
              <div>
                <div className="text-base font-bold text-white flex items-center gap-2">
                  <span>⚙️</span> {exe}
                </div>
                <div className="text-[#e74c3c] font-bold text-[11px] uppercase tracking-wide">{verdict} (Ransomware)</div>
                <div className="text-[#799ab8] font-mono text-[10px]">PID: {pid} · PPID: 5260</div>
              </div>
            </div>

            <div className="flex flex-col gap-2 pt-2 border-t border-[#143554]/60">
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">Image Path</span>
                <div className="font-mono text-[11px] text-white break-all">C:\Users\Admin\AppData\Local\Temp\{exe}</div>
              </div>
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">Command Line</span>
                <div className="bg-[#06121f] p-2 rounded border border-[#143554] font-mono text-[10.5px] text-[#00b4d8] break-all">
                  C:\Users\Admin\AppData\Local\Temp\{exe} -silent -elevate
                </div>
              </div>
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">SHA256 Hash</span>
                <div className="font-mono text-[10px] text-slate-300 break-all select-all">
                  7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920
                </div>
              </div>
            </div>
          </div>

          {/* Right Timeline Events */}
          <div className="bg-[#0b1d30] flex flex-col overflow-hidden text-xs">
            <div className="h-10 bg-[#071524] border-b border-[#143554] px-4 flex items-center justify-between">
              <span className="font-bold text-white text-[11px] tracking-wide">PROCESS EXECUTION TIMELINE</span>
              <div className="flex gap-2">
                <span className="px-2 py-0.5 rounded bg-[#e74c3c]/20 border border-[#e74c3c]/40 text-[#e74c3c] font-mono text-[10px] font-bold cursor-pointer">
                  Danger (12)
                </span>
                <span className="px-2 py-0.5 rounded bg-[#f39c12]/20 border border-[#f39c12]/40 text-[#f39c12] font-mono text-[10px] font-bold cursor-pointer">
                  Warning (8)
                </span>
                <span className="px-2 py-0.5 rounded bg-[#143554] text-slate-300 font-mono text-[10px] cursor-pointer">
                  Other (43)
                </span>
              </div>
            </div>

            <div className="flex-1 p-4 overflow-y-auto flex flex-col gap-2.5">
              {[
                { time: '00:15.2', type: 'PROCESS_CREATE', text: 'Spawned child powershell.exe (PID 7248) with -ExecutionPolicy Bypass', sev: 'red' },
                { time: '00:18.4', type: 'FILE_DROP', text: 'Created C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe', sev: 'red' },
                { time: '00:24.1', type: 'REGISTRY_SET', text: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\IronChain set to persistence payload', sev: 'red' },
                { time: '00:31.0', type: 'API_CALL', text: 'Called AdjustTokenPrivileges(SeDebugPrivilege, SeShutdownPrivilege)', sev: 'amber' },
                { time: '00:42.5', type: 'SHADOW_DELETE', text: 'vssadmin.exe delete shadows /all /quiet executed to wipe restore points', sev: 'red' },
                { time: '01:10.2', type: 'FILE_ENCRYPT', text: 'Enumerated and encrypted 1,420 files in %USERPROFILE%\\Desktop with AES-256-CBC', sev: 'red' },
              ].map((ev, i) => (
                <div key={i} className="p-2.5 rounded bg-[#0d2238] border border-[#163e63] flex flex-col gap-1">
                  <div className="flex justify-between items-center font-mono text-[10px]">
                    <span className="text-[#00b4d8] font-bold">{ev.time}</span>
                    <span className={`px-1.5 py-0.2 rounded font-bold uppercase ${
                      ev.sev === 'red' ? 'bg-[#e74c3c]/20 text-[#e74c3c]' : 'bg-[#f39c12]/20 text-[#f39c12]'
                    }`}>
                      {ev.type}
                    </span>
                  </div>
                  <div className="text-white text-[11px] leading-snug">{ev.text}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

// =====================================================================
// 5. DOWNLOAD SAMPLE MODAL
// =====================================================================
export interface DownloadSampleModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  sha256?: string;
}

export const DownloadSampleModal: React.FC<DownloadSampleModalProps> = ({
  isOpen,
  onClose,
  sampleName = 'IronChain.exe',
  sha256 = '7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920',
}) => {
  const [confirmed, setConfirmed] = useState(false);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[560px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#e74c3c]">⚠️</span>
            <span>Download Malware Sample</span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white text-lg cursor-pointer">&times;</button>
        </div>

        <div className="p-5 flex flex-col gap-4 text-xs">
          <div className="p-3 bg-[#e74c3c]/15 border border-[#e74c3c]/40 rounded text-[#e74c3c] text-xs leading-relaxed font-semibold">
            WARNING: This download contains active, live malicious software. Only execute within an isolated sandbox or analysis environment.
          </div>

          <div className="flex flex-col gap-2">
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">File Name</span>
              <div className="font-mono text-white text-xs">{sampleName}</div>
            </div>
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">SHA-256</span>
              <div className="font-mono text-slate-300 text-[10.5px] break-all select-all">{sha256}</div>
            </div>
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">Archive Encryption Password</span>
              <div className="flex items-center gap-2 mt-1">
                <code className="bg-[#06121f] px-2.5 py-1 rounded border border-[#143554] text-[#f1c40f] font-mono text-xs font-bold">
                  infected
                </code>
                <button
                  onClick={() => alert('Copied password: infected')}
                  className="bg-[#143554] hover:bg-[#1b4975] text-slate-300 text-[11px] px-2 py-1 rounded cursor-pointer"
                >
                  Copy
                </button>
              </div>
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-300 cursor-pointer pt-2 border-t border-[#143554]/60">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="accent-[#00b4d8]"
            />
            <span>I understand the risks of handling active malware</span>
          </label>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4">
          <button onClick={onClose} className="text-[#799ab8] hover:text-white text-xs cursor-pointer">Cancel</button>
          <button
            disabled={!confirmed}
            onClick={() => {
              alert('Sample ZIP download initiated (Password: infected)');
              onClose();
            }}
            className={`font-semibold text-xs px-3.5 py-1.5 rounded transition-colors ${
              confirmed
                ? 'bg-[#e74c3c] hover:bg-[#c0392b] text-white cursor-pointer'
                : 'bg-slate-700 text-slate-400 cursor-not-allowed opacity-50'
            }`}
          >
            ⬇ Download Encrypted ZIP
          </button>
        </div>
      </div>
    </div>
  );
};

// =====================================================================
// 6. RESTART TASK MODAL
// =====================================================================
export interface RestartTaskModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const RestartTaskModal: React.FC<RestartTaskModalProps> = ({ isOpen, onClose }) => {
  const [selectedOs, setSelectedOs] = useState('win10');
  const [timeout, setTimeoutVal] = useState(120);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[560px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8]">🔄</span>
            <span>Restart Detonation Task</span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white text-lg cursor-pointer">&times;</button>
        </div>

        <div className="p-5 flex flex-col gap-4 text-xs">
          <div>
            <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">Select Clean VM Environment</span>
            <div className="grid grid-cols-3 gap-2 mt-2">
              {[
                { id: 'win10', name: 'Windows 10 x64', sub: 'Build 19045' },
                { id: 'win11', name: 'Windows 11 x64', sub: 'Build 22631' },
                { id: 'ubuntu', name: 'Ubuntu 24.04', sub: 'Kernel 6.8' },
              ].map((os) => (
                <div
                  key={os.id}
                  onClick={() => setSelectedOs(os.id)}
                  className={`p-2.5 rounded border cursor-pointer transition-all ${
                    selectedOs === os.id ? 'bg-[#143554] border-[#00b4d8] text-white' : 'bg-[#06121f] border-[#143554] text-[#799ab8] hover:text-white'
                  }`}
                >
                  <div className="font-bold text-[11px]">{os.name}</div>
                  <div className="text-[9.5px] text-[#799ab8]">{os.sub}</div>
                </div>
              ))}
            </div>
          </div>

          <div>
            <div className="flex justify-between items-center">
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">Detonation Timeout</span>
              <span className="font-mono text-[#00b4d8] font-bold">{timeout} seconds</span>
            </div>
            <input
              type="range"
              min={60}
              max={600}
              step={30}
              value={timeout}
              onChange={(e) => setTimeoutVal(Number(e.target.value))}
              className="w-full mt-2 accent-[#00b4d8]"
            />
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4">
          <button onClick={onClose} className="text-[#799ab8] hover:text-white text-xs cursor-pointer">Cancel</button>
          <button
            onClick={() => {
              alert('Analysis restarted in fresh clean-state VM');
              onClose();
            }}
            className="bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-xs px-3.5 py-1.5 rounded cursor-pointer"
          >
            🔄 Restart in Fresh VM
          </button>
        </div>
      </div>
    </div>
  );
};

// =====================================================================
// 7. LICENSE & TELEMETRY INFO MODAL
// =====================================================================
export interface LicenseInfoModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const LicenseInfoModal: React.FC<LicenseInfoModalProps> = ({ isOpen, onClose }) => {
  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[580px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8]">ℹ️</span>
            <span>Hypervisor Telemetry & License Status</span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white text-lg cursor-pointer">&times;</button>
        </div>

        <div className="p-5 flex flex-col gap-3 text-xs">
          <div className="p-3 bg-[#0d2238] border border-[#143554] rounded flex items-center justify-between">
            <div>
              <div className="font-bold text-white text-xs">OpenWare Enterprise Hypervisor</div>
              <div className="text-[10px] text-[#799ab8]">v0.1.0-alpha · Linux 6.8 KVM VirtIO Tap</div>
            </div>
            <span className="px-2 py-0.5 rounded bg-[#2ecc71]/20 text-[#2ecc71] font-mono text-[10px] font-bold border border-[#2ecc71]/40">
              HEALTHY
            </span>
          </div>

          <div className="flex flex-col gap-2 font-mono text-[11px]">
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">Current User Status:</span>
              <span className="text-white font-bold">Ally (Enterprise Tier)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">License Expiration:</span>
              <span className="text-[#f1c40f]">Nov 14, 2026 👍</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">VirtIO Guest Agent:</span>
              <span className="text-[#2ecc71]">Active (Heartbeat 100ms)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">Suricata IDS Engine:</span>
              <span className="text-[#2ecc71]">Online (ET Pro Ruleset Active)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">MitM HTTPS Proxy:</span>
              <span className="text-[#00b4d8]">TLS Interception Active</span>
            </div>
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-end px-4">
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-xs font-semibold px-3.5 py-1 rounded cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

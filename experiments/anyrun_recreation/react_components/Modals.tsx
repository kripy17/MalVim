import React, { useState } from 'react';

// =====================================================================
// 1. EXPORT REPORT MODAL
// =====================================================================
export interface ExportReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  taskId?: string;
}

export const ExportReportModal: React.FC<ExportReportModalProps> = ({
  isOpen,
  onClose,
  sampleName = 'IronChain.exe',
  taskId = 'a8f9-42b1',
}) => {
  if (!isOpen) return null;

  const handleExport = (file: string) => {
    alert(`Initiating download for ${file}`);
  };

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[760px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">📑</span>
            <span>Export Analysis Report & Artifacts</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">
              Task #{taskId} · {sampleName}
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer"
          >
            &times;
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 p-5 max-h-[480px] overflow-y-auto">
          {/* Executive PDF */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#e74c3c]">📕</span> Executive Summary (PDF)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                High-level PDF summary including Threat Verdict (100/100 Malicious), executive timeline, ATT&CK mapping, and infected host impact.
              </div>
            </div>
            <button
              onClick={() => handleExport('Executive_Report_IronChain.pdf')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download PDF (2.4 MB)
            </button>
          </div>

          {/* Full JSON */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#f1c40f]">📄</span> Full Technical Report (JSON)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Machine-readable execution telemetry: all 16 process trees, 2,354 HTTP sessions, 63 registry keys, and memory string dumps.
              </div>
            </div>
            <button
              onClick={() => handleExport('Telemetry_IronChain.json')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download JSON (14.8 MB)
            </button>
          </div>

          {/* PCAP */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">🦈</span> Wireshark Network Capture (PCAP)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Full Layer 2–7 raw packet capture including decrypted C2 traffic, DNS requests, and Suricata alert tags.
              </div>
            </div>
            <button
              onClick={() => handleExport('Network_Capture_IronChain.pcap')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download PCAP (6.2 MB)
            </button>
          </div>

          {/* SSL Keys */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#2ecc71]">🔑</span> SSL/TLS Master Secrets (Keylog)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                NSS keylog file containing pre-master secrets for offline decryption of TLS traffic in Wireshark.
              </div>
            </div>
            <button
              onClick={() => handleExport('ssl_keys.log')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download Keys (12 KB)
            </button>
          </div>

          {/* STIX 2.1 */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#9b59b6]">🎯</span> MITRE ATT&CK® STIX 2.1 Bundle
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Standard OASIS STIX 2.1 threat intelligence package with attack patterns, indicators, and observables.
              </div>
            </div>
            <button
              onClick={() => handleExport('STIX21_IronChain.json')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download STIX (480 KB)
            </button>
          </div>

          {/* Memory Dump */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8]">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#e67e22]">💾</span> Injected Process Memory (.DMP)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Raw virtual memory dump of malicious process PID 7540 captured right before desktop encryption.
              </div>
            </div>
            <button
              onClick={() => handleExport('Memory_PID7540_IronChain.dmp')}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer"
            >
              ⬇ Download DMP (42 MB)
            </button>
          </div>

          {/* Full ZIP Master */}
          <div className="col-span-2 bg-[#132d4a] border border-[#1a568a] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">📦</span> Complete Forensic Archive (.ZIP)
              </div>
              <div className="text-[11px] text-[#799ab8]">
                Bundles all dropped payloads, PCAP, memory dumps, screenshots, and logs in an encrypted archive (Password: <code className="text-[#f1c40f] bg-black/40 px-1 rounded">infected</code>).
              </div>
            </div>
            <button
              onClick={() => handleExport('Forensic_Bundle_IronChain.zip')}
              className="bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-[11px] px-3 py-1.5 rounded cursor-pointer"
            >
              ⬇ Download Master ZIP (64 MB)
            </button>
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-5">
          <span className="text-[11px] text-[#799ab8]">Export generated via OpenWare v0.1 Enterprise Hypervisor Tap</span>
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-[11px] font-semibold px-3 py-1 rounded cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

// =====================================================================
// 2. MITRE ATT&CK MATRIX MODAL
// =====================================================================
export interface MitreMatrixModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const MitreMatrixModal: React.FC<MitreMatrixModalProps> = ({ isOpen, onClose }) => {
  const [selectedTech, setSelectedTech] = useState('T1059.001');

  if (!isOpen) return null;

  const tactics = [
    {
      name: 'Execution',
      count: 2,
      techniques: [
        { id: 'T1059.001', name: 'PowerShell', sev: 'danger' },
        { id: 'T1059.003', name: 'Windows Command Shell', sev: 'warning' },
      ],
    },
    {
      name: 'Persistence',
      count: 2,
      techniques: [
        { id: 'T1053.005', name: 'Scheduled Task', sev: 'warning' },
        { id: 'T1547.001', name: 'Registry Run Keys', sev: 'danger' },
      ],
    },
    {
      name: 'Privilege Escalation',
      count: 1,
      techniques: [{ id: 'T1548.002', name: 'Bypass UAC', sev: 'danger' }],
    },
    {
      name: 'Defense Evasion',
      count: 3,
      techniques: [
        { id: 'T1562.001', name: 'Disable Security Tools', sev: 'danger' },
        { id: 'T1070.004', name: 'File Deletion', sev: 'danger' },
        { id: 'T1112', name: 'Modify Registry', sev: 'warning' },
      ],
    },
    {
      name: 'Discovery',
      count: 2,
      techniques: [
        { id: 'T1082', name: 'System Info Discovery', sev: 'warning' },
        { id: 'T1012', name: 'Query Registry', sev: 'clean' },
      ],
    },
    {
      name: 'Command & Control',
      count: 1,
      techniques: [{ id: 'T1071.001', name: 'Web Protocols', sev: 'danger' }],
    },
    {
      name: 'Impact',
      count: 2,
      techniques: [
        { id: 'T1486', name: 'Data Encrypted for Impact', sev: 'danger' },
        { id: 'T1490', name: 'Inhibit System Recovery', sev: 'danger' },
      ],
    },
  ];

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[1400px] h-[840px] bg-[#081624] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#e74c3c] text-base">🎯</span>
            <span>MITRE ATT&CK® Enterprise Matrix — IronChain.exe</span>
            <span className="bg-[#e74c3c] text-white text-[10px] font-bold px-2 py-0.5 rounded ml-2">
              11 TECHNIQUES OBSERVED
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer"
          >
            &times;
          </button>
        </div>

        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Scrollable Tactics Columns */}
          <div className="flex-1 flex gap-2 p-3 bg-[#06111d] overflow-x-auto">
            {tactics.map((tac) => (
              <div
                key={tac.name}
                className="min-w-[165px] flex-1 bg-[#0a1b2d] border border-[#143554] rounded flex flex-col overflow-hidden"
              >
                <div className="bg-[#0f2842] p-2 border-b border-[#143554] text-[11px] font-bold text-[#cfddec] flex justify-between">
                  <span>{tac.name}</span>
                  <span className="text-[#e74c3c] font-mono">{tac.count}</span>
                </div>
                <div className="p-1.5 flex flex-col gap-1.5 overflow-y-auto flex-1">
                  {tac.techniques.map((tech) => (
                    <div
                      key={tech.id}
                      onClick={() => setSelectedTech(tech.id)}
                      className={`p-2 rounded bg-[#0d2238] border border-[#163e63] cursor-pointer text-[11px] transition-all ${
                        selectedTech === tech.id
                          ? 'border-[#00b4d8] shadow-[0_0_10px_rgba(0,180,216,0.3)] bg-[#143554]'
                          : 'hover:border-[#00b4d8]'
                      } ${
                        tech.sev === 'danger'
                          ? 'border-l-[3px] border-l-[#e74c3c]'
                          : tech.sev === 'warning'
                          ? 'border-l-[3px] border-l-[#f39c12]'
                          : 'border-l-[3px] border-l-[#557899] opacity-60'
                      }`}
                    >
                      <div className="font-mono text-[9.5px] text-[#799ab8]">{tech.id}</div>
                      <div className="font-semibold text-white leading-tight">{tech.name}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {/* Selected Technique Details Pane */}
          <div className="h-56 bg-[#091a2b] border-t border-[#143554] flex p-4 gap-6">
            <div className="flex-1">
              <div className="flex items-center gap-2.5 mb-2">
                <span className="font-mono text-sm font-bold text-[#00b4d8]">{selectedTech}</span>
                <span className="text-sm font-bold text-white">PowerShell Execution Interpreter</span>
                <span className="bg-[#e74c3c] text-white text-[10px] font-bold px-2 py-0.5 rounded">
                  MALICIOUS
                </span>
              </div>
              <p className="text-xs text-[#9bb7d4] leading-relaxed mb-3">
                Adversaries abuse PowerShell commands and scripts to execute payloads in memory, bypass execution policies, and disable host defenses.
              </p>
              <div className="text-[11px] font-bold text-[#cfddec] mb-1">OBSERVED ARTIFACT IN TASK:</div>
              <code className="block bg-[#06111d] border border-[#143554] rounded p-2 font-mono text-[11px] text-[#00b4d8]">
                PID 7248: powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIASQByAG8AbgBDAGgAYQBpAG4AIgA= -ExecutionPolicy Bypass
              </code>
            </div>

            <div className="w-64 bg-[#071524] border border-[#143554] rounded p-3 flex flex-col justify-between">
              <div>
                <div className="text-[11px] font-bold text-[#799ab8] mb-2">TECHNIQUE METRICS</div>
                <div className="text-xs text-[#cfddec] mb-1">
                  Confidence: <span className="text-[#2ecc71] font-bold">100% (High)</span>
                </div>
                <div className="text-xs text-[#cfddec] mb-1">
                  Executing PID: <span className="font-mono text-[#00b4d8]">7248</span>
                </div>
                <div className="text-xs text-[#cfddec]">
                  Events Triggered: <span className="font-bold text-white">4 API calls</span>
                </div>
              </div>
              <button
                onClick={() => alert(`Copied technique ${selectedTech}`)}
                className="w-full bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-xs font-semibold py-1 rounded cursor-pointer"
              >
                📋 Copy Technique IOC
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

// =====================================================================
// 3. THREAT INDICATORS (IOC) MODAL
// =====================================================================
export interface IocModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const IocModal: React.FC<IocModalProps> = ({ isOpen, onClose }) => {
  if (!isOpen) return null;

  const iocs = [
    {
      type: 'SHA256',
      val: '7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920',
      rep: 'Malicious (100)',
      proc: 'IronChain.exe (PID 7540)',
    },
    {
      type: 'MD5',
      val: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      rep: 'Malicious (100)',
      proc: 'IronChain.exe (PID 7540)',
    },
    {
      type: 'IPv4',
      val: '103.224.182.251 (Port 80/8080)',
      rep: 'C2 Server',
      proc: 'IronChain.exe (PID 7540)',
    },
    {
      type: 'DOMAIN',
      val: 'preponacrea.com',
      rep: 'Suspicious',
      proc: 'powershell.exe (PID 7248)',
    },
    {
      type: 'REGISTRY',
      val: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\IronChain',
      rep: 'Persistence',
      proc: 'IronChain.exe (PID 7540)',
    },
    {
      type: 'MUTEX',
      val: 'Global\\IronChain_SingleInstance_Mutex_9921',
      rep: 'Suspicious',
      proc: 'IronChain.exe (PID 5260)',
    },
  ];

  return (
    <div
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-[4px] flex items-center justify-center z-[1000]"
      onClick={onClose}
    >
      <div
        className="w-[1040px] h-[680px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">🔍</span>
            <span>Threat Indicators of Compromise (IOCs)</span>
            <span className="bg-[#143554] text-[#00b4d8] text-[10px] font-bold px-2 py-0.5 rounded ml-2">
              33 DETECTED
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer"
          >
            &times;
          </button>
        </div>

        {/* Filter Strip */}
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4">
          <div className="flex gap-2">
            <button className="bg-[#00b4d8] text-black font-bold text-xs px-2.5 py-1 rounded">
              All (33)
            </button>
            <button className="bg-[#143554] text-slate-300 text-xs px-2.5 py-1 rounded">
              Hashes (6)
            </button>
            <button className="bg-[#143554] text-slate-300 text-xs px-2.5 py-1 rounded">
              Network (12)
            </button>
            <button className="bg-[#143554] text-slate-300 text-xs px-2.5 py-1 rounded">
              Registry (8)
            </button>
          </div>
          <button
            onClick={() => alert('All 33 IOC indicators copied as CSV')}
            className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-xs font-semibold px-3 py-1 rounded cursor-pointer"
          >
            📋 Copy All (CSV)
          </button>
        </div>

        {/* IOC Table */}
        <div className="flex-1 overflow-y-auto">
          <table className="w-full text-xs text-[#cfddec]">
            <thead>
              <tr className="bg-[#071524] border-b border-[#143554] text-[#799ab8] text-[11px]">
                <th className="text-left p-3">TYPE</th>
                <th className="text-left p-3">INDICATOR VALUE</th>
                <th className="text-left p-3">REPUTATION</th>
                <th className="text-left p-3">SOURCE PROCESS</th>
                <th className="text-left p-3">ACTION</th>
              </tr>
            </thead>
            <tbody>
              {iocs.map((row, idx) => (
                <tr key={idx} className="border-b border-[#143554]/40 hover:bg-[#00b4d8]/5">
                  <td className="p-3 font-mono font-bold text-[#00b4d8]">{row.type}</td>
                  <td className="p-3 font-mono text-white select-all">{row.val}</td>
                  <td className="p-3 font-bold text-[#e74c3c]">{row.rep}</td>
                  <td className="p-3 text-slate-300">{row.proc}</td>
                  <td className="p-3">
                    <button
                      onClick={() => alert(`Copied: ${row.val}`)}
                      className="bg-[#143554] hover:bg-[#1b4975] text-white text-[11px] px-2 py-0.5 rounded cursor-pointer"
                    >
                      Copy
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4">
          <span className="text-[11px] text-[#799ab8]">Total 33 IOC indicators mapped to MITRE ATT&CK Matrix</span>
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-xs font-semibold px-3 py-1 rounded cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

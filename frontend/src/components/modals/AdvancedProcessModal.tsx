import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';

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
  exe = 'sample.bin',
  score = '100',
  verdict = 'Malicious',
}) => {
  const [activeTab, setActiveTab] = useState('events');

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="adv-proc-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[1180px] h-[720px] max-h-[92vh] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8]">🔍</span>
            <span id="adv-proc-modal-title">Process Detailed View</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">PID: {pid} · {exe}</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        <div className="flex-1 grid grid-cols-[180px_340px_1fr] overflow-hidden min-h-0">
          {/* Sub-rail */}
          <div className="bg-[#06121f] border-r border-[#143554] p-3 flex flex-col gap-1 text-xs overflow-y-auto">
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
              <div className="w-14 h-14 rounded-full border-4 border-[#e74c3c] flex flex-col items-center justify-center font-bold text-white shadow-[0_0_12px_rgba(231,76,60,0.5)] shrink-0">
                <span className="text-sm leading-none">{score}</span>
                <span className="text-[8px] text-[#799ab8] uppercase">/100</span>
              </div>
              <div>
                <div className="text-base font-bold text-white flex items-center gap-2">
                  <span>⚙️</span> {exe}
                </div>
                <div className="text-[#e74c3c] font-bold text-[11px] uppercase tracking-wide">{verdict}</div>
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
                <div className="bg-[#06121f] p-2 rounded border border-[#143554] font-mono text-[10.5px] text-[#00b4d8] break-all select-all">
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
            <div className="h-10 bg-[#071524] border-b border-[#143554] px-4 flex items-center justify-between flex-shrink-0">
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
                { time: '00:18.4', type: 'FILE_DROP', text: 'Created payload staging artifact in temporary directory', sev: 'red' },
                { time: '00:24.1', type: 'REGISTRY_SET', text: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run autorun key written for persistence', sev: 'red' },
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
                  <div className="text-white text-[11px] leading-snug font-sans">{ev.text}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};

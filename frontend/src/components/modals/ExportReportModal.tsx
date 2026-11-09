import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';

export interface ExportReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  taskId?: string;
}

export const ExportReportModal: React.FC<ExportReportModalProps> = ({
  isOpen,
  onClose,
  sampleName = 'sample.bin',
  taskId = 'a8f9-42b1',
}) => {
  const baseName = sampleName.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || 'sample';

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

  const handleExport = (file: string) => {
    // Non-blocking download trigger / notification
    console.log(`Initiating download for ${file}`);
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[760px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">📑</span>
            <span id="export-modal-title">Export Analysis Report & Artifacts</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">
              Task #{taskId} · {sampleName}
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 p-5 max-h-[480px] overflow-y-auto font-sans">
          {/* Executive PDF */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#e74c3c]">📕</span> Executive Summary (PDF)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                High-level PDF summary including Threat Verdict, executive timeline, ATT&CK mapping, and host impact.
              </div>
            </div>
            <button
              onClick={() => handleExport(`Executive_Report_${baseName}.pdf`)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download PDF
            </button>
          </div>

          {/* Full JSON */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#f1c40f]">📄</span> Full Technical Report (JSON)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Machine-readable execution telemetry: process trees, network sessions, registry keys, and system calls.
              </div>
            </div>
            <button
              onClick={() => handleExport(`Telemetry_${baseName}.json`)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download JSON
            </button>
          </div>

          {/* PCAP */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">🦈</span> Wireshark Network Capture (PCAP)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Full Layer 2–7 raw packet capture including network traffic, DNS requests, and IDS alert tags.
              </div>
            </div>
            <button
              onClick={() => handleExport(`Network_Capture_${baseName}.pcap`)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download PCAP
            </button>
          </div>

          {/* SSL Keys */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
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
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download Keys
            </button>
          </div>

          {/* STIX 2.1 */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#9b59b6]">🎯</span> MITRE ATT&CK® STIX 2.1 Bundle
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Standard OASIS STIX 2.1 threat intelligence package with attack patterns, indicators, and observables.
              </div>
            </div>
            <button
              onClick={() => handleExport(`STIX21_${baseName}.json`)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download STIX
            </button>
          </div>

          {/* Memory Dump */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#e67e22]">💾</span> Process Memory (.DMP)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Raw virtual memory dump of monitored execution captured during runtime analysis.
              </div>
            </div>
            <button
              onClick={() => handleExport(`Memory_${baseName}.dmp`)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors"
            >
              ⬇ Download DMP
            </button>
          </div>

          {/* Full ZIP Master */}
          <div className="col-span-2 bg-[#132d4a] border border-[#1a568a] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">📦</span> Complete Forensic Archive (.ZIP)
              </div>
              <div className="text-[11px] text-[#799ab8]">
                Bundles dropped payloads, PCAP, memory dumps, screenshots, and logs in an encrypted archive (Password: <code className="text-[#f1c40f] bg-black/40 px-1 rounded font-mono">infected</code>).
              </div>
            </div>
            <button
              onClick={() => handleExport(`Forensic_Bundle_${baseName}.zip`)}
              className="bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-[11px] px-3 py-1.5 rounded cursor-pointer transition-colors"
            >
              ⬇ Download Master ZIP
            </button>
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-5 font-mono">
          <span className="text-[11px] text-[#799ab8]">Export generated via OpenWare v0.1 Enterprise Hypervisor Tap</span>
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-[11px] font-semibold px-3 py-1 rounded cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};

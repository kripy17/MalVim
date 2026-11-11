import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface ExportReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  taskId?: string;
  sessionId?: string;
}

export const ExportReportModal: React.FC<ExportReportModalProps> = ({
  isOpen,
  onClose,
  sampleName,
  taskId,
  sessionId,
}) => {
  const { session } = useTelemetryContext();
  const querySession = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('session') : null;
  const activeSessionId = sessionId || (session?.id && session.id !== 'standby' ? session.id : null) || taskId || querySession || 'standby';
  const activeSampleName = sampleName || session?.sample?.name || 'sample.bin';
  const baseName = activeSampleName.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || 'sample';

  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [toastIsError, setToastIsError] = useState(false);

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

  const triggerDownload = (url: string, filename?: string) => {
    const link = document.createElement('a');
    link.href = url;
    if (filename) link.download = filename;
    link.target = '_blank';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleExport = (key: string, label: string, action: () => void | Promise<void>) => {
    setExportingKey(key);
    setToastIsError(false);
    setToastMsg(`Preparing ${label}...`);
    Promise.resolve()
      .then(() => action())
      .then(() => {
        setTimeout(() => {
          setExportingKey(null);
          setToastIsError(false);
          setToastMsg(`✓ ${label} exported successfully`);
          setTimeout(() => setToastMsg(null), 3500);
        }, 450);
      })
      .catch((err) => {
        console.warn(`Export error for ${label}:`, err);
        setExportingKey(null);
        setToastIsError(true);
        setToastMsg(`✗ Failed to export ${label}${err?.message ? `: ${err.message}` : ''}`);
        setTimeout(() => setToastMsg(null), 4500);
      });
  };

  const downloadPdfDossier = async () => {
    const pdfUrl = `/api/v1/sessions/${activeSessionId}/report.pdf`;
    const resp = await fetch(pdfUrl);
    if (resp.ok) {
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      triggerDownload(blobUrl, `OpenWare_Dossier_${activeSessionId}.pdf`);
      setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
      return;
    }

    const htmlUrl = `/api/v1/sessions/${activeSessionId}/report.html`;
    const htmlResp = await fetch(htmlUrl);
    if (!htmlResp.ok) {
      throw new Error(`HTTP ${resp.status} (fallback HTTP ${htmlResp.status})`);
    }
    const htmlText = await htmlResp.text();
    const printWin = window.open('', '_blank');
    if (!printWin) {
      throw new Error('Popup blocked when opening printable HTML fallback');
    }
    printWin.document.open();
    printWin.document.write(htmlText);
    printWin.document.close();
    printWin.focus();
    setTimeout(() => printWin.print(), 250);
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
        className="relative w-full max-w-[760px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">📑</span>
            <span id="export-modal-title">Export Analysis Report & Artifacts</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">
              Task #{activeSessionId} · {activeSampleName}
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
              disabled={exportingKey !== null}
              onClick={() => handleExport('pdf', 'Executive PDF Dossier', downloadPdfDossier)}
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'pdf' ? '⏳ Preparing...' : '⬇ Download PDF Dossier'}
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
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('json', 'Technical JSON Report', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/report.json`, `OpenWare_Report_${baseName}.json`);
                })
              }
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'json' ? '⏳ Downloading...' : '⬇ Download JSON'}
            </button>
          </div>

          {/* HTML Dossier */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">🌐</span> Standalone HTML Dossier
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Self-contained, air-gapped HTML forensic report suitable for offline sharing and browser inspection.
              </div>
            </div>
            <button
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('html', 'HTML Dossier', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/report.html?download=true`, `OpenWare_Dossier_${baseName}.html`);
                })
              }
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'html' ? '⏳ Downloading...' : '⬇ Download HTML'}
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
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('pcap', 'Wireshark PCAP', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/capture.pcap`, `Network_Capture_${baseName}.pcap`);
                })
              }
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'pcap' ? '⏳ Downloading...' : '⬇ Download PCAP'}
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
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('stix', 'STIX 2.1 Bundle', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/iocs/export?format=stix2`, `STIX21_${baseName}.json`);
                })
              }
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'stix' ? '⏳ Downloading...' : '⬇ Download STIX'}
            </button>
          </div>

          {/* IOCs CSV */}
          <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#2ecc71]">📋</span> IOC Threat Indicators (CSV)
              </div>
              <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                Extracted network sinks, dropped SHA-256 hashes, DNS domains, and IP endpoints in CSV format.
              </div>
            </div>
            <button
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('csv', 'IOC Indicators CSV', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/iocs/export?format=csv`, `IOCs_${baseName}.csv`);
                })
              }
              className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
            >
              {exportingKey === 'csv' ? '⏳ Downloading...' : '⬇ Download CSV'}
            </button>
          </div>

          {/* Full Master Archive */}
          <div className="col-span-2 bg-[#132d4a] border border-[#1a568a] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                <span className="text-[#00b4d8]">📦</span> Defanged Sample & Forensic Package (.malware)
              </div>
              <div className="text-[11px] text-[#799ab8]">
                Safely downloads the executed target binary with execution bits stripped and defanged with <code className="text-[#f1c40f] bg-black/40 px-1 rounded font-mono">.malware</code> extension.
              </div>
            </div>
            <button
              disabled={exportingKey !== null}
              onClick={() =>
                handleExport('zip', 'Sample & Artifact Package', () => {
                  triggerDownload(`/api/v1/sessions/${activeSessionId}/sample`, `${baseName}.malware`);
                })
              }
              className="bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-[11px] px-3 py-1.5 rounded cursor-pointer transition-colors disabled:opacity-50 flex-shrink-0 ml-4"
            >
              {exportingKey === 'zip' ? '⏳ Packaging...' : '⬇ Download Sample'}
            </button>
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-5 font-mono gap-3">
          {toastMsg ? (
            <div
              className={`text-xs font-bold px-2.5 py-1 rounded flex items-center gap-2 ${
                toastIsError
                  ? 'bg-[#e74c3c]/20 border border-[#e74c3c]/60 text-[#ff8b80]'
                  : 'bg-[#00b4d8]/20 border border-[#00b4d8]/60 text-[#00b4d8]'
              }`}
            >
              <span
                className={`inline-block w-2 h-2 rounded-full ${
                  toastIsError ? 'bg-[#e74c3c]' : 'bg-[#00b4d8]'
                }`}
              />
              <span>{toastMsg}</span>
            </div>
          ) : (
            <span className="text-[11px] text-[#799ab8]">
              Export generated via OpenWare v0.1 Enterprise Hypervisor Tap
            </span>
          )}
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

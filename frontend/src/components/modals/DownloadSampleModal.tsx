import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface DownloadSampleModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  sha256?: string;
  sessionId?: string;
  taskId?: string;
}

export const DownloadSampleModal: React.FC<DownloadSampleModalProps> = ({
  isOpen,
  onClose,
  sampleName,
  sha256,
  sessionId,
  taskId,
}) => {
  const { session } = useTelemetryContext();
  const querySession = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('session') : null;
  const activeSessionId = sessionId || (session?.id && session.id !== 'standby' ? session.id : null) || taskId || querySession || 'standby';
  const activeSampleName = sampleName || session?.sample?.name || 'sample.bin';
  const activeSha256 = sha256 || session?.sample?.sha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  const [confirmed, setConfirmed] = useState(false);
  const [copyStatus, setCopyStatus] = useState<string | null>(null);
  const [isDownloading, setIsDownloading] = useState(false);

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

  const handleCopyPassword = () => {
    navigator.clipboard?.writeText('infected');
    setCopyStatus('Copied: infected');
    setTimeout(() => setCopyStatus(null), 2000);
  };

  const handleInitiateDownload = () => {
    if (!confirmed || isDownloading) return;
    setIsDownloading(true);

    try {
      const link = document.createElement('a');
      link.href = `/api/v1/sessions/${activeSessionId}/sample`;
      link.download = `${activeSampleName}.malware`;
      link.target = '_blank';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);

      setTimeout(() => {
        setIsDownloading(false);
        onClose();
      }, 750);
    } catch {
      setIsDownloading(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="download-sample-modal-title"
      className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[560px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 flex flex-col overflow-hidden font-mono text-slate-200 animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071322] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-400">
              <span className="text-base">⚠️</span>
            </div>
            <span id="download-sample-modal-title">Download Malware Sample</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">
              #{activeSessionId}
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1.5 py-0.5 rounded hover:bg-slate-800 transition-colors"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        <div className="p-5 flex flex-col gap-4 text-xs font-sans">
          <div className="p-3 bg-[#e74c3c]/15 border border-[#e74c3c]/40 rounded text-[#e74c3c] text-xs leading-relaxed font-semibold">
            WARNING: This download contains active, live malicious software. Only execute within an isolated sandbox or analysis environment.
          </div>

          <div className="flex flex-col gap-2">
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">File Name</span>
              <div className="font-mono text-white text-xs mt-0.5">{activeSampleName}</div>
            </div>
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">SHA-256</span>
              <div className="font-mono text-slate-300 text-[10.5px] break-all select-all mt-0.5">{activeSha256}</div>
            </div>
            <div>
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">Archive Encryption Password</span>
              <div className="flex items-center gap-2 mt-1">
                <code className="bg-[#06121f] px-2.5 py-1 rounded border border-[#143554] text-[#f1c40f] font-mono text-xs font-bold">
                  infected
                </code>
                <button
                  onClick={handleCopyPassword}
                  className="bg-[#143554] hover:bg-[#1b4975] text-slate-300 text-[11px] px-2 py-1 rounded cursor-pointer transition-colors font-mono"
                >
                  {copyStatus ? copyStatus : 'Copy'}
                </button>
              </div>
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-300 cursor-pointer pt-2 border-t border-[#143554]/60">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="accent-[#00b4d8] w-4 h-4 cursor-pointer"
            />
            <span>I understand the risks of handling active malware</span>
          </label>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4 flex-shrink-0 font-mono">
          <button
            onClick={onClose}
            className="text-[#799ab8] hover:text-white text-xs cursor-pointer transition-colors"
          >
            Cancel
          </button>
          <button
            disabled={!confirmed || isDownloading}
            onClick={handleInitiateDownload}
            className={`font-semibold text-xs px-3.5 py-1.5 rounded transition-colors ${
              confirmed && !isDownloading
                ? 'bg-[#e74c3c] hover:bg-[#c0392b] text-white cursor-pointer'
                : 'bg-slate-700 text-slate-400 cursor-not-allowed opacity-50'
            }`}
          >
            {isDownloading ? '⏳ Downloading...' : '⬇ Download Encrypted ZIP'}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};

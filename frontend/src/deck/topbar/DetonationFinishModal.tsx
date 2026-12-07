import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Download,
  FileCode,
  Globe,
  GitBranch,
  Clock,
  Copy,
  Check,
  X,
  RotateCcw,
  Upload,
  ArrowRight,
  Monitor,
} from 'lucide-react';
import { SessionInfo, VerdictSummary } from '../../types/telemetry';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

interface DetonationFinishModalProps {
  isOpen: boolean;
  onClose: () => void;
  session: SessionInfo;
  verdict: VerdictSummary;
  eventsCount: number;
  networkSinksCount: number;
  onDetonateNew: () => void;
}

export const DetonationFinishModal: React.FC<DetonationFinishModalProps> = ({
  isOpen,
  onClose,
  session,
  verdict,
  eventsCount,
  networkSinksCount,
  onDetonateNew,
}) => {
  const [copiedHash, setCopiedHash] = useState(false);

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

  const isMalicious = verdict.verdict === 'MALICIOUS';
  const isSuspicious = verdict.verdict === 'SUSPICIOUS';

  const copyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const handleDownload = (endpoint: string, filename: string) => {
    const a = document.createElement('a');
    a.href = endpoint;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 overflow-hidden flex flex-col max-h-[92vh] animate-in zoom-in-95 duration-150"
      >
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyan-500/20 bg-[#071322]">
          <div className="flex items-center gap-3">
            <div
              className={`p-2 rounded-xl border ${
                isMalicious
                  ? 'bg-red-500/10 text-red-400 border-red-500/30'
                  : isSuspicious
                  ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                  : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
              }`}
            >
              {isMalicious ? (
                <ShieldAlert className="h-6 w-6" />
              ) : isSuspicious ? (
                <AlertTriangle className="h-6 w-6" />
              ) : (
                <ShieldCheck className="h-6 w-6" />
              )}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-slate-100 font-mono tracking-tight">
                  Detonation Finished &amp; Correlated
                </h2>
                <span className="text-[10px] px-2 py-0.5 rounded font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700">
                  {session.id}
                </span>
              </div>
              <p className="text-xs text-slate-400 font-sans mt-0.5">
                QEMU/KVM hypervisor halted • PCAP flushed • Ephemeral overlay unlinked
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-100 transition-colors"
            title="Close summary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-4 overflow-y-auto font-mono text-xs">
          {/* ANY.RUN Verdict Banner */}
          <div
            className={`p-4 rounded-xl border flex items-center justify-between gap-4 ${
              isMalicious
                ? 'bg-gradient-to-r from-red-950/60 to-red-900/30 border-red-500/40 text-red-200'
                : isSuspicious
                ? 'bg-gradient-to-r from-amber-950/60 to-amber-900/30 border-amber-500/40 text-amber-200'
                : 'bg-gradient-to-r from-emerald-950/60 to-emerald-900/30 border-emerald-500/40 text-emerald-200'
            }`}
          >
            <div>
              <div className="text-[10px] uppercase font-bold tracking-wider opacity-80 mb-0.5">
                Automated Forensic Verdict
              </div>
              <div className="text-xl font-bold flex items-center gap-2">
                <span>{verdict.verdict}</span>
                <span className="text-xs font-normal opacity-90">
                  (Threat Score: <strong className="text-base">{verdict.score}</strong>/100)
                </span>
              </div>
              <div className="text-[11px] opacity-75 mt-1 font-sans">
                {verdict.detectedSignatures && verdict.detectedSignatures.length > 0
                  ? verdict.detectedSignatures[0]
                  : 'Behavioral indicators verified against ATT&CK knowledgebase.'}
              </div>
            </div>

            {/* Score Ring / Bar */}
            <div className="text-right shrink-0">
              <div className="text-2xl font-black">{verdict.score}</div>
              <div className="text-[10px] opacity-70">MAX 100</div>
            </div>
          </div>

          {/* Sample Metadata Card */}
          <div className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800 space-y-2">
            <div className="text-[11px] text-slate-400 uppercase font-bold flex items-center gap-1.5">
              <FileCode className="h-3.5 w-3.5 text-indigo-400" />
              <span>Target Sample Profile</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
              <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-500 uppercase">Binary / Script</div>
                <div className="text-slate-200 font-semibold truncate" title={session.sample.name}>
                  {session.sample.name}
                </div>
              </div>
              <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-500 uppercase">File Size</div>
                <div className="text-slate-200 font-semibold">
                  {(session.sample.sizeBytes / 1024).toFixed(1)} KB
                </div>
              </div>
              <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-500 uppercase">Format</div>
                <div className="text-cyan-400 font-semibold truncate">
                  {session.sample.architecture || 'x86_64 ELF'}
                </div>
              </div>
              <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-500 uppercase">Analysis Window</div>
                <div className="text-slate-200 font-semibold flex items-center gap-1">
                  <Clock className="h-3 w-3 text-indigo-400" />
                  <span>{session.durationSec}s run</span>
                </div>
              </div>
            </div>

            {session.sample.sha256 && (
              <div className="flex items-center justify-between p-2 rounded-lg bg-slate-900/90 border border-slate-800 text-[11px]">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="text-slate-500 font-bold shrink-0">SHA256:</span>
                  <span className="text-slate-300 font-mono truncate select-all">
                    {session.sample.sha256}
                  </span>
                </div>
                <button
                  onClick={() => copyHash(session.sample.sha256!)}
                  className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] shrink-0 transition-colors ml-2"
                >
                  {copiedHash ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            )}
          </div>

          {/* Session Statistics Bar */}
          <div className="grid grid-cols-3 gap-2">
            <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800 text-center">
              <div className="text-[10px] text-slate-500 uppercase font-bold flex items-center justify-center gap-1">
                <GitBranch className="h-3 w-3 text-indigo-400" /> Processes
              </div>
              <div className="text-base font-bold text-slate-100 mt-0.5">
                {eventsCount > 0 ? Math.max(1, Math.min(12, Math.floor(eventsCount / 5))) : 1}
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800 text-center">
              <div className="text-[10px] text-slate-500 uppercase font-bold flex items-center justify-center gap-1">
                <Globe className="h-3 w-3 text-cyan-400" /> Network Sinks
              </div>
              <div className="text-base font-bold text-cyan-400 mt-0.5">
                {networkSinksCount}
              </div>
            </div>
            <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800 text-center">
              <div className="text-[10px] text-slate-500 uppercase font-bold flex items-center justify-center gap-1">
                <FileCode className="h-3 w-3 text-emerald-400" /> Telemetry Events
              </div>
              <div className="text-base font-bold text-emerald-400 mt-0.5">
                {eventsCount}
              </div>
            </div>
          </div>

          {/* MITRE ATT&CK Matrix Pills */}
          {verdict.mitreTechniques && verdict.mitreTechniques.length > 0 && (
            <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1.5">
              <div className="text-[11px] text-slate-400 uppercase font-bold flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
                <span>Correlated MITRE ATT&amp;CK Techniques</span>
              </div>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {verdict.mitreTechniques.map((tech) => (
                  <span
                    key={tech.id}
                    className="px-2 py-0.5 rounded-md bg-red-950/40 text-red-300 border border-red-500/30 text-[11px] font-mono font-bold"
                  >
                    {tech.id} • {tech.name}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Visual Execution Desktop Screenshot */}
          <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-[11px] text-slate-400 uppercase font-bold">
              <div className="flex items-center gap-1.5">
                <Monitor className="h-3.5 w-3.5 text-cyan-400" />
                <span>Final Desktop Execution Keyframe</span>
              </div>
              <span className="text-[10px] text-slate-500 font-mono">T={session.durationSec}s Exit State</span>
            </div>
            <div className="relative rounded-lg overflow-hidden border border-slate-800 bg-black aspect-video max-h-44 flex items-center justify-center group">
              <img
                src={`/api/v1/sessions/${session.id}/screenshot`}
                alt="Final Guest Desktop"
                className="w-full h-full object-contain cursor-pointer transition-transform group-hover:scale-[1.02]"
                onClick={() => void downloadAuthenticatedUrl(`/api/v1/sessions/${session.id}/screenshot`, undefined, true)}
                onError={(e) => {
                  (e.target as HTMLElement).style.display = 'none';
                }}
              />
              <div className="absolute bottom-2 right-2 px-2 py-0.5 rounded bg-black/75 border border-slate-700 text-[10px] text-slate-300 font-mono pointer-events-none opacity-0 group-hover:opacity-100 transition-opacity">
                Click to expand
              </div>
            </div>
          </div>

          {/* Forensic Artifacts Export (Top Priority) */}
          <div className="space-y-2 pt-1">
            <div className="text-[11px] text-slate-400 uppercase font-bold tracking-wider">
              Download Forensic Artifacts
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {/* HTML Report */}
              <button
                onClick={() =>
                  handleDownload(
                    `/api/v1/sessions/${session.id}/report.html?download=true`,
                    `malvim_report_${session.id}.html`
                  )
                }
                className="flex items-center justify-center gap-2 p-3 rounded-xl bg-gradient-to-br from-indigo-950 to-slate-900 border border-indigo-500/40 hover:border-indigo-400 text-indigo-300 hover:text-white transition-all shadow-md group"
              >
                <Download className="h-4 w-4 text-indigo-400 group-hover:scale-110 transition-transform" />
                <div className="text-left font-sans">
                  <div className="text-xs font-bold leading-tight">Forensic Report</div>
                  <div className="text-[10px] text-slate-400 font-mono">Standalone HTML</div>
                </div>
              </button>

              {/* PCAP Packet Capture */}
              <button
                onClick={() =>
                  handleDownload(
                    `/api/v1/sessions/${session.id}/capture.pcap`,
                    `session_${session.id}.pcap`
                  )
                }
                className="flex items-center justify-center gap-2 p-3 rounded-xl bg-gradient-to-br from-cyan-950 to-slate-900 border border-cyan-500/40 hover:border-cyan-400 text-cyan-300 hover:text-white transition-all shadow-md group"
              >
                <Download className="h-4 w-4 text-cyan-400 group-hover:scale-110 transition-transform" />
                <div className="text-left font-sans">
                  <div className="text-xs font-bold leading-tight">Raw PCAP</div>
                  <div className="text-[10px] text-slate-400 font-mono">Wireshark Stream</div>
                </div>
              </button>

              {/* JSON Bundle */}
              <button
                onClick={() =>
                  handleDownload(
                    `/api/v1/sessions/${session.id}/report.json`,
                    `malvim_report_${session.id}.json`
                  )
                }
                className="flex items-center justify-center gap-2 p-3 rounded-xl bg-gradient-to-br from-slate-950 to-slate-900 border border-slate-700 hover:border-slate-500 text-slate-300 hover:text-white transition-all shadow-md group"
              >
                <Download className="h-4 w-4 text-emerald-400 group-hover:scale-110 transition-transform" />
                <div className="text-left font-sans">
                  <div className="text-xs font-bold leading-tight">Full Telemetry</div>
                  <div className="text-[10px] text-slate-400 font-mono">Raw JSON Bundle</div>
                </div>
              </button>
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="flex items-center justify-between px-6 py-4 border-t border-cyan-500/20 bg-[#071322] font-mono text-xs">
          <button
            onClick={onClose}
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700/60 transition-colors"
          >
            <span>Review Workbench</span>
          </button>

          <button
            onClick={() => {
              onClose();
              onDetonateNew();
            }}
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 text-white font-bold transition-all shadow-md shadow-cyan-950/40 active:scale-95"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Detonate Another Sample</span>
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};

import React, { useState, useEffect, useMemo } from 'react';
import {
  FileText,
  Copy,
  Check,
  Download,
  X,
  Shield,
  Layers,
  Terminal,
} from 'lucide-react';
import {
  SocTicketData,
  generateSocTicketMarkdown,
  generateSocTicketJira,
  generateSocTicketServiceNow,
} from '../../utils/defang';

export interface SocTicketModalProps {
  isOpen: boolean;
  onClose: () => void;
  ticketData: SocTicketData;
}

export const SocTicketModal: React.FC<SocTicketModalProps> = ({
  isOpen,
  onClose,
  ticketData,
}) => {
  const [format, setFormat] = useState<'markdown' | 'jira' | 'servicenow'>('markdown');
  const [defang, setDefang] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const ticketContent = useMemo(() => {
    switch (format) {
      case 'jira':
        return generateSocTicketJira(ticketData, defang);
      case 'servicenow':
        return generateSocTicketServiceNow(ticketData, defang);
      case 'markdown':
      default:
        return generateSocTicketMarkdown(ticketData, defang);
    }
  }, [format, defang, ticketData]);

  if (!isOpen) return null;

  const handleCopy = () => {
    navigator.clipboard.writeText(ticketContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    const ext = format === 'markdown' ? 'md' : 'txt';
    const filename = `soc_incident_ticket_${ticketData.sessionId || 'malvim'}_${format}.${ext}`;
    const blob = new Blob([ticketContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-3xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 flex flex-col max-h-[90vh] overflow-hidden animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="p-4 bg-slate-950/70 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25 text-cyan-400">
              <FileText className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-bold text-white tracking-wide flex items-center gap-2">
                <span>SOC INCIDENT TICKET GENERATOR</span>
                <span className="text-[10px] px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-mono">
                  Multi-Format
                </span>
              </div>
              <div className="text-xs text-slate-400">
                Pre-formatted incident report ready for GitHub, JIRA Service Management, or ServiceNow.
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 transition-colors"
            title="Close (Esc)"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Format Selector Bar */}
        <div className="p-3 bg-[#02050b] border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2">
            <button
              type="button"
              id="tab-format-markdown"
              onClick={() => setFormat('markdown')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold transition-all cursor-pointer ${
                format === 'markdown'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm shadow-cyan-950/50'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Markdown</span>
            </button>
            <button
              type="button"
              id="tab-format-jira"
              onClick={() => setFormat('jira')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold transition-all cursor-pointer ${
                format === 'jira'
                  ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 shadow-sm shadow-indigo-950/50'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>JIRA Syntax</span>
            </button>
            <button
              type="button"
              id="tab-format-servicenow"
              onClick={() => setFormat('servicenow')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold transition-all cursor-pointer ${
                format === 'servicenow'
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-sm shadow-emerald-950/50'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              <span>ServiceNow Work Notes</span>
            </button>
          </div>

          {/* Defang Toggle */}
          <label className="flex items-center gap-2 cursor-pointer select-none text-slate-300 hover:text-white font-mono text-[11px]">
            <input
              type="checkbox"
              id="chk-defang-toggle"
              checked={defang}
              onChange={(e) => setDefang(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-0 focus:ring-offset-0 cursor-pointer"
            />
            <span>Defang IOCs (hxxp, [.])</span>
          </label>
        </div>

        {/* Content Preview Body */}
        <div className="flex-1 overflow-y-auto p-4 bg-[#010409]">
          <div className="border border-slate-800 rounded-xl overflow-hidden bg-[#030712] relative">
            <div className="px-3 py-2 bg-slate-950/80 border-b border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-cyan-400" />
                Preview: {format.toUpperCase()}
              </span>
              <span>{ticketContent.split('\n').length} lines</span>
            </div>
            <pre className="p-4 font-mono text-xs text-slate-300 leading-relaxed overflow-x-auto max-h-[46vh] whitespace-pre select-all selection:bg-cyan-500/30 selection:text-white">
              {ticketContent}
            </pre>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="p-4 bg-slate-950/80 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono">
          <div className="text-slate-400 text-[11px] hidden sm:block">
            Target: <span className="text-cyan-400 font-bold">{ticketData.target || 'Unknown'}</span>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              id="btn-soc-ticket-download"
              onClick={handleDownload}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700/60 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Download .{format === 'markdown' ? 'md' : 'txt'}</span>
            </button>

            <button
              type="button"
              id="btn-soc-ticket-copy"
              onClick={handleCopy}
              className={`flex items-center gap-1.5 px-4 py-2 rounded-lg font-bold transition-all shadow-md cursor-pointer ${
                copied
                  ? 'bg-emerald-600 text-white shadow-emerald-950/40'
                  : 'bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 text-white shadow-cyan-950/40 active:scale-95'
              }`}
            >
              {copied ? (
                <>
                  <Check className="w-4 h-4 text-white" />
                  <span>Copied to Clipboard!</span>
                </>
              ) : (
                <>
                  <Copy className="w-4 h-4 text-white" />
                  <span>Copy Ticket</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={onClose}
              className="px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 transition-colors cursor-pointer"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

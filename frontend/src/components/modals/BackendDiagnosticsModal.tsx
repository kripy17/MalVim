import React, { useState, useEffect } from 'react';
import { AlertTriangle, CheckCircle2, Copy, Check, RefreshCw, X, Terminal, Cpu } from 'lucide-react';

interface BackendDiagnosticsModalProps {
  isOpen: boolean;
  onClose: () => void;
  isHealthy: boolean;
  error: string | null;
  onRetry: () => Promise<void>;
}

export const BackendDiagnosticsModal: React.FC<BackendDiagnosticsModalProps> = ({
  isOpen,
  onClose,
  isHealthy,
  error,
  onRetry,
}) => {
  const [copied, setCopied] = useState(false);
  const [isRetrying, setIsRetrying] = useState(false);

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

  const handleCopyCmd = () => {
    navigator.clipboard.writeText('./scripts/dev.sh');
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleRetry = async () => {
    setIsRetrying(true);
    try {
      await onRetry();
    } finally {
      setIsRetrying(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="bg-[#0b1726] border border-[#1a3654] rounded-2xl w-full max-w-lg shadow-[0_10px_40px_rgba(0,0,0,0.8)] overflow-hidden flex flex-col font-mono text-xs select-none"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-12 border-b border-[#1a3654] px-4 flex items-center justify-between bg-[#060b13]">
          <div className="flex items-center gap-2">
            {isHealthy ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            ) : (
              <AlertTriangle className="w-5 h-5 text-rose-400 animate-pulse" />
            )}
            <span className="font-bold text-white text-sm">
              Backend Gateway Diagnostics
            </span>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 flex flex-col gap-4 text-slate-300">
          <div className="flex items-center justify-between p-3 rounded-xl bg-[#060b13] border border-[#1a3654]">
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Target Daemon:</span>
              <span className="text-cyan-300 font-bold">http://127.0.0.1:8000</span>
            </div>
            <span
              className={`px-2.5 py-1 rounded-full text-[10px] font-bold tracking-wider uppercase flex items-center gap-1.5 ${
                isHealthy
                  ? 'bg-emerald-500/15 border border-emerald-500/40 text-emerald-400'
                  : 'bg-rose-500/15 border border-rose-500/40 text-rose-400'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isHealthy ? 'bg-emerald-400' : 'bg-rose-400 animate-pulse'
                }`}
              />
              {isHealthy ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          {!isHealthy && (
            <div className="flex flex-col gap-2 p-3.5 rounded-xl bg-rose-950/20 border border-rose-500/30 text-rose-200">
              <span className="font-bold text-xs flex items-center gap-1.5 text-rose-300">
                <Terminal className="w-4 h-4 shrink-0" />
                Connection Failure
              </span>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                {error || 'Unable to establish TCP socket with FastAPI gateway on 127.0.0.1:8000. Live microVM detonations and telemetry collection are halted.'}
              </p>
            </div>
          )}

          {/* Quick Launch Instruction */}
          <div className="flex flex-col gap-2">
            <span className="text-[11px] text-slate-400 font-semibold">
              To launch the full backend supervisor and API gateway:
            </span>
            <div className="flex items-center justify-between p-3 rounded-xl bg-black border border-slate-800 font-mono text-cyan-300 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-slate-500">$</span>
                <span>./scripts/dev.sh</span>
              </div>
              <button
                type="button"
                onClick={handleCopyCmd}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-white transition-all cursor-pointer text-[10px]"
                title="Copy command to clipboard"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          </div>

          <div className="text-[10px] text-slate-500 leading-relaxed">
            Note: In production mode with headless VMs, you can also run:
            <code className="text-slate-400 ml-1">./scripts/dev.sh --prod</code> or{' '}
            <code className="text-slate-400">python -m app.cli doctor</code> to check KVM access.
          </div>
        </div>

        {/* Footer */}
        <div className="h-14 border-t border-[#1a3654] px-5 flex items-center justify-between bg-[#060b13]">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-mono transition-colors cursor-pointer"
          >
            Close
          </button>
          <button
            type="button"
            onClick={handleRetry}
            disabled={isRetrying}
            className="px-4 py-2 rounded-xl bg-[#00b4d8] hover:bg-[#00b4d8]/90 active:bg-[#0096c7] text-[#060b13] text-xs font-mono font-bold flex items-center gap-2 shadow-lg shadow-[#00b4d8]/20 transition-all cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRetrying ? 'animate-spin' : ''}`} />
            <span>{isRetrying ? 'Checking...' : 'Retry Connection'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};

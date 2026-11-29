import React, { useEffect, useState } from 'react';
import { CheckCircle2, AlertTriangle, AlertCircle, Info, X } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  message: string;
  type: ToastType;
  durationMs: number;
  createdAt: number;
}

interface ToastContainerProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

const ToastEntry: React.FC<{ toast: ToastItem; onDismiss: (id: string) => void }> = ({
  toast,
  onDismiss,
}) => {
  const [progress, setProgress] = useState(100);

  useEffect(() => {
    const startTime = Date.now();
    const interval = setInterval(() => {
      const elapsed = Date.now() - startTime;
      const remainingPct = Math.max(0, 100 - (elapsed / toast.durationMs) * 100);
      setProgress(remainingPct);
      if (elapsed >= toast.durationMs) {
        clearInterval(interval);
      }
    }, 40);

    return () => clearInterval(interval);
  }, [toast.durationMs]);

  const config = {
    success: {
      border: 'border-emerald-500/50',
      bg: 'bg-emerald-950/20',
      text: 'text-emerald-300',
      progressBg: 'bg-emerald-400',
      icon: <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />,
    },
    error: {
      border: 'border-rose-500/60',
      bg: 'bg-rose-950/25',
      text: 'text-rose-200',
      progressBg: 'bg-rose-500',
      icon: <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />,
    },
    warning: {
      border: 'border-amber-500/50',
      bg: 'bg-amber-950/25',
      text: 'text-amber-200',
      progressBg: 'bg-amber-400',
      icon: <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />,
    },
    info: {
      border: 'border-[#00b4d8]/50',
      bg: 'bg-[#00b4d8]/10',
      text: 'text-cyan-200',
      progressBg: 'bg-[#00b4d8]',
      icon: <Info className="w-4 h-4 text-[#00b4d8] shrink-0" />,
    },
  }[toast.type];

  return (
    <div
      className={`relative overflow-hidden pointer-events-auto flex items-center justify-between gap-3 min-w-[280px] max-w-md px-4 py-2.5 rounded-xl bg-[#0b1726]/95 backdrop-blur-md border ${config.border} ${config.bg} shadow-2xl shadow-black/80 font-mono text-xs text-slate-200 transition-all duration-200 animate-in fade-in slide-in-from-bottom-2`}
      role="alert"
    >
      <div className="flex items-center gap-2.5 min-w-0 flex-1">
        {config.icon}
        <span className={`break-words ${config.text} leading-snug text-xs`}>{toast.message}</span>
      </div>

      <button
        type="button"
        onClick={() => onDismiss(toast.id)}
        className="p-1 rounded-md text-slate-400 hover:text-white hover:bg-white/10 transition-colors shrink-0 cursor-pointer"
        title="Dismiss toast"
      >
        <X className="w-3.5 h-3.5" />
      </button>

      {/* Shrinking progress bar */}
      <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-black/40">
        <div
          className={`h-full ${config.progressBg} transition-all duration-75`}
          style={{ width: `${progress}%` }}
        />
      </div>
    </div>
  );
};

export const ToastContainer: React.FC<ToastContainerProps> = ({ toasts, onDismiss }) => {
  if (!toasts || toasts.length === 0) return null;

  return (
    <div
      className="fixed bottom-10 left-4 z-[9999] flex flex-col-reverse gap-2 pointer-events-none max-w-sm sm:max-w-md w-full"
      aria-live="polite"
    >
      {toasts.map((toast) => (
        <ToastEntry key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  );
};

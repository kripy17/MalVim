import React from 'react';
import { Play, Shield, Cpu, Activity, Clock } from 'lucide-react';

export interface TopStatusBarProps {
  appName?: string;
  version?: string;
  activeSample?: string;
  osName?: string;
  virtioRate?: string;
  timeElapsed?: string;
  timeTotal?: string;
  onNewDetonation?: () => void;
}

export const TopStatusBar: React.FC<TopStatusBarProps> = ({
  appName = 'OPENWARE',
  version = 'v0.1',
  activeSample = 'miner_sim.sh',
  osName = '🐧 Ubuntu 24.04 LTS',
  virtioRate = '14.2 KB/s',
  timeElapsed = '01:42',
  timeTotal = '03:00',
  onNewDetonation,
}) => {
  return (
    <header className="h-10 bg-[#0B0F17] border-b border-slate-800/80 px-4 flex items-center justify-between text-xs select-none">
      {/* Left: Brand + Active Session Telemetry */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 font-bold tracking-wide text-white">
          <div className="w-5 h-5 rounded bg-gradient-to-br from-cyan-500 to-indigo-600 flex items-center justify-center shadow-[0_0_8px_rgba(6,182,212,0.4)]">
            <Shield className="w-3 h-3 text-white" />
          </div>
          <span>{appName}</span>
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 font-mono uppercase">
            {version}
          </span>
        </div>

        <div className="w-px h-4 bg-slate-800" />

        <div className="flex items-center gap-2 text-slate-300">
          <span className="px-2 py-0.5 rounded bg-[#0F172A] border border-slate-800 font-mono text-[11px] flex items-center gap-1.5">
            {osName} · {activeSample}
          </span>
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-emerald-400">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shadow-[0_0_6px_#10B981]" />
            VirtIO Active ({virtioRate})
          </span>
        </div>
      </div>

      {/* Right: Timer & Detonation Action */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-1.5 font-mono text-[11px] px-2.5 py-1 rounded bg-[#04060A] border border-slate-800 text-slate-200">
          <Clock className="w-3 h-3 text-cyan-400" />
          <span>⏱️ {timeElapsed} / {timeTotal}</span>
        </div>

        <button
          onClick={onNewDetonation}
          className="inline-flex items-center gap-1.5 px-3 py-1 bg-gradient-to-r from-cyan-500 to-sky-600 hover:from-cyan-400 hover:to-sky-500 text-[#03131D] font-bold text-xs rounded transition-all shadow-[0_0_12px_rgba(6,182,212,0.35)] cursor-pointer"
        >
          <Play className="w-3 h-3 fill-current" />
          <span>NEW DETONATION</span>
        </button>
      </div>
    </header>
  );
};

import React from 'react';
import { Keyboard, X, ShieldCheck, Zap, Monitor, Terminal, FileCode, PowerOff } from 'lucide-react';

interface KeybindingsHelpModalProps {
  isOpen: boolean;
  onClose: () => void;
}

interface KeybindingItem {
  keys: string[];
  description: string;
  category: 'layout' | 'execution' | 'telemetry' | 'tabs' | 'system';
}

const SHORTCUTS: KeybindingItem[] = [
  { keys: ['1'], description: 'Switch to Split Layout (55/45 VM & Data)', category: 'layout' },
  { keys: ['2'], description: 'Switch to Max VM Layout (100% Screen)', category: 'layout' },
  { keys: ['3'], description: 'Switch to Max Data Layout (100% Telemetry)', category: 'layout' },
  { keys: ['4'], description: 'Switch to Registry Modifications tab', category: 'tabs' },
  { keys: ['5'], description: 'Switch to Extracted IOCs & Sinks tab', category: 'tabs' },
  { keys: ['6'], description: 'Switch to MITRE ATT&CK Matrix Grid tab', category: 'tabs' },
  { keys: ['7'], description: 'Switch to C2 Activity & Network Sinks tab', category: 'tabs' },
  { keys: ['8'], description: 'Switch to SQL Threat Hunting (DuckDB) tab', category: 'tabs' },
  { keys: ['9'], description: 'Switch to Memory Forensics (Volatility 3) tab', category: 'tabs' },
  { keys: ['0'], description: 'Switch to Interactive Process DAG tab', category: 'tabs' },
  { keys: ['Space'], description: 'Toggle Pause / Resume micro-VM execution', category: 'execution' },
  { keys: ['X'], description: 'Open Terminate Session Confirmation modal', category: 'execution' },
  { keys: ['C'], description: 'Direct Pipe selected event / carved memory to CyberChef', category: 'execution' },
  { keys: ['J', '↓'], description: 'Move selection to next event in telemetry list', category: 'telemetry' },
  { keys: ['K', '↑'], description: 'Move selection to previous event in telemetry list', category: 'telemetry' },
  { keys: ['?'], description: 'Toggle Tactical Keybindings Help overlay', category: 'system' },
  { keys: ['Ctrl', 'K'], description: 'Open Global SOC Command Palette', category: 'system' },
  { keys: ['Esc'], description: 'Dismiss active modal / drawer / search filter', category: 'system' },
];

export const KeybindingsHelpModal: React.FC<KeybindingsHelpModalProps> = ({ isOpen, onClose }) => {
  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      id="tactical-keybindings-modal"
      data-testid="hotkey-help-modal"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
      onClick={onClose}
    >
      <div
        className="bg-[#030712] border border-cyan-500/30 rounded-2xl max-w-2xl w-full p-6 shadow-2xl shadow-cyan-950/30 flex flex-col gap-5 text-slate-200 font-sans animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-[#143554]">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 shadow-sm">
              <Keyboard className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-white tracking-wide">
                  Tactical Vim Keybindings &amp; Cockpit Hotkeys
                </h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/25 font-bold uppercase">
                  MalVim Ergonomics
                </span>
              </div>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Keyboard-driven shortcuts for high-tempo SOC malware triage and investigation
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Close (Esc)"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Shortcuts Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-[60vh] overflow-y-auto pr-1 font-mono text-xs">
          {SHORTCUTS.map((sc, idx) => (
            <div
              key={idx}
              className="flex items-center justify-between p-2.5 rounded-xl bg-[#081524] border border-[#143554] hover:border-cyan-500/40 transition-colors"
            >
              <span className="text-slate-300 text-[11px] font-sans font-medium pr-2">
                {sc.description}
              </span>
              <div className="flex items-center gap-1 shrink-0">
                {sc.keys.map((k, kidx) => (
                  <span
                    key={kidx}
                    className="border-b-2 border-slate-700 bg-slate-900 px-2 py-1 rounded font-mono font-bold text-cyan-300 text-[11px] shadow-sm"
                  >
                    {k}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* Safety Note Alert */}
        <div className="flex items-start gap-3 p-3 rounded-xl bg-[#07192b] border border-cyan-500/30 text-xs">
          <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <span className="text-emerald-300 font-semibold block">
              Guest Input &amp; Typing Protection
            </span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Hotkeys auto-suspend when typing in fields or interacting inside the guest VNC canvas.
              Guest desktop keystrokes pass through untouched to the virtual machine.
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end pt-2 border-t border-[#143554]">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-bold transition-all shadow-md cursor-pointer"
          >
            Close (Esc)
          </button>
        </div>
      </div>
    </div>
  );
};

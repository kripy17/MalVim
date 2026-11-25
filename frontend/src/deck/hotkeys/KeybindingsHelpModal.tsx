import React from 'react';
import { Keyboard, X, ShieldCheck, Zap, Monitor, Terminal, FileCode, PowerOff } from 'lucide-react';

interface KeybindingsHelpModalProps {
  isOpen: boolean;
  onClose: () => void;
}

interface KeybindingItem {
  keys: string[];
  description: string;
  category: 'layout' | 'execution' | 'telemetry' | 'system';
}

const SHORTCUTS: KeybindingItem[] = [
  { keys: ['1'], description: 'Switch to Split Layout (55/45 VM & Data)', category: 'layout' },
  { keys: ['2'], description: 'Switch to Max VM Layout (100% Screen)', category: 'layout' },
  { keys: ['3'], description: 'Switch to Max Data Layout (100% Telemetry)', category: 'layout' },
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
      onClick={onClose}
    >
      <div
        className="bg-[#050B14] border border-[#00b4d8]/40 rounded-2xl max-w-2xl w-full p-6 shadow-[0_0_30px_rgba(0,180,216,0.18)] flex flex-col gap-5 text-slate-200 font-sans"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-[#143554]">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-cyan-950/80 border border-cyan-500/50 flex items-center justify-center text-cyan-400 shadow-sm">
              <Keyboard className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white tracking-wide flex items-center gap-2">
                <span>Tactical Vim Keybindings &amp; Cockpit Hotkeys</span>
                <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-500/40 font-bold">
                  MalVim Ergonomics
                </span>
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                Keyboard-driven shortcuts for high-tempo SOC malware triage and investigation
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer"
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
              className="flex items-center justify-between p-2.5 rounded-lg bg-[#081524] border border-[#143554] hover:border-cyan-500/40 transition-colors"
            >
              <span className="text-slate-300 text-[11px] font-sans font-medium pr-2">
                {sc.description}
              </span>
              <div className="flex items-center gap-1 shrink-0">
                {sc.keys.map((k, kidx) => (
                  <span
                    key={kidx}
                    className="px-2 py-0.5 rounded bg-[#0b1c2e] border border-cyan-500/40 text-cyan-300 font-mono font-bold text-[11px] shadow-sm"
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

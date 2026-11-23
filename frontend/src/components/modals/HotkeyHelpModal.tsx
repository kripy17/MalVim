import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { X, Keyboard } from 'lucide-react';

interface HotkeyHelpModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const HotkeyHelpModal: React.FC<HotkeyHelpModalProps> = ({ isOpen, onClose }) => {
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

  return createPortal(
    <div
      id="hotkey-help-modal"
      onClick={onClose}
      className="fixed inset-0 bg-black/70 backdrop-blur-xs flex items-center justify-center z-50 p-4 select-none animate-fade-in"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-[580px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl overflow-hidden flex flex-col font-mono text-xs"
      >
        {/* Header */}
        <div className="h-11 bg-[#071524] border-b border-[#143554] px-4 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="text-base text-[#00b4d8]">⌨️</span>
            <span className="font-bold text-white text-sm">OpenWare Keyboard Shortcuts</span>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-5 grid grid-cols-2 gap-4 text-slate-300">
          <div className="bg-[#06121f] border border-[#143554] rounded p-3 flex flex-col gap-2">
            <strong className="text-[#00b4d8] text-[10.5px] uppercase tracking-wider mb-1">Navigation</strong>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">1</kbd>
              <span>Welcome Dashboard</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">2</kbd>
              <span>Threat Vault Feed</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">3</kbd>
              <span>Interactive Live Cockpit</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">4</kbd>
              <span>Executive Dossier Report</span>
            </div>
          </div>

          <div className="bg-[#06121f] border border-[#143554] rounded p-3 flex flex-col gap-2">
            <strong className="text-[#00b4d8] text-[10.5px] uppercase tracking-wider mb-1">Actions & Controls</strong>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">+</kbd>
              <span>New Detonation Task</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">Ctrl+Shift+K</kbd>
              <span>Emergency Panic Kill</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">?</kbd>
              <span>Open Shortcuts Guide</span>
            </div>
            <div className="flex justify-between items-center">
              <kbd className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-bold">ESC</kbd>
              <span>Close Active Modal/Drawer</span>
            </div>
          </div>

          <div className="col-span-2 bg-[#040d16] border border-[#143554] rounded p-2.5 text-[11px] text-slate-400 flex items-center justify-between">
            <span>Air-gapped MicroVM runs with hardware KVM acceleration and VirtIO serial telemetry.</span>
            <button
              onClick={onClose}
              className="px-3 py-1 bg-[#00b4d8]/15 hover:bg-[#00b4d8]/25 text-[#00b4d8] rounded font-bold transition-colors cursor-pointer"
            >
              Got it
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};

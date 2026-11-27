import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';

export interface RestartTaskModalProps {
  isOpen: boolean;
  onClose: () => void;
  onRestart?: (os: string, timeout: number) => void;
}

export const RestartTaskModal: React.FC<RestartTaskModalProps> = ({
  isOpen,
  onClose,
  onRestart,
}) => {
  const [selectedOs, setSelectedOs] = useState('win10');
  const [timeout, setTimeoutVal] = useState(120);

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

  const handleRestart = () => {
    if (onRestart) {
      onRestart(selectedOs, timeout);
    } else {
      console.log(`Restarting task with ${selectedOs} and timeout ${timeout}s`);
    }
    onClose();
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="restart-task-modal-title"
      className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[560px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 flex flex-col overflow-hidden font-mono text-slate-200 animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071322] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <span className="text-base">🔄</span>
            </div>
            <span id="restart-task-modal-title">Restart Detonation Task</span>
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
          <div>
            <span className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">Select Clean VM Environment</span>
            <div className="grid grid-cols-3 gap-2 mt-2 font-mono">
              {[
                { id: 'win10', name: 'Windows 10 x64', sub: 'Build 19045' },
                { id: 'win11', name: 'Windows 11 x64', sub: 'Build 22631' },
                { id: 'ubuntu', name: 'Ubuntu 24.04', sub: 'Kernel 6.8' },
              ].map((os) => (
                <div
                  key={os.id}
                  onClick={() => setSelectedOs(os.id)}
                  className={`p-2.5 rounded border cursor-pointer transition-all ${
                    selectedOs === os.id
                      ? 'bg-[#143554] border-[#00b4d8] text-white shadow-[0_0_10px_rgba(0,180,216,0.2)]'
                      : 'bg-[#06121f] border-[#143554] text-[#799ab8] hover:text-white'
                  }`}
                >
                  <div className="font-bold text-[11px]">{os.name}</div>
                  <div className="text-[9.5px] text-[#799ab8]">{os.sub}</div>
                </div>
              ))}
            </div>
          </div>

          <div>
            <div className="flex justify-between items-center font-mono">
              <span className="text-[#799ab8] text-[10.5px] uppercase font-bold">Detonation Timeout</span>
              <span className="text-[#00b4d8] font-bold">{timeout} seconds</span>
            </div>
            <input
              type="range"
              min={60}
              max={600}
              step={30}
              value={timeout}
              onChange={(e) => setTimeoutVal(Number(e.target.value))}
              className="w-full mt-2 accent-[#00b4d8] cursor-pointer"
            />
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4 flex-shrink-0 font-mono">
          <button
            onClick={onClose}
            className="text-[#799ab8] hover:text-white text-xs cursor-pointer transition-colors"
          >
            Cancel
          </button>
          <button
            onClick={handleRestart}
            className="bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-xs px-3.5 py-1.5 rounded cursor-pointer transition-colors"
          >
            🔄 Restart in Fresh VM
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};

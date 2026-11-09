import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';

export interface LicenseInfoModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const LicenseInfoModal: React.FC<LicenseInfoModalProps> = ({ isOpen, onClose }) => {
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
      role="dialog"
      aria-modal="true"
      aria-labelledby="license-info-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[580px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8]">ℹ️</span>
            <span id="license-info-modal-title">Hypervisor Telemetry & License Status</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        <div className="p-5 flex flex-col gap-3 text-xs font-sans">
          <div className="p-3 bg-[#0d2238] border border-[#143554] rounded flex items-center justify-between font-mono">
            <div>
              <div className="font-bold text-white text-xs">OpenWare Enterprise Hypervisor</div>
              <div className="text-[10px] text-[#799ab8] mt-0.5">v0.1.0-alpha · Linux 6.8 KVM VirtIO Tap</div>
            </div>
            <span className="px-2 py-0.5 rounded bg-[#2ecc71]/20 text-[#2ecc71] font-mono text-[10px] font-bold border border-[#2ecc71]/40">
              HEALTHY
            </span>
          </div>

          <div className="flex flex-col gap-2 font-mono text-[11px]">
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">Current User Status:</span>
              <span className="text-white font-bold">Ally (Enterprise Tier)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">License Expiration:</span>
              <span className="text-[#f1c40f]">Nov 14, 2026 👍</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">VirtIO Guest Agent:</span>
              <span className="text-[#2ecc71]">Active (Heartbeat 100ms)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">Suricata IDS Engine:</span>
              <span className="text-[#2ecc71]">Online (ET Pro Ruleset Active)</span>
            </div>
            <div className="flex justify-between py-1 border-b border-[#143554]/40">
              <span className="text-[#799ab8]">MitM HTTPS Proxy:</span>
              <span className="text-[#00b4d8]">TLS Interception Active</span>
            </div>
          </div>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-end px-4 flex-shrink-0 font-mono">
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-xs font-semibold px-3.5 py-1 rounded cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};

import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Download, Binary, Zap, Copy, X } from 'lucide-react';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

export interface MemoryHexViewerProps {
  sessionId?: string;
  pid?: number;
  startAddr?: string;
  sizeBytes?: number;
  segmentName?: string;
  isRwx?: boolean;
  hexLines?: Array<{ offset: string; hex: string; ascii: string }>;
  rawB64?: string;
  onSendToCyberChef?: (payload: string) => void;
  onClose?: () => void;
  showToast?: (msg: string) => void;
}

export const MemoryHexViewer: React.FC<MemoryHexViewerProps> = ({
  sessionId,
  pid,
  startAddr = '0x00400000',
  sizeBytes = 1024,
  segmentName = 'anonymous',
  isRwx = false,
  hexLines = [],
  rawB64 = '',
  onSendToCyberChef,
  onClose,
  showToast,
}) => {
  const navigate = useNavigate();
  const isPe = React.useMemo(() => {
    if (!hexLines || hexLines.length === 0) return false;
    const firstHex = hexLines[0]?.hex || '';
    const firstAscii = hexLines[0]?.ascii || '';
    return firstHex.startsWith('4D 5A') || firstAscii.startsWith('MZ');
  }, [hexLines]);

  const handleCarveExecutable = () => {
    if (!sessionId || sessionId === 'standby') return;
    const url = `/api/v1/sessions/${sessionId}/processes/${pid || 0}/carve_pe?address=${encodeURIComponent(startAddr)}`;
    void downloadAuthenticatedUrl(url, `carved_${sessionId}_pid${pid || 0}.exe`);
    if (showToast) {
      showToast(`🛠️ Rebuilding & downloading runnable PE executable for PID ${pid} @ ${startAddr}...`);
    }
  };

  const handleCopyHex = () => {
    const text = hexLines.map((l) => `${l.offset}  ${l.hex}  ${l.ascii}`).join('\n');
    navigator.clipboard.writeText(text);
    if (showToast) showToast('📋 Copied formatted hex lines');
  };

  return (
    <div id="pdr-hex-inspector" className="bg-[#02070e] border border-cyan-500/50 rounded-lg p-3 shadow-xl font-mono text-xs text-slate-200">
      <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#143554] flex-wrap gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <Binary className="w-4 h-4 text-cyan-400" />
          <span className="font-bold text-cyan-300 text-xs">Hex &amp; ASCII Inspector</span>
          <span className="text-slate-300 font-bold">@ {startAddr}</span>
          <span className="text-slate-500 text-[11px]">
            ({sizeBytes} Bytes · {segmentName})
          </span>
          {isRwx && (
            <span className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/50 text-rose-300 text-[10px] font-bold animate-pulse">
              ⚠️ POTENTIAL SHELLCODE / RWX
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {/* Rebuild & Download Runnable EXE Button when MZ/PE header detected */}
          {isPe && (
            <>
              <button
                type="button"
                id="btn-carve-runnable-pe"
                onClick={handleCarveExecutable}
                className="px-2.5 py-1 rounded bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 text-white font-bold text-[10px] cursor-pointer transition-all flex items-center gap-1.5 shadow-[0_0_12px_rgba(16,185,129,0.5)] animate-pulse"
                title="Un-map virtual memory alignments & rebuild runnable disk executable for Ghidra / IDA"
              >
                <Download className="w-3.5 h-3.5 text-white" />
                <span>🛠️ Rebuild &amp; Download Runnable EXE</span>
              </button>
              <button
                type="button"
                id="btn-cyberchef-carve-pe"
                onClick={() => {
                  const hexBlob = hexLines.map((l) => l.hex).join(' ');
                  if (onSendToCyberChef) onSendToCyberChef(hexBlob);
                  if (showToast) showToast('🧪 Staged in-flight PE memory into CyberChef Studio (Parse_PE)');
                  navigate('/cyberchef?recipe=Parse_PE');
                }}
                className="px-2.5 py-1 rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-500/60 text-cyan-300 font-bold text-[10px] cursor-pointer transition-all flex items-center gap-1.5 shadow-sm"
                title="Inspect in CyberChef with Parse_PE recipe"
              >
                <span>🧪 Inspect in CyberChef ↗</span>
              </button>
            </>
          )}

          {onSendToCyberChef && (
            <button
              type="button"
              id="btn-cyberchef-hex"
              onClick={() => {
                const hexBlob = hexLines.map((l) => l.hex).join(' ');
                onSendToCyberChef(hexBlob);
                if (showToast) showToast('Opened dumped memory hex in CyberChef');
              }}
              className="px-2 py-0.5 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] text-black font-bold text-[10px] cursor-pointer transition-colors flex items-center gap-1"
            >
              <Zap className="w-3 h-3 fill-current" />
              <span>CyberChef</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleCopyHex}
            className="px-2 py-0.5 rounded bg-[#143554] hover:bg-[#1f4e7c] text-slate-200 text-[10px] cursor-pointer transition-colors flex items-center gap-1"
          >
            <Copy className="w-3 h-3" />
            <span>Copy Hex</span>
          </button>

          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white text-[10px] cursor-pointer"
              title="Close hex inspector"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Hex Table Grid */}
      <div className="max-h-64 overflow-y-auto space-y-0.5 select-text font-mono text-[11px] leading-tight bg-[#010408] p-2 rounded border border-slate-800">
        <div className="flex items-center gap-3 text-slate-500 text-[10px] font-bold uppercase pb-1 border-b border-slate-800">
          <span className="w-24 shrink-0">OFFSET</span>
          <span className="w-80 shrink-0">HEX BYTES (16)</span>
          <span className="pl-2 border-l border-slate-800 shrink-0">ASCII DECODE</span>
        </div>
        {hexLines.map((line, idx) => (
          <div key={idx} className="flex items-center gap-3 hover:bg-[#06182a] px-1 py-0.5 rounded transition-colors">
            <span className="text-cyan-400 font-bold select-none w-24 shrink-0">{line.offset}</span>
            <span className="text-emerald-400 tracking-wider shrink-0 w-80 font-medium">{line.hex}</span>
            <span className="text-amber-200/90 tracking-widest pl-2 border-l border-slate-700/60 shrink-0">
              {line.ascii}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};
export default MemoryHexViewer;

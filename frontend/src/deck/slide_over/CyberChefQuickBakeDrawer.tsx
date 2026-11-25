import React, { useState, useMemo, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Zap,
  X,
  Copy,
  Check,
  ExternalLink,
  Trash2,
  Clipboard,
  Sparkles,
  ArrowRight,
  ShieldCheck,
} from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface CyberChefQuickBakeDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  initialInput?: string;
  onSendToCyberChef?: (payload: string, recipe?: string) => void;
  showToast?: (msg: string) => void;
}

export type QuickBakePreset =
  | 'base64'
  | 'xor'
  | 'defang'
  | 'urldecode'
  | 'hex';

interface XorCandidate {
  keyHex: string;
  keyNum: number;
  printableRatio: number;
  preview: string;
}

export const CyberChefQuickBakeDrawer: React.FC<CyberChefQuickBakeDrawerProps> = ({
  isOpen,
  onClose,
  initialInput = '',
  onSendToCyberChef,
  showToast,
}) => {
  const navigate = useNavigate();
  const { setActiveCyberChefInput } = useTelemetryContext();

  const [input, setInput] = useState<string>(initialInput || '');
  const [selectedPreset, setSelectedPreset] = useState<QuickBakePreset>('base64');
  const [copied, setCopied] = useState<boolean>(false);

  // Sync initial input if provided
  useEffect(() => {
    if (initialInput) {
      setInput(initialInput);
    }
  }, [initialInput]);

  // Handle ESC key to close drawer
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Decode execution engine with performance measurement
  const { output, executionLatencyMs, candidateCount } = useMemo(() => {
    const start = performance.now();
    let text = input.trim();
    if (!text) {
      return { output: '', executionLatencyMs: 0, candidateCount: 0 };
    }

    try {
      if (selectedPreset === 'base64') {
        const clean = text.replace(/\s/g, '');
        try {
          const raw = atob(clean);
          // Detect and unwrap UTF-16LE (common in PowerShell -enc)
          let decodedUtf16 = '';
          for (let i = 0; i < raw.length; i++) {
            if (raw.charCodeAt(i) !== 0) decodedUtf16 += raw[i];
          }
          const isWide = raw.includes('\x00') && decodedUtf16.length >= raw.length / 3;
          const result = isWide ? decodedUtf16 : raw;
          return {
            output: result,
            executionLatencyMs: Math.max(0.1, performance.now() - start),
            candidateCount: 1,
          };
        } catch {
          return {
            output: '⚠️ Invalid Base64 character sequence',
            executionLatencyMs: performance.now() - start,
            candidateCount: 0,
          };
        }
      }

      if (selectedPreset === 'xor') {
        // Brute-force 1-byte XOR keys 0x01..0xFF
        const candidates: XorCandidate[] = [];
        const chars = text.split('').map((c) => c.charCodeAt(0));

        for (let k = 1; k <= 255; k++) {
          let printableCount = 0;
          let decoded = '';
          for (let i = 0; i < chars.length; i++) {
            const x = chars[i] ^ k;
            if ((x >= 32 && x <= 126) || x === 10 || x === 13 || x === 9) {
              printableCount++;
            }
            decoded += String.fromCharCode(x);
          }
          const ratio = printableCount / Math.max(1, chars.length);
          if (ratio > 0.4) {
            candidates.push({
              keyHex: `0x${k.toString(16).padStart(2, '0').toUpperCase()}`,
              keyNum: k,
              printableRatio: ratio,
              preview: decoded,
            });
          }
        }

        candidates.sort((a, b) => b.printableRatio - a.printableRatio);
        const topCandidates = candidates.slice(0, 10);

        if (topCandidates.length === 0) {
          // If no high-printable candidates found, test common malware keys
          const commonKeys = [0x5a, 0xaa, 0x0f, 0x1f, 0x7f, 0xff];
          const lines = commonKeys.map((k) => {
            const dec = text
              .split('')
              .map((c) => String.fromCharCode(c.charCodeAt(0) ^ k))
              .join('');
            return `[Key 0x${k.toString(16).toUpperCase()}]: ${dec}`;
          });
          return {
            output: lines.join('\n\n'),
            executionLatencyMs: performance.now() - start,
            candidateCount: lines.length,
          };
        }

        const formatted = topCandidates
          .map(
            (c, idx) =>
              `// [Candidate #${idx + 1}] Key: ${c.keyHex} · Match: ${Math.round(c.printableRatio * 100)}%\n${c.preview}`
          )
          .join('\n\n----------------------------------------\n\n');

        return {
          output: formatted,
          executionLatencyMs: performance.now() - start,
          candidateCount: topCandidates.length,
        };
      }

      if (selectedPreset === 'defang') {
        let defanged = text
          .replace(/https?:\/\//gi, (m) => (m.toLowerCase().startsWith('https') ? 'hxxps://' : 'hxxp://'))
          .replace(/ftp:\/\//gi, 'fxp://')
          .replace(/\./g, '[.]')
          .replace(/:(\d+)/g, '[:]$1');
        return {
          output: defanged,
          executionLatencyMs: performance.now() - start,
          candidateCount: 1,
        };
      }

      if (selectedPreset === 'urldecode') {
        try {
          const decoded = decodeURIComponent(text.replace(/\+/g, ' '));
          return {
            output: decoded,
            executionLatencyMs: performance.now() - start,
            candidateCount: 1,
          };
        } catch {
          return {
            output: unescape(text),
            executionLatencyMs: performance.now() - start,
            candidateCount: 1,
          };
        }
      }

      if (selectedPreset === 'hex') {
        const cleanHex = text.replace(/0x|[\s,;\\x]/gi, '');
        const matches = cleanHex.match(/.{1,2}/g);
        if (matches) {
          const ascii = matches.map((b) => String.fromCharCode(parseInt(b, 16))).join('');
          return {
            output: ascii,
            executionLatencyMs: performance.now() - start,
            candidateCount: 1,
          };
        }
        return {
          output: '⚠️ Unable to parse valid hexadecimal byte sequence',
          executionLatencyMs: performance.now() - start,
          candidateCount: 0,
        };
      }

      return { output: text, executionLatencyMs: 0, candidateCount: 1 };
    } catch (err: any) {
      return {
        output: `⚠️ Processing error: ${err.message || 'Unknown error'}`,
        executionLatencyMs: performance.now() - start,
        candidateCount: 0,
      };
    }
  }, [input, selectedPreset]);

  if (!isOpen) return null;

  const handleCopy = () => {
    if (!output) return;
    navigator.clipboard.writeText(output);
    setCopied(true);
    if (showToast) showToast('📋 Copied Quick-Bake output to clipboard');
    setTimeout(() => setCopied(false), 2000);
  };

  const handleOpenFullCyberChef = () => {
    const payloadToStage = input || output;
    if (payloadToStage) {
      setActiveCyberChefInput(payloadToStage);
      if (onSendToCyberChef) {
        onSendToCyberChef(payloadToStage, selectedPreset);
      }
    }
    if (showToast) showToast('🚀 Staged payload into full CyberChef Studio');
    onClose();
    navigate('/cyberchef');
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setInput(text);
        if (showToast) showToast('📋 Pasted clipboard content into Quick-Bake');
      }
    } catch {
      if (showToast) showToast('⚠️ Unable to read clipboard');
    }
  };

  return (
    <>
      <div
        className="fixed inset-0 bg-black/40 backdrop-blur-xs z-40 lg:hidden transition-opacity"
        onClick={onClose}
      />
      <div
        id="drawer-cyberchef-quickbake"
        className="fixed top-0 right-0 bottom-0 w-[480px] max-w-[95vw] bg-[#030712] border-l border-cyan-500/30 z-50 shadow-2xl shadow-cyan-950/40 flex flex-col font-mono text-xs text-slate-200 transition-transform duration-200 ease-out animate-in slide-in-from-right-4"
      >
        {/* Header */}
        <div className="bg-[#05111d] px-5 py-3.5 border-b border-[#143554] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 shadow-sm">
              <Zap className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <h2 className="text-xs font-bold text-white tracking-wide">
                CyberChef Quick-Bake Drawer
              </h2>
              <p className="text-[10px] text-slate-400 font-sans">
                In-cockpit instant decoding for suspicious payloads &amp; strings
              </p>
            </div>
          </div>
          <button
            type="button"
            id="btn-close-quickbake"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Close (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

      {/* Preset Pills */}
      <div className="bg-[#030c16] px-4 py-2.5 border-b border-[#143554] flex flex-wrap gap-1.5 shrink-0">
        <button
          type="button"
          id="preset-base64"
          onClick={() => setSelectedPreset('base64')}
          className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-all border ${
            selectedPreset === 'base64'
              ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
              : 'bg-black/60 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          From Base64
        </button>

        <button
          type="button"
          id="preset-xor"
          onClick={() => setSelectedPreset('xor')}
          className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-all border ${
            selectedPreset === 'xor'
              ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
              : 'bg-black/60 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          XOR (Brute Force)
        </button>

        <button
          type="button"
          id="preset-defang"
          onClick={() => setSelectedPreset('defang')}
          className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-all border ${
            selectedPreset === 'defang'
              ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
              : 'bg-black/60 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Defang URL/IP
        </button>

        <button
          type="button"
          id="preset-urldecode"
          onClick={() => setSelectedPreset('urldecode')}
          className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-all border ${
            selectedPreset === 'urldecode'
              ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
              : 'bg-black/60 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          URL Decode
        </button>

        <button
          type="button"
          id="preset-hex"
          onClick={() => setSelectedPreset('hex')}
          className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-all border ${
            selectedPreset === 'hex'
              ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
              : 'bg-black/60 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Hex to Text
        </button>
      </div>

      {/* Input Section */}
      <div className="p-4 border-b border-[#143554] flex flex-col gap-2 shrink-0">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span className="font-bold text-slate-300">Input Payload / String:</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handlePasteClipboard}
              className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
              title="Paste from system clipboard"
            >
              <Clipboard className="w-3 h-3" />
              <span>Paste</span>
            </button>
            <span className="text-slate-600">·</span>
            <button
              type="button"
              onClick={() => setInput('')}
              className="text-[10px] text-slate-500 hover:text-rose-400 flex items-center gap-1 cursor-pointer"
              title="Clear input"
            >
              <Trash2 className="w-3 h-3" />
              <span>Clear</span>
            </button>
          </div>
        </div>

        <textarea
          id="quickbake-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Paste encoded base64, XOR hex stream, or obfuscated URL here..."
          rows={5}
          className="w-full bg-black/90 border border-[#143554] focus:border-cyan-500 rounded p-2.5 font-mono text-xs text-slate-200 focus:outline-none resize-y"
        />
        <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono">
          <span>{input.length} characters</span>
          <span>{new Blob([input]).size} bytes</span>
        </div>
      </div>

      {/* Output Section */}
      <div className="flex-1 p-4 flex flex-col min-h-0 bg-black/90">
        <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#143554]/60 text-[11px] text-slate-400 shrink-0">
          <div className="flex items-center gap-2">
            <span className="font-bold text-emerald-400">Decoded Output:</span>
            {executionLatencyMs > 0 && (
              <span className="text-[10px] font-mono text-slate-500">
                ({executionLatencyMs.toFixed(1)} ms)
              </span>
            )}
          </div>
          <button
            type="button"
            id="btn-copy-quickbake-output"
            onClick={handleCopy}
            disabled={!output}
            className="px-2 py-0.5 rounded bg-[#143554] hover:bg-[#1c4a75] text-cyan-300 font-bold text-[10px] flex items-center gap-1 cursor-pointer transition-colors disabled:opacity-40"
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            <span>{copied ? 'Copied!' : 'Copy'}</span>
          </button>
        </div>

        <div className="flex-1 overflow-auto rounded border border-cyan-900/40 bg-[#02070e] p-3 shadow-inner">
          <pre
            id="quickbake-output"
            className="font-mono text-xs text-emerald-300/90 whitespace-pre-wrap break-all select-all leading-relaxed"
          >
            {output || '// Awaiting input payload...'}
          </pre>
        </div>
      </div>

      {/* Footer */}
      <div className="bg-[#05111d] px-4 py-3 border-t border-[#143554] flex items-center justify-between gap-2 shrink-0">
        <span className="text-[10px] text-slate-500">Offline Pure-JS Engine</span>
        <button
          type="button"
          id="btn-open-full-cyberchef"
          onClick={handleOpenFullCyberChef}
          className="px-3 py-1.5 rounded bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 text-white font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-all shadow-[0_0_10px_rgba(16,185,129,0.3)]"
          title="Open currently staged payload in full GCHQ CyberChef Studio"
        >
          <span>🚀 Open in Full Studio ↗</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  </>
);
};

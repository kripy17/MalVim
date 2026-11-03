import React, { useState, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import {
  X,
  Binary,
  ArrowRightLeft,
  Copy,
  Check,
  Trash2,
  Download,
  Terminal,
  Search,
  Sparkles,
  RefreshCw,
  Cpu,
} from 'lucide-react';

export type CyberChefOperation =
  | 'base64_decode'
  | 'base64_encode'
  | 'hex_to_text'
  | 'text_to_hex'
  | 'hexdump'
  | 'url_decode'
  | 'url_encode'
  | 'xor_single'
  | 'xor_bruteforce'
  | 'rot13'
  | 'caesar'
  | 'gzip_decompress'
  | 'deflate_decompress'
  | 'regex_extract';

interface CyberChefDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  sessionId?: string;
  selectedPid?: number | null;
  initialInput?: string;
}

export const CyberChefDrawer: React.FC<CyberChefDrawerProps> = ({
  isOpen,
  onClose,
  sessionId,
  selectedPid,
  initialInput = '',
}) => {
  const [input, setInput] = useState<string>(initialInput);
  const [output, setOutput] = useState<string>('');
  const [operation, setOperation] = useState<CyberChefOperation>('base64_decode');
  const [copied, setCopied] = useState<boolean>(false);
  const [isPullingStrings, setIsPullingStrings] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  // Operation parameters
  const [xorKey, setXorKey] = useState<string>('0x5A');
  const [caesarShift, setCaesarShift] = useState<number>(13);
  const [regexPattern, setRegexPattern] = useState<string>(
    '(https?://[^\\s"\'>]+)|([0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})'
  );
  const [regexFlags, setRegexFlags] = useState<string>('gi');
  const [isUrlSafeBase64, setIsUrlSafeBase64] = useState<boolean>(false);

  // Update input if initialInput changes
  useEffect(() => {
    if (initialInput) {
      setInput(initialInput);
    }
  }, [initialInput]);

  // Execute decoding/transform operation whenever input, operation, or parameters change
  useEffect(() => {
    if (!input.trim()) {
      setOutput('');
      return;
    }

    let isMounted = true;

    const runTransform = async () => {
      try {
        switch (operation) {
          case 'base64_decode': {
            let sanitized = input.trim();
            if (isUrlSafeBase64) {
              sanitized = sanitized.replace(/-/g, '+').replace(/_/g, '/');
              while (sanitized.length % 4 !== 0) {
                sanitized += '=';
              }
            }
            try {
              const binStr = atob(sanitized.replace(/\s+/g, ''));
              const bytes = new Uint8Array(binStr.length);
              for (let i = 0; i < binStr.length; i++) {
                bytes[i] = binStr.charCodeAt(i);
              }
              const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
              if (isMounted) setOutput(decoded);
            } catch {
              if (isMounted) setOutput('[Error: Invalid Base64 input string]');
            }
            break;
          }

          case 'base64_encode': {
            const encoder = new TextEncoder();
            const bytes = encoder.encode(input);
            let binStr = '';
            for (let i = 0; i < bytes.length; i++) {
              binStr += String.fromCharCode(bytes[i]);
            }
            let encoded = btoa(binStr);
            if (isUrlSafeBase64) {
              encoded = encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            }
            if (isMounted) setOutput(encoded);
            break;
          }

          case 'hex_to_text': {
            const cleaned = input.replace(/0x|\s+|\\x|,/gi, '');
            if (cleaned.length % 2 !== 0) {
              if (isMounted) setOutput('[Error: Hex string has odd number of nibbles]');
              return;
            }
            const bytes = new Uint8Array(cleaned.length / 2);
            for (let i = 0; i < cleaned.length; i += 2) {
              bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
            }
            const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
            if (isMounted) setOutput(text);
            break;
          }

          case 'text_to_hex': {
            const encoder = new TextEncoder();
            const bytes = encoder.encode(input);
            const hexArr: string[] = [];
            for (let i = 0; i < bytes.length; i++) {
              hexArr.push(bytes[i].toString(16).padStart(2, '0'));
            }
            if (isMounted) setOutput(hexArr.join(' '));
            break;
          }

          case 'hexdump': {
            const encoder = new TextEncoder();
            const bytes = encoder.encode(input);
            const lines: string[] = [];
            for (let i = 0; i < bytes.length; i += 16) {
              const chunk = bytes.slice(i, i + 16);
              const offsetStr = i.toString(16).padStart(8, '0');

              let hexPart1 = '';
              let hexPart2 = '';
              for (let j = 0; j < 8; j++) {
                hexPart1 += j < chunk.length ? chunk[j].toString(16).padStart(2, '0') + ' ' : '   ';
              }
              for (let j = 8; j < 16; j++) {
                hexPart2 += j < chunk.length ? chunk[j].toString(16).padStart(2, '0') + ' ' : '   ';
              }

              let asciiPart = '';
              for (let j = 0; j < chunk.length; j++) {
                const b = chunk[j];
                asciiPart += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
              }

              lines.push(`${offsetStr}  ${hexPart1} ${hexPart2} |${asciiPart}|`);
            }
            if (isMounted) setOutput(lines.join('\n'));
            break;
          }

          case 'url_decode': {
            try {
              if (isMounted) setOutput(decodeURIComponent(input.replace(/\+/g, ' ')));
            } catch {
              if (isMounted) setOutput('[Error: Malformed URL encoded string]');
            }
            break;
          }

          case 'url_encode': {
            if (isMounted) setOutput(encodeURIComponent(input));
            break;
          }

          case 'xor_single': {
            let key = 0x5a;
            const trimmedKey = xorKey.trim().toLowerCase();
            if (trimmedKey.startsWith('0x')) {
              key = parseInt(trimmedKey.slice(2), 16) || 0;
            } else {
              key = parseInt(trimmedKey, 10) || 0;
            }

            // Detect if input is hex or text
            const isHex = /^(?:[0-9a-fA-F]{2}[\s,]*)+$/.test(input.trim());
            let srcBytes: Uint8Array;
            if (isHex) {
              const clean = input.replace(/\s+|,/g, '');
              srcBytes = new Uint8Array(clean.length / 2);
              for (let i = 0; i < clean.length; i += 2) {
                srcBytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
              }
            } else {
              srcBytes = new TextEncoder().encode(input);
            }

            const xored = new Uint8Array(srcBytes.length);
            for (let i = 0; i < srcBytes.length; i++) {
              xored[i] = srcBytes[i] ^ (key & 0xff);
            }
            const res = new TextDecoder('latin1').decode(xored);
            if (isMounted) setOutput(res);
            break;
          }

          case 'xor_bruteforce': {
            const isHex = /^(?:[0-9a-fA-F]{2}[\s,]*)+$/.test(input.trim());
            let srcBytes: Uint8Array;
            if (isHex) {
              const clean = input.replace(/\s+|,/g, '');
              srcBytes = new Uint8Array(clean.length / 2);
              for (let i = 0; i < clean.length; i += 2) {
                srcBytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
              }
            } else {
              srcBytes = new TextEncoder().encode(input);
            }

            const candidates: { key: number; score: number; text: string }[] = [];
            for (let k = 1; k < 256; k++) {
              let printableCount = 0;
              const dec = new Uint8Array(srcBytes.length);
              for (let i = 0; i < srcBytes.length; i++) {
                const b = srcBytes[i] ^ k;
                dec[i] = b;
                if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
                  printableCount++;
                }
              }
              const score = Math.round((printableCount / srcBytes.length) * 100);
              const text = new TextDecoder('latin1').decode(dec);
              // Bonus for keywords
              let bonus = 0;
              if (/(?:http|https|powershell|cmd\.exe|\.dll|\.exe|select|admin|c2|payload)/i.test(text)) {
                bonus = 15;
              }
              candidates.push({ key: k, score: Math.min(100, score + bonus), text });
            }

            candidates.sort((a, b) => b.score - a.score);
            const topLines = candidates.slice(0, 15).map(
              (c) =>
                `[Key 0x${c.key.toString(16).padStart(2, '0').toUpperCase()}] (Confidence: ${c.score}%)\n${c.text.slice(0, 200)}`
            );

            if (isMounted) setOutput(topLines.join('\n\n' + '─'.repeat(48) + '\n\n'));
            break;
          }

          case 'rot13': {
            const transformed = input.replace(/[a-zA-Z]/g, (c) => {
              const base = c <= 'Z' ? 65 : 97;
              return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
            });
            if (isMounted) setOutput(transformed);
            break;
          }

          case 'caesar': {
            const shift = ((caesarShift % 26) + 26) % 26;
            const transformed = input.replace(/[a-zA-Z]/g, (c) => {
              const base = c <= 'Z' ? 65 : 97;
              return String.fromCharCode(((c.charCodeAt(0) - base + shift) % 26) + base);
            });
            if (isMounted) setOutput(transformed);
            break;
          }

          case 'gzip_decompress':
          case 'deflate_decompress': {
            const format = operation === 'gzip_decompress' ? 'gzip' : 'deflate';
            try {
              let rawBytes: Uint8Array;
              // Check if input is hex or base64
              const trimmed = input.trim();
              if (/^[0-9a-fA-F\s]+$/.test(trimmed) && trimmed.length % 2 === 0) {
                const hexClean = trimmed.replace(/\s+/g, '');
                rawBytes = new Uint8Array(hexClean.length / 2);
                for (let i = 0; i < hexClean.length; i += 2) {
                  rawBytes[i / 2] = parseInt(hexClean.slice(i, i + 2), 16);
                }
              } else {
                // Try Base64 decode
                const binStr = atob(trimmed.replace(/\s+/g, ''));
                rawBytes = new Uint8Array(binStr.length);
                for (let i = 0; i < binStr.length; i++) {
                  rawBytes[i] = binStr.charCodeAt(i);
                }
              }

              if (typeof DecompressionStream !== 'undefined') {
                const ds = new DecompressionStream(format);
                const writer = ds.writable.getWriter();
                writer.write(rawBytes as any);
                writer.close();
                const reader = ds.readable.getReader();
                const chunks: Uint8Array[] = [];
                while (true) {
                  const { done, value } = await reader.read();
                  if (done) break;
                  if (value) chunks.push(value);
                }
                const totalLen = chunks.reduce((acc, c) => acc + c.length, 0);
                const combined = new Uint8Array(totalLen);
                let off = 0;
                for (const c of chunks) {
                  combined.set(c, off);
                  off += c.length;
                }
                const decompressed = new TextDecoder('utf-8', { fatal: false }).decode(combined);
                if (isMounted) setOutput(decompressed);
              } else {
                if (isMounted) setOutput('[Error: Browser does not support DecompressionStream]');
              }
            } catch (decompErr: any) {
              if (isMounted)
                setOutput(`[Error during ${format} decompression: ${decompErr?.message || 'Invalid compressed payload'}]`);
            }
            break;
          }

          case 'regex_extract': {
            try {
              const regex = new RegExp(regexPattern, regexFlags);
              const matches = input.match(regex);
              if (matches && matches.length > 0) {
                const uniqueMatches = Array.from(new Set(matches));
                if (isMounted) setOutput(uniqueMatches.join('\n'));
              } else {
                if (isMounted) setOutput('[No matches found for provided regex pattern]');
              }
            } catch (reErr: any) {
              if (isMounted) setOutput(`[Regex Error: ${reErr?.message || 'Invalid syntax'}]`);
            }
            break;
          }

          default:
            if (isMounted) setOutput(input);
            break;
        }
      } catch (err: any) {
        if (isMounted) setOutput(`[Transform Error: ${err?.message || 'Operation failed'}]`);
      }
    };

    runTransform();

    return () => {
      isMounted = false;
    };
  }, [input, operation, xorKey, caesarShift, regexPattern, regexFlags, isUrlSafeBase64]);

  const handleCopyOutput = () => {
    if (!output) return;
    navigator.clipboard.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleUseAsInput = () => {
    if (output) {
      setInput(output);
    }
  };

  const handlePullProcessStrings = async () => {
    if (!sessionId || !selectedPid) {
      setStatusMessage('Select an active process in the DAG to pull memory strings');
      setTimeout(() => setStatusMessage(null), 3000);
      return;
    }

    setIsPullingStrings(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${selectedPid}/strings`);
      if (resp.ok) {
        const data = await resp.json();
        const strings: string[] = data.strings || [];
        if (strings.length > 0) {
          setInput(strings.slice(0, 100).join('\n'));
          setStatusMessage(`Inserted ${Math.min(100, strings.length)} strings from PID ${selectedPid}`);
        } else {
          setStatusMessage(`No printable strings found for PID ${selectedPid}`);
        }
      } else {
        setStatusMessage(`Failed fetching strings for PID ${selectedPid}`);
      }
    } catch (err) {
      setStatusMessage(`Error pulling strings: ${err}`);
    } finally {
      setIsPullingStrings(false);
      setTimeout(() => setStatusMessage(null), 3500);
    }
  };

  if (!isOpen) return null;

  return createPortal(
    <>
      {/* Backdrop */}
      <div
        onClick={onClose}
        className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 transition-opacity animate-fade-in"
      />

      {/* Slide-out Drawer (Width: 640px) */}
      <div className="fixed top-0 right-0 bottom-0 w-full max-w-[680px] bg-[#0A0E17] border-l border-slate-800 shadow-2xl flex flex-col z-50 animate-slide-in">
        {/* Top Header */}
        <div className="py-3 px-4 border-b border-slate-800 flex items-center justify-between bg-[#060911]">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded bg-purple-500/15 text-purple-400 border border-purple-500/30">
              <Binary className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-sm text-slate-100 font-mono tracking-tight">
                  CyberChef Decoder Workbench
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40">
                  OFFLINE
                </span>
              </div>
              <p className="text-[10px] text-slate-400 font-mono">
                Multi-operation forensic decoder, deobfuscator, and regex extractor
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <kbd className="hidden sm:inline-block px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] font-mono text-slate-400">
              Ctrl+Shift+C
            </kbd>
            <button
              onClick={onClose}
              className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
              title="Close Drawer (Esc)"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Operation Toolbar */}
        <div className="p-3 bg-[#080C14] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 flex-1 min-w-[280px]">
            <label className="text-xs font-mono text-slate-400 shrink-0 font-medium">Operation:</label>
            <select
              value={operation}
              onChange={(e) => setOperation(e.target.value as CyberChefOperation)}
              className="w-full bg-slate-900 text-xs font-mono text-cyan-300 border border-slate-700 rounded px-2.5 py-1.5 focus:border-cyan-500 focus:outline-none cursor-pointer"
            >
              <optgroup label="Base64">
                <option value="base64_decode">From Base64 (Standard / URL-Safe)</option>
                <option value="base64_encode">To Base64</option>
              </optgroup>
              <optgroup label="Hex & Raw Bytes">
                <option value="hex_to_text">Hex to Text</option>
                <option value="text_to_hex">Text to Hex</option>
                <option value="hexdump">Generate Formatted Hexdump</option>
              </optgroup>
              <optgroup label="URL Encoding">
                <option value="url_decode">URL Decode</option>
                <option value="url_encode">URL Encode</option>
              </optgroup>
              <optgroup label="XOR & Ciphers">
                <option value="xor_single">XOR (Single Byte Key)</option>
                <option value="xor_bruteforce">XOR Brute Force (0x01-0xFF Auto-Score)</option>
                <option value="rot13">ROT13</option>
                <option value="caesar">Caesar Cipher (Custom Shift)</option>
              </optgroup>
              <optgroup label="Compression / Streams">
                <option value="gzip_decompress">Gzip Decompress</option>
                <option value="deflate_decompress">Deflate Decompress</option>
              </optgroup>
              <optgroup label="Search & Extraction">
                <option value="regex_extract">Regular Expression Extraction</option>
              </optgroup>
            </select>
          </div>

          {/* Quick Pull from active process button */}
          <button
            type="button"
            onClick={handlePullProcessStrings}
            disabled={isPullingStrings || !selectedPid}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded text-xs font-mono font-medium border transition-colors cursor-pointer ${
              selectedPid
                ? 'bg-indigo-500/15 hover:bg-indigo-500/25 border-indigo-500/40 text-indigo-300'
                : 'bg-slate-900 border-slate-800 text-slate-500 cursor-not-allowed'
            }`}
            title={selectedPid ? `Insert strings from selected PID ${selectedPid}` : 'Select a process to pull strings'}
          >
            <Cpu className="h-3.5 w-3.5 text-indigo-400" />
            <span>
              {isPullingStrings ? 'Pulling...' : selectedPid ? `Insert Strings (PID ${selectedPid})` : 'Insert Strings'}
            </span>
          </button>
        </div>

        {/* Dynamic Operation Parameters */}
        {(operation === 'xor_single' ||
          operation === 'caesar' ||
          operation === 'regex_extract' ||
          operation === 'base64_decode' ||
          operation === 'base64_encode') && (
          <div className="px-4 py-2 bg-slate-900/50 border-b border-slate-800/80 flex flex-wrap items-center gap-4 text-xs font-mono">
            {operation === 'xor_single' && (
              <div className="flex items-center gap-2">
                <label className="text-slate-400">XOR Key:</label>
                <input
                  type="text"
                  value={xorKey}
                  onChange={(e) => setXorKey(e.target.value)}
                  placeholder="0x5A or 90"
                  className="w-24 px-2 py-0.5 bg-slate-900 border border-slate-700 rounded text-amber-300 focus:outline-none focus:border-amber-400"
                />
              </div>
            )}

            {operation === 'caesar' && (
              <div className="flex items-center gap-2">
                <label className="text-slate-400">Shift (+/-):</label>
                <input
                  type="number"
                  min="-25"
                  max="25"
                  value={caesarShift}
                  onChange={(e) => setCaesarShift(parseInt(e.target.value, 10) || 0)}
                  className="w-20 px-2 py-0.5 bg-slate-900 border border-slate-700 rounded text-cyan-300 focus:outline-none"
                />
              </div>
            )}

            {(operation === 'base64_decode' || operation === 'base64_encode') && (
              <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isUrlSafeBase64}
                  onChange={(e) => setIsUrlSafeBase64(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-0"
                />
                <span>URL-safe alphabet (- and _)</span>
              </label>
            )}

            {operation === 'regex_extract' && (
              <>
                <div className="flex items-center gap-2 flex-1 min-w-[200px]">
                  <label className="text-slate-400">Pattern:</label>
                  <input
                    type="text"
                    value={regexPattern}
                    onChange={(e) => setRegexPattern(e.target.value)}
                    className="w-full px-2 py-0.5 bg-slate-900 border border-slate-700 rounded text-emerald-300 focus:outline-none"
                  />
                </div>
                <div className="flex items-center gap-1.5">
                  <label className="text-slate-400">Flags:</label>
                  <input
                    type="text"
                    value={regexFlags}
                    onChange={(e) => setRegexFlags(e.target.value)}
                    className="w-14 px-2 py-0.5 bg-slate-900 border border-slate-700 rounded text-cyan-300 focus:outline-none"
                  />
                </div>
              </>
            )}
          </div>
        )}

        {/* Status Flash Message */}
        {statusMessage && (
          <div className="px-4 py-1.5 bg-indigo-500/10 border-b border-indigo-500/20 text-indigo-300 font-mono text-[11px] flex items-center gap-1.5">
            <Sparkles className="h-3 w-3 text-indigo-400" />
            <span>{statusMessage}</span>
          </div>
        )}

        {/* Main Workspace (Input / Output Split) */}
        <div className="flex-1 flex flex-col p-4 gap-4 overflow-hidden">
          {/* Input Panel */}
          <div className="flex-1 flex flex-col min-h-[160px] bg-[#080C14] border border-slate-800 rounded-lg overflow-hidden shadow-sm">
            <div className="px-3 py-1.5 bg-slate-900/60 border-b border-slate-800 flex items-center justify-between text-xs font-mono">
              <span className="font-semibold text-slate-300 flex items-center gap-1.5">
                <Terminal className="h-3 w-3 text-cyan-400" />
                Input Payload
              </span>
              <div className="flex items-center gap-3">
                <span className="text-[10px] text-slate-500">{input.length} chars</span>
                <button
                  onClick={() => setInput('')}
                  disabled={!input}
                  className="text-slate-400 hover:text-rose-400 text-[10px] flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-40"
                  title="Clear input"
                >
                  <Trash2 className="h-3 w-3" />
                  <span>Clear</span>
                </button>
              </div>
            </div>
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Paste Base64, Hex string, shell script, or XOR ciphertext here..."
              className="flex-1 p-3 bg-transparent text-xs font-mono text-slate-100 placeholder-slate-600 resize-none focus:outline-none focus:ring-1 focus:ring-cyan-500/30 selection:bg-cyan-500/30 selection:text-white"
            />
          </div>

          {/* Pipeline Bridge Action */}
          <div className="flex items-center justify-center gap-3">
            <div className="h-px bg-slate-800 flex-1" />
            <button
              onClick={handleUseAsInput}
              disabled={!output || output.startsWith('[Error')}
              className="flex items-center gap-1.5 px-3 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 transition-colors shadow-sm cursor-pointer disabled:opacity-40"
              title="Use output as input for chained multi-stage decoding"
            >
              <ArrowRightLeft className="h-3 w-3 text-cyan-400" />
              <span>Use Output as Input</span>
            </button>
            <div className="h-px bg-slate-800 flex-1" />
          </div>

          {/* Output Panel */}
          <div className="flex-1 flex flex-col min-h-[160px] bg-[#080C14] border border-slate-800 rounded-lg overflow-hidden shadow-sm">
            <div className="px-3 py-1.5 bg-slate-900/60 border-b border-slate-800 flex items-center justify-between text-xs font-mono">
              <span className="font-semibold text-slate-300 flex items-center gap-1.5">
                <Sparkles className="h-3 w-3 text-purple-400" />
                Decoded Output
              </span>
              <div className="flex items-center gap-3">
                <span className="text-[10px] text-slate-500">{output.length} chars</span>
                <button
                  onClick={handleCopyOutput}
                  disabled={!output}
                  className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-slate-200 hover:text-white transition-colors cursor-pointer disabled:opacity-40"
                  title="Copy output to clipboard"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      <span className="text-emerald-400">Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3 text-cyan-400" />
                      <span>Copy Output</span>
                    </>
                  )}
                </button>
              </div>
            </div>
            <textarea
              readOnly
              value={output}
              placeholder="Decoded text or analysis output appears here..."
              className={`flex-1 p-3 bg-transparent text-xs font-mono resize-none focus:outline-none selection:bg-purple-500/30 selection:text-white ${
                output.startsWith('[Error') ? 'text-rose-400' : 'text-slate-100'
              }`}
            />
          </div>
        </div>
      </div>
    </>,
    document.body
  );
};

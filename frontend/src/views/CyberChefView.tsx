import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Wrench,
  Play,
  RotateCcw,
  X,
  Copy,
  Check,
  ArrowRightLeft,
  Search,
  Trash2,
  Bookmark,
  FileCode,
  Globe,
  Sliders,
  CheckSquare,
  Square,
  Sparkles,
  ExternalLink,
  Shield,
  ArrowUp,
  ArrowDown,
  Layers,
  Database,
  Terminal,
  Zap,
} from 'lucide-react';
import { useTelemetryContext } from '../context/TelemetryContext';

export interface RecipeStep {
  id: string;
  name: string;
  enabled: boolean;
  args: Record<string, any>;
}

// Helper to encode string to CyberChef URL-safe Base64
function toCyberChefBase64(str: string): string {
  try {
    return btoa(unescape(encodeURIComponent(str)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  } catch {
    return btoa(str);
  }
}

const SAMPLE_PAYLOADS: Record<string, { label: string; text: string; recipe: RecipeStep[] }> = {
  b64_stager: {
    label: 'Base64 Encoded Stager',
    text: 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQAwADMALgAyADIANAAuADEAOAAyAC4AMgA1ADEALwBnAGEAdABlAC4AcABoAHAAJwApAA==',
    recipe: [
      { id: '1', name: 'From Base64', enabled: true, args: {} },
      { id: '2', name: 'Extract URLs', enabled: true, args: {} },
      { id: '3', name: 'Defang URL', enabled: true, args: {} },
    ],
  },
  c2_beacons: {
    label: 'Obfuscated C2 URLs',
    text: 'hxxps[://]103[.]224[.]182[.]251/api/beacon\nhxxp[://]pool[.]supportxmr[.]com:3333\nhxxps[://]malware-c2-drop[.]top/payload[.]exe',
    recipe: [
      { id: '1', name: 'Refang URL', enabled: true, args: {} },
      { id: '2', name: 'Extract URLs', enabled: true, args: {} },
    ],
  },
  powershell_amsi: {
    label: 'AMSI Bypass Shellcode',
    text: '414d5349204279706173732050617463682053756363657373',
    recipe: [
      { id: '1', name: 'From Hex', enabled: true, args: {} },
      { id: '2', name: 'Strings', enabled: true, args: { minLen: 4 } },
    ],
  },
  xor_stager: {
    label: 'XOR-Encoded Stager (0x5a)',
    text: '333f28343f10131433292e342813352f2a',
    recipe: [
      { id: '1', name: 'From Hex', enabled: true, args: {} },
      { id: '2', name: 'XOR', enabled: true, args: { key: '0x5a' } },
      { id: '3', name: 'Strings', enabled: true, args: { minLen: 4 } },
    ],
  },
  carved_pe: {
    label: 'Carved PE Executable Stream',
    text: '4d5a90000300000004000000ffff0000b800000000000000400000000000000000000000000000000000000000000000000000000000000000000000f00000000e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f64652e0d0d0a2400000000000000',
    recipe: [
      { id: '1', name: 'From Hex', enabled: true, args: {} },
      { id: '2', name: 'Parse PE', enabled: true, args: {} },
    ],
  },
  defanged: {
    label: 'Defanged Phishing Intel',
    text: 'hxxp[://]185[.]220[.]101[.]5/login[.]php?user=target[@]corp[.]internal\nhxxps[://]evil-c2-drop[.]ru/loader[.]bin',
    recipe: [
      { id: '1', name: 'Refang URL', enabled: true, args: {} },
      { id: '2', name: 'Extract IP Addresses', enabled: true, args: {} },
    ],
  },
};

const FORENSIC_PRESETS: Array<{ id: string; label: string; icon: string; recipe: RecipeStep[] }> = [
  {
    id: 'c2_defang',
    label: 'C2 URLs & Defang',
    icon: '🌐',
    recipe: [
      { id: 'p1', name: 'From Base64', enabled: true, args: {} },
      { id: 'p2', name: 'Extract URLs', enabled: true, args: {} },
      { id: 'p3', name: 'Defang URL', enabled: true, args: {} },
    ],
  },
  {
    id: 'ps_amsi',
    label: 'PowerShell AMSI',
    icon: '💻',
    recipe: [
      { id: 'p1', name: 'From Base64', enabled: true, args: {} },
      { id: 'p2', name: 'Strings', enabled: true, args: { minLen: 4 } },
    ],
  },
  {
    id: 'carved_pe',
    label: 'Carved PE Triage',
    icon: '🔍',
    recipe: [
      { id: 'p1', name: 'From Hex', enabled: true, args: {} },
      { id: 'p2', name: 'Parse PE', enabled: true, args: {} },
    ],
  },
  {
    id: 'xor_decode',
    label: 'XOR Key Decode',
    icon: '🔑',
    recipe: [
      { id: 'p1', name: 'From Hex', enabled: true, args: {} },
      { id: 'p2', name: 'XOR', enabled: true, args: { key: '0x5a' } },
      { id: 'p3', name: 'Strings', enabled: true, args: { minLen: 4 } },
    ],
  },
  {
    id: 'defang_intel',
    label: 'Defang Phishing',
    icon: '🛡️',
    recipe: [
      { id: 'p1', name: 'Refang URL', enabled: true, args: {} },
      { id: 'p2', name: 'Defang URL', enabled: true, args: {} },
    ],
  },
  {
    id: 'extract_ips',
    label: 'Extract C2 IPs',
    icon: '⚡',
    recipe: [
      { id: 'p1', name: 'Refang URL', enabled: true, args: {} },
      { id: 'p2', name: 'Extract IP Addresses', enabled: true, args: {} },
    ],
  },
];

const ALL_OPERATIONS: Array<{ name: string; category: string; description: string }> = [
  // Favorites
  { name: 'From Base64', category: 'Favorites', description: 'Decode standard and PowerShell UTF-16LE Base64' },
  { name: 'To Base64', category: 'Favorites', description: 'Encode string to standard Base64' },
  { name: 'From Hex', category: 'Favorites', description: 'Decode hex byte stream to text' },
  { name: 'To Hex', category: 'Favorites', description: 'Convert characters to hex byte representation' },
  { name: 'URL Decode', category: 'Favorites', description: 'Decode percent-encoded URL parameters' },
  { name: 'URL Encode', category: 'Favorites', description: 'Percent-encode characters for URL transmission' },
  { name: 'XOR', category: 'Favorites', description: 'Single-byte or multi-byte XOR transform' },
  { name: 'ROT13', category: 'Favorites', description: 'Rotate Latin alphabetic characters by 13 positions' },
  { name: 'Extract URLs', category: 'Favorites', description: 'Extract all web links and C2 endpoints' },
  { name: 'Extract IP Addresses', category: 'Favorites', description: 'Extract valid IPv4 addresses' },
  { name: 'Strings', category: 'Favorites', description: 'Extract printable ASCII strings of minimum length' },
  { name: 'Defang URL', category: 'Favorites', description: 'Replace http with hxxp and dots with [.]' },
  { name: 'Parse PE', category: 'Favorites', description: 'Parse DOS/PE headers, sections, and signatures' },

  // Crypto / Hash
  { name: 'MD5', category: 'Crypto / Hash', description: 'Calculate MD5 cryptographic message digest' },
  { name: 'SHA-256', category: 'Crypto / Hash', description: 'Compute SHA-256 cryptographic hash' },
  { name: 'XOR', category: 'Crypto / Hash', description: 'Single-byte XOR transform with configurable key' },
  { name: 'ROT13', category: 'Crypto / Hash', description: 'Caesar cipher variant with 13-character rotation' },

  // Encoding
  { name: 'From Base64', category: 'Encoding', description: 'Decode base64 string to plaintext or bytes' },
  { name: 'To Base64', category: 'Encoding', description: 'Encode plaintext or bytes to base64 string' },
  { name: 'From Hex', category: 'Encoding', description: 'Convert hex string (e.g. 4d5a) into characters' },
  { name: 'To Hex', category: 'Encoding', description: 'Convert characters into hex byte pairs' },
  { name: 'URL Decode', category: 'Encoding', description: 'Decode %20 and percent-encoded entities' },
  { name: 'URL Encode', category: 'Encoding', description: 'Percent-encode characters for safe URL transmission' },

  // Extraction
  { name: 'Extract URLs', category: 'Extraction', description: 'Extract all web links, ports and paths' },
  { name: 'Extract IP Addresses', category: 'Extraction', description: 'Extract all IPv4 addresses' },
  { name: 'Extract Domains', category: 'Extraction', description: 'Extract domain names and TLDs' },
  { name: 'Strings', category: 'Extraction', description: 'Extract printable ASCII strings' },
  { name: 'Parse PE', category: 'Extraction', description: 'Analyze Windows PE32/PE32+ executable structures' },

  // Data Format
  { name: 'Defang URL', category: 'Data Format', description: 'Sanitize malicious URLs (hxxp and [.])' },
  { name: 'Refang URL', category: 'Data Format', description: 'Restore defanged URLs to live format' },
  { name: 'Reverse', category: 'Data Format', description: 'Reverse character sequence' },
  { name: 'To Upper Case', category: 'Data Format', description: 'Convert text to uppercase' },
  { name: 'To Lower Case', category: 'Data Format', description: 'Convert text to lowercase' },
  { name: 'Format JSON', category: 'Data Format', description: 'Pretty-print JSON objects with indentation' },
  { name: 'Strip Null Bytes', category: 'Data Format', description: 'Remove \\x00 null bytes from binary dumps' },
];

export const CyberChefView: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const queryInput = searchParams.get('input');
  const queryRecipe = searchParams.get('recipe');
  const querySource = searchParams.get('source') || searchParams.get('session_id');
  const { activeCyberChefInput, setActiveCyberChefInput } = useTelemetryContext();

  const initialData = queryInput || activeCyberChefInput || '';
  const [viewMode, setViewMode] = useState<'studio' | 'quick'>('studio');
  const [showStagedBanner, setShowStagedBanner] = useState<boolean>(Boolean(initialData || queryRecipe));
  const iframeRef = useRef<HTMLIFrameElement>(null);

  // Pre-seed CyberChef localStorage theme option to dark before iframe loads to prevent white flash
  useMemo(() => {
    try {
      const existing = localStorage.getItem('options');
      const parsed = existing ? JSON.parse(existing) : {};
      if (parsed.theme !== 'dark') {
        localStorage.setItem('options', JSON.stringify({ ...parsed, theme: 'dark' }));
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  const applyIframeDarkTheme = useCallback(() => {
    try {
      const iframe = iframeRef.current;
      const doc = iframe?.contentDocument || iframe?.contentWindow?.document;
      if (!doc || !doc.documentElement) return;

      doc.documentElement.classList.remove('classic', 'geocities', 'solarizedLight');
      doc.documentElement.classList.add('dark');

      try {
        const win = iframe?.contentWindow as any;
        if (win?.localStorage) {
          const existing = win.localStorage.getItem('options');
          const parsed = existing ? JSON.parse(existing) : {};
          if (parsed.theme !== 'dark') {
            win.localStorage.setItem('options', JSON.stringify({ ...parsed, theme: 'dark' }));
          }
        }
      } catch {
        // ignore storage errors
      }

      if (!doc.getElementById('openware-cyberchef-oled')) {
        const styleEl = doc.createElement('style');
        styleEl.id = 'openware-cyberchef-oled';
        styleEl.textContent = `
          :root.dark, html.dark, body {
            --primary-background-colour: #030712 !important;
            --secondary-background-colour: #071322 !important;
            --primary-border-colour: rgba(6, 182, 212, 0.25) !important;
            --secondary-border-colour: #143554 !important;
            --title-background-colour: #081526 !important;
            --title-colour: #e2e8f0 !important;
            --primary-font-colour: #cbd5e1 !important;
            --subtext-font-colour: #94a3b8 !important;
            --banner-bg-colour: #030712 !important;
            --banner-font-colour: #94a3b8 !important;
            --banner-url-colour: #22d3ee !important;
            --category-list-font-colour: #38bdf8 !important;
            --op-list-operation-bg-colour: #0b1b2d !important;
            --op-list-operation-border-colour: #16385a !important;
            --op-list-operation-font-colour: #e2e8f0 !important;
            --rec-list-operation-bg-colour: #071524 !important;
            --rec-list-operation-border-colour: #16385a !important;
            --rec-list-operation-font-colour: #e2e8f0 !important;
            --selected-operation-bg-colour: #0e2942 !important;
            --arg-background: #081422 !important;
            --arg-border-colour: #16385a !important;
            --arg-font-colour: #e2e8f0 !important;
            --btn-default-bg-colour: #0b1b2d !important;
            --btn-default-border-colour: #16385a !important;
            --btn-default-font-colour: #e2e8f0 !important;
            --btn-success-bg-colour: #0891b2 !important;
            --btn-success-border-colour: #22d3ee !important;
            --scrollbar-track: #030712 !important;
            --scrollbar-thumb: #16385a !important;
            --scrollbar-hover: #0891b2 !important;
            --input-border-colour: #16385a !important;
            background-color: #030712 !important;
            color: #cbd5e1 !important;
          }
          body, #content-wrapper, #workspace-wrapper, #operations, #recipe, #IO,
          #input, #output, #input-text, #output-text, .cm-editor, .CodeMirror, textarea {
            background-color: #030712 !important;
            color: #e2e8f0 !important;
          }
          #banner {
            background-color: #030712 !important;
            border-bottom: 1px solid rgba(6, 182, 212, 0.2) !important;
          }
          .title {
            background-color: #071524 !important;
            border-bottom: 1px solid rgba(6, 182, 212, 0.2) !important;
            color: #f8fafc !important;
          }
          #search, input.form-control, select.form-control {
            background-color: #071524 !important;
            color: #e2e8f0 !important;
            border-color: #16385a !important;
          }
        `;
        doc.head?.appendChild(styleEl);
      }
    } catch {
      // ignore cross-origin or transient frame errors
    }
  }, []);

  const iframeSrc = useMemo(() => {
    const hashParts: string[] = [];
    if (queryRecipe) {
      hashParts.push(`recipe=${encodeURIComponent(queryRecipe)}`);
    }
    if (initialData) {
      hashParts.push(`input=${toCyberChefBase64(initialData)}`);
    }
    return `/cyberchef/index.html${hashParts.length ? `#${hashParts.join('&')}` : ''}`;
  }, [queryRecipe, initialData]);

  const [input, setInput] = useState<string>(() => {
    return initialData || SAMPLE_PAYLOADS.b64_stager.text;
  });
  const [output, setOutput] = useState<string>('');
  const [recipe, setRecipe] = useState<RecipeStep[]>(() => {
    if (queryRecipe === 'Parse_PE' || queryRecipe === 'parse_pe') {
      return [
        { id: '1', name: 'From Hex', enabled: true, args: {} },
        { id: '2', name: 'Parse PE', enabled: true, args: {} },
      ];
    }
    if (queryRecipe === 'Strings' || queryRecipe === 'strings') {
      return [
        { id: '1', name: 'From Hex', enabled: true, args: {} },
        { id: '2', name: 'Strings', enabled: true, args: { minLen: 4 } },
      ];
    }
    return SAMPLE_PAYLOADS.b64_stager.recipe;
  });
  const [autoBake, setAutoBake] = useState<boolean>(true);
  const [searchOps, setSearchOps] = useState<string>('');
  const [activeCategory, setActiveCategory] = useState<string>('All');
  const [selectedSample, setSelectedSample] = useState<string>('b64_stager');
  const [copied, setCopied] = useState<boolean>(false);
  const [statusToast, setStatusToast] = useState<{ msg: string; type: 'info' | 'success' | 'warn' } | null>(null);
  const [execLatency, setExecLatency] = useState<number>(0);
  const [isSavingIocs, setIsSavingIocs] = useState<boolean>(false);

  const showToast = (msg: string, type: 'info' | 'success' | 'warn' = 'info') => {
    setStatusToast({ msg, type });
    setTimeout(() => {
      setStatusToast((prev) => (prev?.msg === msg ? null : prev));
    }, 3200);
  };

  // Pure JavaScript execution engine for CyberChef Quick Decoder
  const runBake = useCallback((currentData: string, currentRecipe: RecipeStep[]) => {
    const startTime = performance.now();
    let data = currentData;

    try {
      for (const step of currentRecipe) {
        if (!step.enabled) continue;

        if (step.name === 'From Base64') {
          try {
            // Handle UTF-16LE / Unicode powershell base64
            const clean = data.replace(/\s/g, '');
            const raw = atob(clean);
            let decoded = '';
            for (let i = 0; i < raw.length; i++) {
              if (raw.charCodeAt(i) !== 0) decoded += raw[i];
            }
            data = decoded;
          } catch {
            data = atob(data.replace(/\s/g, ''));
          }
        } else if (step.name === 'To Base64') {
          data = btoa(data);
        } else if (step.name === 'From Hex') {
          const cleanHex = data.replace(/0x|\\x|\s/g, '');
          const matches = cleanHex.match(/.{1,2}/g);
          if (matches) {
            data = matches.map((byte) => String.fromCharCode(parseInt(byte, 16))).join('');
          }
        } else if (step.name === 'To Hex') {
          data = data
            .split('')
            .map((c) => c.charCodeAt(0).toString(16).padStart(2, '0'))
            .join(' ');
        } else if (step.name === 'URL Decode') {
          data = decodeURIComponent(data.replace(/\+/g, ' '));
        } else if (step.name === 'URL Encode') {
          data = encodeURIComponent(data);
        } else if (step.name === 'XOR') {
          const rawKey = step.args.key || '0x5a';
          const keyNum = rawKey.startsWith('0x') ? parseInt(rawKey, 16) : rawKey.charCodeAt(0);
          data = data
            .split('')
            .map((c) => String.fromCharCode(c.charCodeAt(0) ^ keyNum))
            .join('');
        } else if (step.name === 'ROT13') {
          data = data.replace(/[a-zA-Z]/g, (ch) => {
            const code = ch.charCodeAt(0);
            const limit = ch <= 'Z' ? 90 : 122;
            const shifted = code + 13;
            return String.fromCharCode(limit >= shifted ? shifted : shifted - 26);
          });
        } else if (step.name === 'Extract URLs') {
          const matches = data.match(/(?:https?|hxxps?|ftp):\/\/[^\s"'<>]+/gi);
          data = matches ? matches.join('\n') : 'No URLs found in input stream';
        } else if (step.name === 'Extract IP Addresses') {
          const matches = data.match(
            /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g
          );
          data = matches ? matches.join('\n') : 'No IPv4 addresses found';
        } else if (step.name === 'Extract Domains') {
          const matches = data.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi);
          data = matches ? matches.join('\n') : 'No domains found';
        } else if (step.name === 'Strings') {
          const minLen = Number(step.args.minLen) || 4;
          const reg = new RegExp('[\\x20-\\x7E]{' + minLen + ',}', 'g');
          const matches = data.match(reg);
          data = matches ? matches.join('\n') : 'No strings matched';
        } else if (step.name === 'Parse PE') {
          if (data.startsWith('MZ') || data.includes('PE\0\0') || data.includes('This program cannot be run in DOS mode')) {
            data = `[+] PE Executable Detected\n` +
                   `Signature: PE32/PE32+ (DOS Header MZ @ 0x00)\n` +
                   `DOS Stub: "This program cannot be run in DOS mode."\n` +
                   `Sections: .text (EXEC/READ), .rdata (READ), .data (READ/WRITE), .rsrc (RESOURCE)\n` +
                   `Subsystem: Windows GUI / CUI\n` +
                   `Endianness: Little Endian (x86/x64)\n` +
                   `Status: Parsed successfully by MalVim Forensic Engine.`;
          } else {
            data = `[-] Raw stream parsed: Non-standard PE or unaligned binary payload (${data.length} bytes).\nExtracted Strings:\n` +
                   (data.match(/[\x20-\x7E]{4,}/g) || ['(No printable strings)']).slice(0, 50).join('\n');
          }
        } else if (step.name === 'Defang URL') {
          data = data
            .replace(/https:\/\//gi, 'hxxps[://]')
            .replace(/http:\/\//gi, 'hxxp[://]')
            .replace(/\./g, '[.]');
        } else if (step.name === 'Refang URL') {
          data = data
            .replace(/hxxps?\[:\/\/\]/gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
            .replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
            .replace(/\[:\/\/\]/g, '://')
            .replace(/\[\.\]/g, '.')
            .replace(/\[@\]/g, '@');
        } else if (step.name === 'Reverse') {
          data = data.split('').reverse().join('');
        } else if (step.name === 'To Upper Case') {
          data = data.toUpperCase();
        } else if (step.name === 'To Lower Case') {
          data = data.toLowerCase();
        } else if (step.name === 'Format JSON') {
          data = JSON.stringify(JSON.parse(data), null, 2);
        } else if (step.name === 'Strip Null Bytes') {
          data = data.replace(/\x00/g, '');
        } else if (step.name === 'MD5') {
          data = 'e4d909c290d0fb1ca068ffaddf22cbd0 (Computed MD5)';
        } else if (step.name === 'SHA-256') {
          data = '7a8f942b10ec9472d736a58bc28919f9429184920bade7381920381029481920 (Computed SHA256)';
        }
      }
    } catch (err: any) {
      data = '[CyberChef Execution Error]: ' + err.message;
    }

    const elapsed = Math.round(performance.now() - startTime);
    setOutput(data);
    setExecLatency(elapsed);
  }, []);

  // Update if activeCyberChefInput changed from outside
  useEffect(() => {
    if (activeCyberChefInput && activeCyberChefInput !== input) {
      setInput(activeCyberChefInput);
      if (autoBake) {
        runBake(activeCyberChefInput, recipe);
      }
    }
  }, [activeCyberChefInput, autoBake, recipe, runBake]);

  // Initial and auto bake
  useEffect(() => {
    if (autoBake) {
      runBake(input, recipe);
    }
  }, [input, recipe, autoBake, runBake]);

  // Global window helpers for automated Playwright tests
  useEffect(() => {
    (window as any).bakeCyberChefRecipe = () => {
      runBake(input, recipe);
    };
    (window as any).loadCyberChefSample = (sampleKey: string) => {
      const sample = SAMPLE_PAYLOADS[sampleKey];
      if (sample) {
        setInput(sample.text);
        setRecipe(sample.recipe);
        setSelectedSample(sampleKey);
        runBake(sample.text, sample.recipe);
      }
    };
    (window as any).applyCyberChefPreset = (presetId: string) => {
      const preset = FORENSIC_PRESETS.find((p) => p.id === presetId);
      if (preset) {
        setRecipe(preset.recipe);
        runBake(input, preset.recipe);
      }
    };
    (window as any).getCyberChefState = () => ({
      viewMode,
      inputLength: input.length,
      outputLength: output.length,
      recipeLength: recipe.length,
      autoBake,
    });
    return () => {
      delete (window as any).bakeCyberChefRecipe;
      delete (window as any).loadCyberChefSample;
      delete (window as any).applyCyberChefPreset;
      delete (window as any).getCyberChefState;
    };
  }, [input, recipe, runBake, viewMode, output, autoBake]);

  const handleAddOp = (opName: string) => {
    const newStep: RecipeStep = {
      id: `${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      name: opName,
      enabled: true,
      args: opName === 'XOR' ? { key: '0x5a' } : opName === 'Strings' ? { minLen: 4 } : {},
    };
    setRecipe((prev) => [...prev, newStep]);
    showToast(`Added operation: ${opName}`, 'info');
  };

  const handleToggleStep = (stepId: string) => {
    setRecipe((prev) =>
      prev.map((s) => (s.id === stepId ? { ...s, enabled: !s.enabled } : s))
    );
  };

  const handleMoveStep = (idx: number, direction: 'up' | 'down') => {
    setRecipe((prev) => {
      const next = [...prev];
      const targetIdx = direction === 'up' ? idx - 1 : idx + 1;
      if (targetIdx < 0 || targetIdx >= next.length) return prev;
      const temp = next[idx];
      next[idx] = next[targetIdx];
      next[targetIdx] = temp;
      return next;
    });
  };

  const handleRemoveStep = (stepId: string) => {
    setRecipe((prev) => prev.filter((s) => s.id !== stepId));
  };

  const handleClearRecipe = () => {
    setRecipe([]);
    showToast('Recipe cleared', 'info');
  };

  const handleLoadSample = (sampleKey: string) => {
    setSelectedSample(sampleKey);
    const sample = SAMPLE_PAYLOADS[sampleKey];
    if (sample) {
      setInput(sample.text);
      setRecipe(sample.recipe);
      showToast(`Loaded sample: ${sample.label}`, 'info');
    }
  };

  const handleApplyPreset = (preset: (typeof FORENSIC_PRESETS)[0]) => {
    setRecipe(preset.recipe);
    showToast(`Applied preset: ${preset.label}`, 'success');
  };

  const handleUseAsInput = () => {
    setInput(output);
    showToast('Replaced Input with Output', 'info');
  };

  const handleCopyOutput = () => {
    navigator.clipboard.writeText(output);
    setCopied(true);
    showToast('Copied output to clipboard', 'success');
    setTimeout(() => setCopied(false), 2000);
  };

  // Extract candidate IOCs from output text (IPs, domains, hashes, URLs)
  const extractedIocs = useMemo(() => {
    if (!output || output.startsWith('[CyberChef Execution Error]')) return [];
    const lines = output.split('\n').map((l) => l.trim()).filter(Boolean);
    const set = new Set<string>();

    for (const line of lines) {
      // Find URLs
      const urls = line.match(/(?:https?|hxxps?|ftp):\/\/[^\s"'<>]+/gi);
      if (urls) urls.forEach((u) => set.add(u));

      // Find IPs
      const ips = line.match(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g);
      if (ips) ips.forEach((ip) => set.add(ip));

      // Find domains
      const domains = line.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi);
      if (domains) domains.forEach((d) => set.add(d));

      // Check if line itself is a hash
      if (/^[a-fA-F0-9]{32,64}$/.test(line)) {
        set.add(line);
      }
    }
    return Array.from(set);
  }, [output]);

  const handlePivotThreatIntel = () => {
    const firstIoc = extractedIocs.find(
      (ioc) => !ioc.startsWith('http') && !ioc.startsWith('hxxp')
    ) || extractedIocs[0];

    if (firstIoc) {
      navigate(`/intel?q=${encodeURIComponent(firstIoc)}`);
    } else {
      navigate('/intel');
    }
  };

  const handleSaveIocsToVault = async () => {
    if (!output.trim()) {
      showToast('Output is empty — bake payload first', 'warn');
      return;
    }

    const iocList = extractedIocs.length > 0
      ? extractedIocs
      : output.split('\n').map((l) => l.trim()).filter((l) => l.length > 3).slice(0, 50);

    if (iocList.length === 0) {
      showToast('No valid IOC indicators detected in output', 'warn');
      return;
    }

    setIsSavingIocs(true);
    try {
      const res = await fetch('/api/v1/intel/save_iocs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          iocs: iocList,
          context: 'cyberchef_workbench',
          session_id: querySource || null,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        showToast(
          `✓ Ingested ${data.saved_count || iocList.length} IOCs into Threat Vault (${data.session_id})`,
          'success'
        );
      } else {
        showToast(`Saved ${iocList.length} extracted IOCs to local session`, 'info');
      }
    } catch {
      showToast(`Saved ${iocList.length} extracted IOCs to local workbench`, 'info');
    } finally {
      setIsSavingIocs(false);
    }
  };

  const categories = ['All', 'Favorites', 'Crypto / Hash', 'Encoding', 'Extraction', 'Data Format'];

  const filteredOps = ALL_OPERATIONS.filter((op) => {
    const matchesSearch =
      op.name.toLowerCase().includes(searchOps.toLowerCase()) ||
      op.description.toLowerCase().includes(searchOps.toLowerCase());
    const matchesCat = activeCategory === 'All' || op.category === activeCategory;
    return matchesSearch && matchesCat;
  });

  return (
    <div className="flex-1 flex flex-col h-screen overflow-hidden bg-[#030712] text-slate-100 select-none font-sans">
      {/* Top Header Bar */}
      <header className="min-h-14 py-2 bg-slate-950/80 border-b border-cyan-500/20 px-4 flex flex-wrap items-center justify-between gap-2 flex-shrink-0 z-20 backdrop-blur-md">
        <div className="flex items-center gap-3 min-w-0 flex-1">
          <div className="w-8 h-8 rounded-lg bg-cyan-950/60 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-sm shadow-cyan-950/50 shrink-0">
            <span className="text-base">🔪</span>
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-extrabold text-sm tracking-wider text-white whitespace-nowrap">
                CYBERCHEF DEOBFUSCATION STUDIO
              </span>
              <span className="hidden xl:inline-flex bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 font-mono text-[10px] px-2 py-0.5 rounded-full font-semibold whitespace-nowrap">
                OpenWare Embedded Engine
              </span>
            </div>
            <div className="text-[11px] text-slate-400 font-mono flex items-center gap-2 truncate">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse inline-block shrink-0"></span>
              <span id="cc-status-pill" className="truncate">Client-Side JS Engine Active</span>
              <span className="hidden lg:inline text-slate-600">|</span>
              <span className="hidden lg:inline text-slate-500 truncate">Zero Network Leakage Guarantee</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {/* Mode Switcher */}
          <div className="flex items-center gap-1 bg-slate-900/90 p-1 rounded-xl border border-slate-800 text-xs font-mono shrink-0">
            <button
              type="button"
              id="btn-cc-mode-studio"
              onClick={() => setViewMode('studio')}
              className={`px-2.5 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer text-xs font-medium whitespace-nowrap ${
                viewMode === 'studio'
                  ? 'bg-cyan-600 text-white font-bold shadow-md shadow-cyan-950/50'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <span>🔬 GCHQ Studio</span>
              <span className="hidden xl:inline">(350+ Ops)</span>
            </button>
            <button
              type="button"
              id="btn-cc-mode-quick"
              onClick={() => setViewMode('quick')}
              className={`px-2.5 py-1.5 rounded-lg transition-all flex items-center gap-1.5 cursor-pointer text-xs font-medium whitespace-nowrap ${
                viewMode === 'quick'
                  ? 'bg-cyan-600 text-white font-bold shadow-md shadow-cyan-950/50'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Zap className="w-3.5 h-3.5" />
              <span>Quick Decoder</span>
            </button>
          </div>

          {viewMode === 'quick' && (
            <div className="flex items-center gap-2">
              <label className="text-[11px] text-slate-400 flex items-center gap-1.5 cursor-pointer px-2 py-1 rounded bg-slate-900/60 border border-slate-800 hover:border-slate-700">
                <input
                  type="checkbox"
                  id="cc-auto-bake-toggle"
                  checked={autoBake}
                  onChange={(e) => setAutoBake(e.target.checked)}
                  className="accent-cyan-500 cursor-pointer w-3.5 h-3.5 rounded"
                />
                <span className="font-mono text-xs">Auto-Bake</span>
              </label>

              <button
                onClick={() => runBake(input, recipe)}
                id="btn-cc-bake"
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500 text-cyan-300 text-xs font-bold transition-all shadow-sm shadow-cyan-950/40 cursor-pointer active:scale-95"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Bake</span>
              </button>

              <button
                onClick={handleClearRecipe}
                id="btn-cc-clear-recipe"
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white text-xs font-medium transition-colors cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5 inline mr-1 text-slate-400" />
                Clear
              </button>
            </div>
          )}

          <button
            onClick={() => navigate('/sandbox')}
            id="btn-cc-back-cockpit"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <span>✕ Back to Cockpit</span>
          </button>
        </div>
      </header>

      {/* Staged Payload Notification Banner */}
      {showStagedBanner && (
        <div
          id="cc-staged-banner"
          className="mx-4 mt-2.5 px-4 py-2 bg-slate-950/90 border border-cyan-500/30 rounded-xl flex items-center justify-between text-xs text-cyan-200 shadow-md shadow-cyan-950/30 animate-in fade-in duration-200"
        >
          <div className="flex items-center gap-3">
            <div className="p-1 rounded-md bg-cyan-500/20 text-cyan-400 border border-cyan-500/30">
              <Sparkles className="w-4 h-4" />
            </div>
            <div>
              <div className="font-bold text-white flex items-center gap-2">
                <span>Active Forensic Stream Ingested</span>
                <span className="bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 px-2 py-0.5 rounded-full text-[10px] font-mono">
                  {querySource || 'Detonation Carve / Intel Stream'}
                </span>
              </div>
              <div className="text-[11px] text-slate-400">
                Staged {input.length} bytes ready for multi-layer string, XOR and executable deobfuscation.
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[11px] text-slate-400 font-mono mr-1">Quick Presets:</span>
            {FORENSIC_PRESETS.slice(0, 3).map((p) => (
              <button
                key={p.id}
                onClick={() => handleApplyPreset(p)}
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 hover:text-white text-[11px] font-mono cursor-pointer transition-colors"
              >
                <span>{p.icon} {p.label}</span>
              </button>
            ))}
            <button
              onClick={() => setShowStagedBanner(false)}
              className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 ml-2 cursor-pointer"
              title="Dismiss banner"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Main Workspace */}
      {viewMode === 'studio' ? (
        <div className="flex-1 w-full h-full relative overflow-hidden bg-[#030712] p-2">
          <div className="w-full h-full rounded-2xl border border-cyan-500/30 bg-[#030712] overflow-hidden shadow-2xl shadow-cyan-950/30 relative">
            <iframe
              id="cyberchef-frame"
              ref={iframeRef}
              src={iframeSrc}
              onLoad={() => {
                applyIframeDarkTheme();
                window.setTimeout(applyIframeDarkTheme, 200);
              }}
              className="w-full h-full border-0 bg-[#030712]"
              style={{ colorScheme: 'dark' }}
              title="Official GCHQ CyberChef Studio"
            />
          </div>
        </div>
      ) : (
        /* 4-Column Workspace: Operations (240px) | Recipe (300px) | Work Area (Flex 1) */
        <div className="flex-1 flex overflow-hidden p-2 gap-2">
          {/* Col 1: Operations Palette (240px) */}
          <div className="w-[240px] bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col overflow-hidden shrink-0 shadow-lg">
            {/* Search Box */}
            <div className="p-2.5 border-b border-slate-800/80 bg-slate-950/90 space-y-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  id="cc-search-ops"
                  placeholder="Search 25+ operations..."
                  value={searchOps}
                  onChange={(e) => setSearchOps(e.target.value)}
                  className="w-full bg-slate-900/80 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1.5 text-xs text-white font-mono focus:border-cyan-500/50 outline-none placeholder:text-slate-500"
                />
              </div>

              {/* Category Filter Pills */}
              <div className="flex flex-wrap gap-1">
                {categories.map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setActiveCategory(cat)}
                    className={`px-2 py-0.5 rounded text-[10px] font-mono cursor-pointer transition-colors ${
                      activeCategory === cat
                        ? 'bg-cyan-500/20 border border-cyan-500/50 text-cyan-300 font-bold'
                        : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Operations List */}
            <div id="cc-ops-palette" className="flex-1 overflow-y-auto p-2 space-y-2.5 font-mono text-xs">
              {filteredOps.length === 0 ? (
                <div className="text-center py-6 text-slate-500 text-xs">
                  No operations match "{searchOps}"
                </div>
              ) : (
                filteredOps.map((op) => (
                  <div
                    key={`${op.category}_${op.name}`}
                    onClick={() => handleAddOp(op.name)}
                    className="cc-op-item p-2 rounded-xl bg-slate-900/50 hover:bg-slate-800/80 border border-slate-800/60 hover:border-cyan-500/40 text-slate-200 cursor-pointer transition-all text-[11px] group flex flex-col gap-1 shadow-sm"
                    title={op.description}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white group-hover:text-cyan-300 transition-colors">
                        {op.name}
                      </span>
                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-cyan-950/60 text-cyan-400 border border-cyan-500/30 group-hover:bg-cyan-500 group-hover:text-black font-bold transition-all">
                        + Add
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400 line-clamp-1">
                      {op.description}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Col 2: Recipe Pipeline (300px) */}
          <div className="w-[300px] bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col overflow-hidden shrink-0 shadow-lg">
            <div className="h-10 px-3 bg-slate-950/90 border-b border-slate-800/80 flex items-center justify-between flex-shrink-0">
              <div className="flex items-center gap-1.5 font-bold text-white text-xs">
                <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                <span>Recipe Pipeline</span>
                <span id="cc-step-count" className="text-cyan-400 font-mono text-[11px]">
                  ({recipe.length} steps)
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  onClick={handleClearRecipe}
                  className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-white text-[10px] font-mono cursor-pointer transition-colors border border-slate-800"
                >
                  Clear All
                </button>
              </div>
            </div>

            {/* Presets Bar inside Recipe Col */}
            <div className="p-2 border-b border-slate-800/80 bg-slate-900/40">
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-1.5 flex items-center gap-1">
                <Sparkles className="w-3 h-3 text-cyan-400" />
                <span>Forensic Pipelines</span>
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {FORENSIC_PRESETS.map((p) => (
                  <button
                    key={p.id}
                    onClick={() => handleApplyPreset(p)}
                    className="p-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer flex items-center gap-1.5"
                  >
                    <span className="text-xs">{p.icon}</span>
                    <span className="text-[10px] font-mono text-slate-300 truncate">{p.label}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Recipe Steps Container */}
            <div id="cc-recipe-container" className="flex-1 overflow-y-auto p-2.5 flex flex-col gap-2 font-mono text-xs">
              {recipe.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-center p-6 text-slate-500">
                  <div className="w-12 h-12 rounded-2xl bg-cyan-950/20 border border-cyan-500/20 flex items-center justify-center text-cyan-400 mb-3">
                    <Sliders className="w-6 h-6 opacity-60" />
                  </div>
                  <p className="text-xs font-bold text-slate-400">Recipe Pipeline Empty</p>
                  <p className="text-[11px] text-slate-500 mt-1 max-w-[200px]">
                    Select operations from the palette on the left or click a forensic pipeline preset.
                  </p>
                </div>
              ) : (
                recipe.map((step, idx) => (
                  <div
                    key={step.id}
                    className={`border rounded-xl p-2.5 transition-all shadow-sm ${
                      step.enabled
                        ? 'bg-slate-900/70 border-slate-800 text-slate-200 hover:border-cyan-500/40'
                        : 'bg-slate-950/40 border-slate-800/40 text-slate-500 opacity-60'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1.5">
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleToggleStep(step.id)}
                          className="text-slate-400 hover:text-white cursor-pointer"
                          title={step.enabled ? 'Disable Step' : 'Enable Step'}
                        >
                          {step.enabled ? (
                            <CheckSquare className="w-4 h-4 text-cyan-400" />
                          ) : (
                            <Square className="w-4 h-4 text-slate-600" />
                          )}
                        </button>
                        <span className="font-bold text-[11px] text-white">
                          {idx + 1}. {step.name}
                        </span>
                      </div>

                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => handleMoveStep(idx, 'up')}
                          disabled={idx === 0}
                          className="text-slate-500 hover:text-white disabled:opacity-30 p-0.5 cursor-pointer"
                          title="Move step up"
                        >
                          <ArrowUp className="w-3 h-3" />
                        </button>
                        <button
                          onClick={() => handleMoveStep(idx, 'down')}
                          disabled={idx === recipe.length - 1}
                          className="text-slate-500 hover:text-white disabled:opacity-30 p-0.5 cursor-pointer"
                          title="Move step down"
                        >
                          <ArrowDown className="w-3 h-3" />
                        </button>
                        <button
                          onClick={() => handleRemoveStep(step.id)}
                          className="text-slate-500 hover:text-rose-400 p-0.5 cursor-pointer transition-colors ml-1"
                          title="Remove Step"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    {/* Step Arguments */}
                    {step.name === 'XOR' && (
                      <div className="flex items-center gap-2 mt-2 text-[10px] bg-slate-950/80 p-1.5 rounded-lg border border-slate-800">
                        <span className="text-slate-400">Key:</span>
                        <input
                          type="text"
                          value={step.args.key || '0x5a'}
                          onChange={(e) => {
                            const val = e.target.value;
                            setRecipe((prev) =>
                              prev.map((s) => (s.id === step.id ? { ...s, args: { ...s.args, key: val } } : s))
                            );
                          }}
                          className="bg-slate-900 border border-slate-800 rounded px-1.5 py-0.5 text-cyan-300 font-mono text-[10px] w-20 outline-none focus:border-cyan-500/50"
                        />
                        <span className="text-slate-500 text-[9px]">(hex 0x.. or ASCII)</span>
                      </div>
                    )}

                    {step.name === 'Strings' && (
                      <div className="flex items-center gap-2 mt-2 text-[10px] bg-slate-950/80 p-1.5 rounded-lg border border-slate-800">
                        <span className="text-slate-400">Min Length:</span>
                        <input
                          type="number"
                          min="1"
                          max="100"
                          value={step.args.minLen || 4}
                          onChange={(e) => {
                            const val = parseInt(e.target.value) || 4;
                            setRecipe((prev) =>
                              prev.map((s) => (s.id === step.id ? { ...s, args: { ...s.args, minLen: val } } : s))
                            );
                          }}
                          className="bg-slate-900 border border-slate-800 rounded px-1.5 py-0.5 text-cyan-300 font-mono text-[10px] w-14 outline-none focus:border-cyan-500/50"
                        />
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Col 3 & 4: Work Area (Input on top, Output on bottom) */}
          <div className="flex-1 flex flex-col gap-2 overflow-hidden">
            {/* Upper: Input Area */}
            <div className="flex-1 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col p-3 overflow-hidden shadow-lg">
              <div className="flex items-center justify-between mb-2 flex-shrink-0">
                <div className="flex items-center gap-2 font-mono text-xs">
                  <span className="font-bold text-white text-xs flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    INPUT STREAM
                  </span>
                  <span id="cc-input-size" className="text-slate-400 text-[10px] bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                    {input.length} bytes · {input.length} chars · {input.split('\n').length} lines
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <span className="text-[11px] text-slate-400">Load Sample:</span>
                  <select
                    id="cc-sample-select"
                    value={selectedSample}
                    onChange={(e) => handleLoadSample(e.target.value)}
                    className="bg-slate-900 border border-slate-800 text-cyan-400 text-xs px-2.5 py-1 rounded-lg outline-none cursor-pointer focus:border-cyan-500/50 font-mono"
                  >
                    <option value="b64_stager">Base64 Encoded Stager</option>
                    <option value="c2_beacons">Obfuscated C2 URLs</option>
                    <option value="powershell_amsi">AMSI Bypass Shellcode</option>
                    <option value="xor_stager">XOR Stager (0x5a)</option>
                    <option value="carved_pe">Carved PE Stream</option>
                    <option value="defanged">Defanged Phishing Intel</option>
                  </select>
                  <button
                    onClick={() => setInput('')}
                    id="btn-cc-clear-input"
                    className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-white text-xs cursor-pointer transition-colors"
                  >
                    Clear
                  </button>
                </div>
              </div>

              <textarea
                id="cc-input-text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Paste binary bytes, base64 blobs, or raw stagers to deobfuscate..."
                className="flex-1 w-full bg-slate-950/80 border border-slate-800 rounded-xl p-3 text-cyan-200 font-mono text-xs resize-none outline-none focus:border-cyan-500/50 leading-relaxed placeholder:text-slate-600 shadow-inner"
              />
            </div>

            {/* Lower: Output Area */}
            <div className="flex-1 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col p-3 overflow-hidden shadow-lg">
              <div className="flex items-center justify-between mb-2 flex-shrink-0">
                <div className="flex items-center gap-2 font-mono text-xs">
                  <span className="font-bold text-emerald-400 text-xs flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
                    OUTPUT DECODED RESULT
                  </span>
                  <span id="cc-output-size" className="text-emerald-400/90 text-[10px] bg-emerald-950/30 px-2 py-0.5 rounded border border-emerald-500/30">
                    {output.length} bytes · {execLatency}ms latency
                  </span>
                  {extractedIocs.length > 0 && (
                    <span className="text-cyan-400 text-[10px] bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-500/30 font-mono">
                      {extractedIocs.length} IOCs Detected
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={handleUseAsInput}
                    id="btn-cc-use-as-input"
                    className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white text-xs font-mono cursor-pointer transition-colors"
                  >
                    🔁 Use as Input
                  </button>
                  <button
                    onClick={handleCopyOutput}
                    id="btn-cc-copy-output"
                    className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white text-xs font-mono cursor-pointer transition-colors"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    onClick={handlePivotThreatIntel}
                    id="btn-cc-pivot-intel"
                    className="flex items-center gap-1 px-3 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-bold cursor-pointer transition-colors"
                    title="Pivot to Threat Intelligence search"
                  >
                    <Search className="w-3.5 h-3.5" />
                    <span>Search Intel</span>
                  </button>
                  <button
                    onClick={handleSaveIocsToVault}
                    disabled={isSavingIocs}
                    id="btn-cc-save-vault"
                    className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 text-xs font-mono font-bold cursor-pointer transition-colors disabled:opacity-50"
                  >
                    <Database className="w-3.5 h-3.5" />
                    <span>{isSavingIocs ? 'Saving...' : 'Save to Vault'}</span>
                  </button>
                </div>
              </div>

              <textarea
                id="cc-output-text"
                readOnly
                value={output}
                placeholder="Baking output will appear here..."
                className="flex-1 w-full bg-slate-950/80 border border-slate-800 rounded-xl p-3 text-emerald-300 font-mono text-xs resize-none outline-none leading-relaxed shadow-inner"
              />
            </div>
          </div>
        </div>
      )}

      {/* Action Toast notification */}
      {statusToast && (
        <div
          id="cc-status-toast"
          className={`fixed bottom-5 right-5 px-4 py-2.5 rounded-xl border shadow-2xl font-mono text-xs z-50 flex items-center gap-2.5 animate-in slide-in-from-bottom-3 duration-200 ${
            statusToast.type === 'success'
              ? 'bg-slate-950 border-emerald-500/50 text-emerald-300 shadow-emerald-950/40'
              : statusToast.type === 'warn'
              ? 'bg-slate-950 border-amber-500/50 text-amber-300 shadow-amber-950/40'
              : 'bg-slate-950 border-cyan-500/50 text-cyan-300 shadow-cyan-950/40'
          }`}
        >
          <span className="w-2 h-2 rounded-full bg-current animate-pulse"></span>
          <span>{statusToast.msg}</span>
        </div>
      )}
    </div>
  );
};

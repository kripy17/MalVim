import React, { useState } from 'react';
import {
  ShieldAlert,
  Clock,
  PlusCircle,
  FastForward,
  Camera,
  PowerOff,
  RotateCcw,
  Cpu,
  WifiOff,
  Palette,
  Terminal,
  FileCode,
  Radio,
  CheckCircle2,
  Upload,
  Globe,
  Database,
  AlertOctagon,
  Binary,
} from 'lucide-react';
import { SessionInfo, VerdictSummary } from '../../types/telemetry';
import { SampleUploadModal } from './SampleUploadModal';
import { ScoreProvenancePopover } from './ScoreProvenancePopover';

interface TopBarProps {
  session: SessionInfo;
  verdict?: VerdictSummary;
  onExtendTime: () => void;
  onTerminate: () => void;
  onPanic?: () => void;
  onScreenshot: () => void;
  onRestart: () => void;
  connectionMode?: 'demo' | 'live_ws';
  onToggleConnectionMode?: (mode: 'demo' | 'live_ws') => void;
  wsConnected: boolean;
  activeTheme: string;
  onSelectTheme: (theme: string, palette?: string) => void;
  onDetonateSuccess?: (detonationData: any) => void;
  isOpenDetonateModal?: boolean;
  onOpenDetonateModal?: () => void;
  onCloseDetonateModal?: () => void;
  onOpenFinishModal?: () => void;
  onOpenVaultModal?: () => void;
  onOpenCyberChef?: () => void;
}

const THEME_OPTIONS = [
  { id: 'dark-obsidian', name: 'Cyber Obsidian (Default)', theme: 'dark', palette: '' },
  { id: 'matrix', name: 'Phosphor Matrix (CRT Green)', theme: 'matrix', palette: '' },
  { id: 'cyberpunk', name: 'Cyberpunk Neon (Violet/Rose)', theme: 'cyberpunk', palette: '' },
  { id: 'mission', name: 'Mission Control (Aerospace)', theme: 'mission', palette: '' },
  { id: 'nordic', name: 'Nordic Polar (Frost)', theme: 'nordic', palette: '' },
  { id: 'slate', name: 'Tactical Slate', theme: 'dark', palette: 'slate' },
  { id: 'ocean', name: 'Deep Ocean Blue', theme: 'dark', palette: 'ocean' },
  { id: 'emerald', name: 'Emerald Terminal', theme: 'dark', palette: 'emerald' },
  { id: 'rose', name: 'Laser Rose', theme: 'dark', palette: 'rose' },
];

export const TopBar: React.FC<TopBarProps> = ({
  session,
  verdict,
  onExtendTime,
  onTerminate,
  onPanic,
  onScreenshot,
  onRestart,
  connectionMode,
  onToggleConnectionMode,
  wsConnected,
  activeTheme,
  onSelectTheme,
  onDetonateSuccess,
  isOpenDetonateModal,
  onOpenDetonateModal,
  onCloseDetonateModal,
  onOpenFinishModal,
  onOpenVaultModal,
  onOpenCyberChef,
}) => {
  const [showThemeMenu, setShowThemeMenu] = useState(false);
  const [showScorePopover, setShowScorePopover] = useState(false);
  const [showConfirmTerminate, setShowConfirmTerminate] = useState(false);
  const [localShowDetonateModal, setLocalShowDetonateModal] = useState(false);
  const [isFastForwarding, setIsFastForwarding] = useState(false);
  const [showFastForwardFlash, setShowFastForwardFlash] = useState(false);

  const handleFastForward = async () => {
    if (isFastForwarding) return;
    setIsFastForwarding(true);
    try {
      if (connectionMode === 'live_ws' && session.id) {
        await fetch(`/api/v1/sessions/${session.id}/fast_forward?seconds=60`, {
          method: 'POST',
        });
      }
      setShowFastForwardFlash(true);
      setTimeout(() => setShowFastForwardFlash(false), 2500);
    } catch (err) {
      console.warn('Failed to fast forward session:', err);
    } finally {
      setIsFastForwarding(false);
    }
  };

  const showDetonateModal =
    isOpenDetonateModal !== undefined ? isOpenDetonateModal : localShowDetonateModal;
  const setShowDetonateModal = (show: boolean) => {
    if (show) {
      if (onOpenDetonateModal) onOpenDetonateModal();
      else setLocalShowDetonateModal(true);
    } else {
      if (onCloseDetonateModal) onCloseDetonateModal();
      else setLocalShowDetonateModal(false);
    }
  };

  // Format time mm:ss
  const minutes = Math.floor(session.timeRemainingSec / 60);
  const seconds = session.timeRemainingSec % 60;
  const timeFormatted = `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;

  const isLowTime = session.timeRemainingSec <= 30;
  const isCriticalTime = session.timeRemainingSec <= 10;

  const getOsBadge = (osProfile?: string) => {
    switch (osProfile) {
      case 'windows_10':
        return (
          <span
            className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-blue-500/15 text-blue-300 border border-blue-500/30 font-semibold"
            title="Target Guest: Windows 10 Pro x64"
          >
            <span>🪟</span> Win10 x64
          </span>
        );
      case 'windows_11':
        return (
          <span
            className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 font-semibold"
            title="Target Guest: Windows 11 Enterprise x64"
          >
            <span>🪟</span> Win11 x64
          </span>
        );
      case 'linux_ubuntu':
        return (
          <span
            className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-orange-500/15 text-orange-300 border border-orange-500/30 font-semibold"
            title="Target Guest: Ubuntu 24.04 LTS"
          >
            <span>🐧</span> Ubuntu 24.04
          </span>
        );
      case 'linux_alpine':
      default:
        return (
          <span
            className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold"
            title="Target Guest: Alpine Linux 3.19 Minimal"
          >
            <span>🐧</span> Alpine 3.19
          </span>
        );
    }
  };

  return (
    <header className="h-11 max-h-11 px-3 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-2.5 z-30 select-none overflow-hidden">
      {/* Brand & Session Identifiers */}
      <div className="flex items-center gap-2 min-w-0">
        <div className="flex items-center gap-1.5 shrink-0">
          <div className="h-6 w-6 rounded-md bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
            <ShieldAlert className="h-3.5 w-3.5 text-cyan-400" />
          </div>
          <div className="flex items-center gap-1.5">
            <span className="font-bold tracking-tight text-xs font-mono text-slate-100">
              OPENWARE
            </span>
            <span className="text-[9px] px-1.5 py-0.2 rounded font-mono font-bold bg-cyan-500/10 text-cyan-400 border border-cyan-500/25">
              v0.1-pro
            </span>
          </div>
        </div>

        <span className="w-px h-3.5 bg-slate-800 shrink-0 mx-0.5" />

        {/* Monospace Session ID Chip */}
        <span className="font-mono text-[10px] text-slate-300 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 shrink-0 font-medium">
          {session.id}
        </span>

        {/* OS Environment Badge */}
        {getOsBadge(session.osProfile)}

        {/* Target Sample Chip */}
        {session.sample.name.startsWith('http://') ||
        session.sample.name.startsWith('https://') ||
        session.sample.architecture === 'URL' ||
        session.sample.architecture === 'Web URL' ? (
          <div
            className="hidden lg:flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-900 border border-cyan-500/30 text-[10px] font-mono shrink-0"
            title={`Target URL: ${session.sample.name}`}
          >
            <Globe className="h-3 w-3 text-cyan-400 shrink-0" />
            <span className="font-semibold text-cyan-300 truncate max-w-[140px]">
              {session.sample.name}
            </span>
            <span className="text-[8px] px-1 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-400 uppercase font-bold">
              URL
            </span>
          </div>
        ) : (
          <div className="hidden lg:flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono shrink-0">
            <FileCode className="h-3 w-3 text-indigo-400 shrink-0" />
            <span className="font-medium text-slate-200 truncate max-w-[130px]" title={session.sample.name}>
              {session.sample.name}
            </span>
            <span className="text-[9px] text-slate-500">
              ({(session.sample.sizeBytes / 1024).toFixed(1)}K)
            </span>
          </div>
        )}
      </div>

      {/* Middle: Live Hypervisor Status & Precision Countdown Timer */}
      <div className="flex items-center gap-1.5 shrink-0">
        {/* Status Badge */}
        {session.status === 'interacting' || session.status === 'running' ? (
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-[9px] font-semibold">
            <span className="relative flex h-1.5 w-1.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500" />
            </span>
            <span className="hidden sm:inline">VirtIO Active</span>
          </div>
        ) : session.status === 'completed' ? (
          <div
            onClick={onOpenFinishModal}
            className="cursor-pointer flex items-center gap-1 px-2 py-0.5 rounded-full bg-indigo-500/10 border border-indigo-500/30 text-indigo-300 font-mono text-[9px] font-semibold hover:bg-indigo-500/20 transition-colors"
            title="Click to view full forensic verdict and report"
          >
            <CheckCircle2 className="h-3 w-3 text-indigo-400" />
            <span className="hidden sm:inline">Archived</span>
          </div>
        ) : (
          <div className="flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-400 font-mono text-[9px] font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400/80" />
            <span className="hidden sm:inline">Standby</span>
          </div>
        )}

        {/* Clickable Threat Verdict & Score Badge */}
        {verdict && (
          <button
            onClick={() => setShowScorePopover(true)}
            className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-[10px] font-mono font-bold transition-all cursor-pointer shadow-sm ${
              verdict.verdict === 'MALICIOUS'
                ? 'bg-rose-500/15 border-rose-500/40 text-rose-300 hover:bg-rose-500/25 hover:border-rose-500/60'
                : verdict.verdict === 'SUSPICIOUS'
                ? 'bg-amber-500/15 border-amber-500/40 text-amber-300 hover:bg-amber-500/25 hover:border-amber-500/60'
                : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 hover:border-emerald-500/60'
            }`}
            title="Click to view full mathematical score provenance and itemized triggers"
          >
            <ShieldAlert className="h-3 w-3 shrink-0" />
            <span>{verdict.verdict}</span>
            <span className="opacity-90">{verdict.score}/100</span>
          </button>
        )}

        {/* Digital Countdown Clock */}
        <div
          className={`flex items-center gap-1.5 px-2 py-0.5 rounded border text-xs font-mono transition-all ${
            isCriticalTime
              ? 'bg-rose-950/40 border-rose-500/50 text-rose-400 animate-pulse'
              : isLowTime
              ? 'bg-amber-950/40 border-amber-500/50 text-amber-300'
              : 'bg-slate-900 border-slate-800 text-slate-200'
          }`}
        >
          <Clock className={`h-3 w-3 ${isLowTime ? 'text-amber-400' : 'text-cyan-400'}`} />
          <span className="font-bold tracking-wider">{timeFormatted}</span>
        </div>

        {/* Quick +60s Button */}
        <button
          onClick={onExtendTime}
          className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 active:bg-slate-700 border border-slate-800 text-slate-200 font-mono text-[10px] font-medium transition-colors cursor-pointer"
          title="Extend analysis countdown (+60s)"
        >
          <PlusCircle className="h-3 w-3 text-cyan-400" />
          <span>+60s</span>
        </button>

        {/* Skip Sleep Button */}
        <button
          onClick={handleFastForward}
          disabled={isFastForwarding}
          className="hidden md:flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 active:bg-slate-700 border border-slate-800 text-slate-200 font-mono text-[10px] font-medium transition-colors disabled:opacity-50 cursor-pointer"
          title="Skip active sleep loops & accelerate guest clock by 60s"
        >
          <FastForward className="h-3 w-3 text-amber-400" />
          <span>Skip Sleep</span>
        </button>

        {showFastForwardFlash && (
          <span className="text-[10px] font-mono font-bold text-amber-400 animate-pulse bg-amber-500/20 px-1.5 py-0.2 rounded border border-amber-500/40">
            ⏩ +60s
          </span>
        )}
      </div>

      {/* Right: Global Actions & Tooling */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Threat Vault Historical Archive Button */}
        {onOpenVaultModal && (
          <button
            onClick={onOpenVaultModal}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-cyan-400 text-xs font-mono font-medium transition-colors cursor-pointer"
            title="Open Persistent Threat Vault Archive (Ctrl+B)"
          >
            <Database className="h-3.5 w-3.5" />
            <span className="hidden xl:inline">Threat Vault</span>
          </button>
        )}

        {/* CyberChef Analyst Decoder Workbench Button */}
        {onOpenCyberChef && (
          <button
            onClick={onOpenCyberChef}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-purple-500/15 hover:bg-purple-500/25 active:bg-purple-500/35 border border-purple-500/40 text-purple-300 text-xs font-mono font-medium transition-colors cursor-pointer"
            title="Open CyberChef Decoder Workbench (Ctrl+Shift+C)"
          >
            <Binary className="h-3.5 w-3.5 text-purple-400" />
            <span className="hidden xl:inline">CYBERCHEF</span>
          </button>
        )}

        {/* Detonate New Sample Button */}
        <button
          onClick={() => setShowDetonateModal(true)}
          className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 active:bg-cyan-500/35 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-bold transition-colors shadow-sm cursor-pointer"
          title="Upload and Detonate New Malware Sample (Ctrl+U)"
        >
          <Upload className="h-3.5 w-3.5" />
          <span>Detonate</span>
        </button>

        {/* Terminate Session Button (Ruby Red) */}
        <button
          onClick={() => setShowConfirmTerminate(true)}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 active:bg-rose-500/35 text-rose-300 border border-rose-500/40 text-xs font-mono font-medium transition-colors cursor-pointer"
          title="Instantly terminate VM & discard COW overlay"
        >
          <PowerOff className="h-3.5 w-3.5 text-rose-400" />
          <span className="hidden md:inline">Terminate</span>
        </button>

        {/* Emergency Panic Kill Switch (<10ms SIGKILL) */}
        {onPanic && (
          <button
            onClick={onPanic}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-red-600/25 hover:bg-red-600/40 active:bg-red-600/60 text-red-200 border border-red-500/60 text-xs font-mono font-bold transition-colors cursor-pointer shadow-[0_0_12px_rgba(239,68,68,0.25)] hover:shadow-[0_0_16px_rgba(239,68,68,0.4)]"
            title="EMERGENCY PANIC KILL: Forcefully terminate QEMU in <10ms via SIGKILL (Ctrl+Shift+K)"
          >
            <AlertOctagon className="h-3.5 w-3.5 text-red-400 animate-pulse" />
            <span className="hidden lg:inline">PANIC KILL</span>
          </button>
        )}

        {/* Secondary Connected Utility Group */}
        <div className="flex items-center rounded-md border border-slate-800 bg-slate-900 divide-x divide-slate-800 overflow-hidden">
          {/* Screenshot Button */}
          <button
            onClick={onScreenshot}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
            title="Take Desktop Canvas Screenshot"
          >
            <Camera className="h-3.5 w-3.5" />
          </button>

          {/* Reset Session Timeline */}
          <button
            onClick={onRestart}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
            title="Reset Detonation Timeline to T+0.0s"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>

          {/* Theme Palette Switcher */}
          <div className="relative">
            <button
              onClick={() => setShowThemeMenu(!showThemeMenu)}
              className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer block"
              title="Switch Forensic Theme & Visual Palette"
            >
              <Palette className="h-3.5 w-3.5" />
            </button>

            {showThemeMenu && (
              <div className="absolute right-0 mt-2 w-56 rounded-xl bg-slate-900 border border-slate-700 shadow-2xl p-1.5 z-50 animate-palette-in">
                <div className="px-2.5 py-1 text-[10px] font-mono text-slate-400 uppercase tracking-wider">
                  Theme Lab Palettes
                </div>
                {THEME_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    onClick={() => {
                      onSelectTheme(opt.theme, opt.palette);
                      setShowThemeMenu(false);
                    }}
                    className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs font-mono text-left transition-colors cursor-pointer ${
                      activeTheme === opt.id
                        ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800'
                    }`}
                  >
                    <span>{opt.name}</span>
                    {activeTheme === opt.id && <CheckCircle2 className="h-3.5 w-3.5 text-cyan-400" />}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Confirmation Modal for Terminate */}
      {showConfirmTerminate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-rose-500/40 rounded-xl max-w-md w-full p-6 animate-palette-in shadow-2xl">
            <div className="flex items-center gap-3 text-rose-400 mb-3">
              <PowerOff className="h-6 w-6" />
              <h3 className="text-base font-bold font-mono">Terminate Analysis Session?</h3>
            </div>
            <p className="text-xs text-slate-300 mb-4 leading-relaxed font-sans">
              This action will issue an immediate <code className="text-rose-300 font-mono font-bold">SIGKILL</code> to the QEMU/KVM hypervisor, flush PCAP captures, and permanently discard the ephemeral <code className="text-rose-300 font-mono font-bold">overlay.qcow2</code> copy-on-write snapshot.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setShowConfirmTerminate(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-mono text-slate-300 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={() => {
                  setShowConfirmTerminate(false);
                  onTerminate();
                }}
                className="px-3.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 active:bg-rose-700 text-white text-xs font-mono font-bold shadow-md shadow-rose-600/30 cursor-pointer"
              >
                Confirm Teardown
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Sample Upload & Detonation Modal */}
      <SampleUploadModal
        isOpen={showDetonateModal}
        onClose={() => setShowDetonateModal(false)}
        onDetonateSuccess={(data) => {
          if (onDetonateSuccess) {
            onDetonateSuccess(data);
          } else if (typeof window !== 'undefined') {
            window.location.search = `?session=${data.session_id}`;
          }
        }}
      />

      {/* Itemized Threat Score Provenance Popover */}
      {verdict && (
        <ScoreProvenancePopover
          verdict={verdict}
          isOpen={showScorePopover}
          onClose={() => setShowScorePopover(false)}
        />
      )}
    </header>
  );
};

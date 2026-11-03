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
} from 'lucide-react';
import { SessionInfo } from '../../types/telemetry';
import { SampleUploadModal } from './SampleUploadModal';

interface TopBarProps {
  session: SessionInfo;
  onExtendTime: () => void;
  onTerminate: () => void;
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
  onExtendTime,
  onTerminate,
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
}) => {
  const [showThemeMenu, setShowThemeMenu] = useState(false);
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
    <header className="topbar px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 select-none">
      {/* Brand & Session ID */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-indigo-500 via-indigo-600 to-cyan-500 p-0.5 flex items-center justify-center shadow-lg shadow-indigo-500/20">
            <div className="h-full w-full bg-surface rounded-[10px] flex items-center justify-center">
              <ShieldAlert className="h-5 w-5 text-indigo-400" />
            </div>
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-bold tracking-tight text-base bg-gradient-to-r from-slate-100 via-indigo-200 to-cyan-300 bg-clip-text text-transparent">
                MALVIM
              </span>
              <span className="text-[10px] px-1.5 py-0.2 rounded font-mono font-medium bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
                v0.1
              </span>
            </div>
            <div className="text-[10px] font-mono text-faint flex items-center gap-2">
              <span>{session.id}</span>
              <span className="inline-block w-1 h-1 rounded-full bg-slate-600" />
              <span className="flex items-center gap-1 text-cyan-400">
                <WifiOff className="h-2.5 w-2.5" /> AIR-GAP
              </span>
              <span className="inline-block w-1 h-1 rounded-full bg-slate-600" />
              <span className="flex items-center gap-1 text-emerald-400">
                <Cpu className="h-2.5 w-2.5" /> KVM /dev/kvm
              </span>
            </div>
          </div>
        </div>

        {/* OS Environment Badge */}
        {getOsBadge(session.osProfile)}

        {/* Target Sample Chip */}
        {session.sample.name.startsWith('http://') || session.sample.name.startsWith('https://') || session.sample.architecture === 'URL' || session.sample.architecture === 'Web URL' ? (
          <div
            className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-lg bg-inset border border-cyan-500/30 text-xs font-mono"
            title={`Target URL: ${session.sample.name}`}
          >
            <Globe className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
            <span className="font-semibold text-cyan-300 truncate max-w-[200px]">
              {session.sample.name}
            </span>
            <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-400 uppercase font-bold">
              URL Detonation
            </span>
          </div>
        ) : (
          <div className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-lg bg-inset border border-subtle text-xs font-mono">
            <FileCode className="h-3.5 w-3.5 text-indigo-400" />
            <span className="font-semibold text-primary truncate max-w-[140px]" title={session.sample.name}>
              {session.sample.name}
            </span>
            <span className="text-[11px] text-faint">
              ({(session.sample.sizeBytes / 1024).toFixed(1)} KB)
            </span>
            <span className="text-[10px] px-1 py-0.5 rounded bg-surface border border-subtle text-cyan-400">
              {session.sample.architecture || 'ELF64'}
            </span>
            {session.sample.sha256 && (
              <span
                className="text-[10px] text-faint px-1.5 py-0.5 rounded bg-surface/60 border border-subtle/50"
                title={`SHA256: ${session.sample.sha256}`}
              >
                {session.sample.sha256.slice(0, 8)}...
              </span>
            )}
          </div>
        )}
      </div>

      {/* Middle: Session Status & Countdown Timer */}
      <div className="flex items-center gap-3">
        {/* State Pill */}
        <div
          onClick={
            session.status === 'completed' && onOpenFinishModal ? onOpenFinishModal : undefined
          }
          className={`flex items-center gap-2 px-3 py-1 rounded-full bg-surface border border-subtle text-xs font-mono ${
            session.status === 'completed' && onOpenFinishModal
              ? 'cursor-pointer hover:bg-elevated hover:border-indigo-400 text-indigo-300'
              : ''
          }`}
          title={
            session.status === 'completed'
              ? 'Click to open Forensic Summary & Downloads'
              : undefined
          }
        >
          <span
            className={`w-2 h-2 rounded-full ${
              session.status === 'interacting' || session.status === 'running'
                ? 'bg-emerald-400 animate-record'
                : session.status === 'terminating'
                ? 'bg-red-500 animate-pulse'
                : session.status === 'completed'
                ? 'bg-indigo-400'
                : 'bg-amber-400'
            }`}
          />
          <span className="capitalize text-slate-300 font-medium">
            {session.status === 'interacting'
              ? 'Active Detonation'
              : session.status === 'completed'
              ? 'Detonation Completed (View Report)'
              : session.status}
          </span>
        </div>

        {/* Countdown Clock Display */}
        <div className={`flex items-center gap-2 px-3.5 py-1 rounded-xl border transition-all duration-300 ${
          isCriticalTime
            ? 'bg-red-950/40 border-red-500/50 text-red-400 shadow-lg shadow-red-500/20 animate-pulse'
            : isLowTime
            ? 'bg-amber-950/40 border-amber-500/50 text-amber-300'
            : 'bg-surface border-subtle text-primary'
        }`}>
          <Clock className={`h-4 w-4 ${isLowTime ? 'text-amber-400' : 'text-cyan-400'}`} />
          <span className="font-mono text-base font-bold tracking-wider">{timeFormatted}</span>
        </div>

        {/* Quick +60s Button */}
        <button
          onClick={onExtendTime}
          className="press flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 active:bg-indigo-700 text-white font-mono text-xs font-semibold shadow-md shadow-indigo-600/25 transition-colors border border-indigo-400/30"
          title="Extend analysis session countdown by 60 seconds"
        >
          <PlusCircle className="h-3.5 w-3.5" />
          <span>+60s</span>
        </button>

        {/* Skip Sleep / Fast-Forward Button */}
        <button
          onClick={handleFastForward}
          disabled={isFastForwarding}
          className="press flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 active:bg-amber-500/30 border border-amber-500/30 text-amber-300 font-mono text-xs font-bold transition-all disabled:opacity-50"
          title="Skip active sleep loops & accelerate guest clock by 60s"
        >
          <FastForward className="h-3.5 w-3.5 text-amber-400" />
          <span>Skip Sleep</span>
        </button>

        {showFastForwardFlash && (
          <span className="text-[11px] font-mono font-bold text-amber-400 animate-pulse bg-amber-500/20 px-2 py-0.5 rounded border border-amber-500/40">
            ⏩ Skipped 60s
          </span>
        )}
      </div>

      {/* Right: Controls & Global Actions */}
      <div className="flex items-center gap-2">
        {/* Threat Vault Historical Archive Button */}
        {onOpenVaultModal && (
          <button
            onClick={onOpenVaultModal}
            className="press flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-cyan-400 hover:text-cyan-300 font-mono text-xs font-semibold transition-colors"
            title="Open Persistent Threat Vault Archive"
          >
            <Database className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Threat Vault</span>
          </button>
        )}

        {/* Detonate New Sample Button */}
        <button
          onClick={() => setShowDetonateModal(true)}
          className="press flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-indigo-400 hover:text-indigo-300 font-mono text-xs font-semibold transition-colors"
          title="Upload and Detonate New Malware Sample"
        >
          <Upload className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Detonate</span>
        </button>

        {/* Screenshot Button */}
        <button
          onClick={onScreenshot}
          className="press p-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-muted hover:text-primary transition-colors"
          title="Take Desktop Canvas Screenshot"
        >
          <Camera className="h-4 w-4" />
        </button>

        {/* Reset Session Timeline */}
        <button
          onClick={onRestart}
          className="press p-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-muted hover:text-primary transition-colors"
          title="Reset Detonation Timeline to T+0.0s"
        >
          <RotateCcw className="h-4 w-4" />
        </button>

        {/* Real-time Hypervisor VirtIO Tap Status */}
        {session.status === 'interacting' || session.status === 'running' ? (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-[11px] font-semibold">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
            </span>
            <span>VirtIO Tap Live</span>
          </div>
        ) : session.status === 'completed' ? (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-indigo-500/10 border border-indigo-500/30 text-indigo-300 font-mono text-[11px] font-semibold">
            <CheckCircle2 className="h-3.5 w-3.5 text-indigo-400" />
            <span>Detonation Archived</span>
          </div>
        ) : (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800/80 border border-slate-700 text-slate-400 font-mono text-[11px] font-medium">
            <Cpu className="h-3.5 w-3.5 text-slate-500" />
            <span>Hypervisor Standby</span>
          </div>
        )}

        {/* Theme Palette Switcher */}
        <div className="relative">
          <button
            onClick={() => setShowThemeMenu(!showThemeMenu)}
            className="press p-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-muted hover:text-primary transition-colors"
            title="Switch Forensic Theme & Visual Palette"
          >
            <Palette className="h-4 w-4" />
          </button>

          {showThemeMenu && (
            <div className="absolute right-0 mt-2 w-56 rounded-xl bg-overlay border border-strong shadow-2xl p-1.5 z-50 animate-palette-in">
              <div className="px-2.5 py-1 text-[11px] font-mono text-faint uppercase tracking-wider">
                Theme Lab Palettes
              </div>
              {THEME_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  onClick={() => {
                    onSelectTheme(opt.theme, opt.palette);
                    setShowThemeMenu(false);
                  }}
                  className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs font-mono text-left transition-colors ${
                    activeTheme === opt.id
                      ? 'bg-indigo-500/20 text-indigo-300 font-semibold'
                      : 'text-muted hover:text-primary hover:bg-elevated'
                  }`}
                >
                  <span>{opt.name}</span>
                  {activeTheme === opt.id && <CheckCircle2 className="h-3.5 w-3.5 text-indigo-400" />}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Terminate Session Button */}
        <button
          onClick={() => setShowConfirmTerminate(true)}
          className="press flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 active:bg-red-500/30 text-red-400 border border-red-500/30 text-xs font-mono font-medium transition-colors"
          title="Instantly terminate VM & discard COW overlay"
        >
          <PowerOff className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Terminate</span>
        </button>
      </div>

      {/* Confirmation Modal for Terminate */}
      {showConfirmTerminate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="panel max-w-md w-full p-6 animate-palette-in border-red-500/40">
            <div className="flex items-center gap-3 text-red-400 mb-3">
              <PowerOff className="h-6 w-6" />
              <h3 className="text-base font-bold">Terminate Analysis Session?</h3>
            </div>
            <p className="text-xs text-muted mb-4 leading-relaxed font-sans">
              This action will issue an immediate <code className="text-red-300 font-mono">SIGKILL</code> to the QEMU/KVM hypervisor, flush PCAP captures, and permanently discard the ephemeral <code className="text-red-300 font-mono">overlay.qcow2</code> copy-on-write snapshot.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setShowConfirmTerminate(false)}
                className="px-3 py-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-xs font-mono text-muted hover:text-primary"
              >
                Cancel
              </button>
              <button
                onClick={() => {
                  setShowConfirmTerminate(false);
                  onTerminate();
                }}
                className="px-3.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 active:bg-red-700 text-white text-xs font-mono font-bold shadow-md shadow-red-600/30"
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
    </header>
  );
};

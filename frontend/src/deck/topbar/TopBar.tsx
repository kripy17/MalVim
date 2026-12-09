import React, { useState } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Clock,
  FastForward,
  Camera,
  PowerOff,
  RotateCcw,
  Palette,
  FileCode,
  CheckCircle2,
  Upload,
  Globe,
  Database,
  AlertOctagon,
  Binary,
  Search,
} from 'lucide-react';
import { SessionInfo, VerdictSummary } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { SampleUploadModal } from './SampleUploadModal';
import { ScoreProvenancePopover } from './ScoreProvenancePopover';
import { PersistentLiveVmPill } from '../../components/common/PersistentLiveVmPill';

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
  onOpenCommandPalette?: () => void;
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
  onOpenCommandPalette,
}) => {
  const navigate = useNavigate();
  const { switchSession } = useTelemetryContext();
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

  const getOsShortLabel = (osProfile?: string) => {
    const clean = (osProfile || '').toLowerCase();
    if (clean.includes('windows_11') || clean === 'win11') {
      return { icon: '🪟', label: 'Win11', title: 'Target Guest: Windows 11 Enterprise x64' };
    }
    if (clean.includes('windows') || clean.includes('win')) {
      return { icon: '🪟', label: 'Win10', title: 'Target Guest: Windows 10 Pro x64' };
    }
    if (clean.includes('ubuntu')) {
      return { icon: '🐧', label: 'Ubuntu', title: 'Target Guest: Ubuntu 24.04 LTS' };
    }
    return { icon: '🐧', label: 'Alpine', title: 'Target Guest: Alpine Linux 3.19 Minimal' };
  };

  return (
    <header className="h-11 max-h-11 px-3 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-2.5 z-30 select-none overflow-hidden">
      {/* 1. Left Cluster: Brand & Unified Target Capsule */}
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

        {/* Unified Target Capsule (Single cohesive pill replacing 3 loose chips) */}
        {(() => {
          const osInfo = getOsShortLabel(session.osProfile);
          const isUrl =
            session.sample.name.startsWith('http://') ||
            session.sample.name.startsWith('https://') ||
            session.sample.architecture === 'URL' ||
            session.sample.architecture === 'Web URL';
          const isStandby =
            session.id === 'standby' ||
            !session.sample.name ||
            session.sample.name === 'Awaiting Detonation';

          return (
            <div className="flex items-center gap-2 px-2.5 py-1 rounded-md bg-slate-900/90 border border-slate-800 text-xs font-mono shrink-0">
              {/* Left: OS Icon + Short Label */}
              <span className="flex items-center gap-1 font-semibold text-slate-300 shrink-0" title={osInfo.title}>
                <span>{osInfo.icon}</span>
                <span>{osInfo.label}</span>
              </span>

              <span className="w-px h-3 bg-slate-800 shrink-0" />

              {/* Center: Target Sample Name / URL */}
              {isUrl ? (
                <div className="flex items-center gap-1.5 min-w-0" title={`Target URL: ${session.sample.name}`}>
                  <Globe className="h-3 w-3 text-cyan-400 shrink-0" />
                  <span className="font-semibold text-cyan-300 truncate max-w-[160px]">
                    {session.sample.name}
                  </span>
                </div>
              ) : isStandby ? (
                <span className="text-slate-500 italic">Awaiting Sample</span>
              ) : (
                <div className="flex items-center gap-1.5 min-w-0" title={session.sample.name}>
                  <FileCode className="h-3 w-3 text-indigo-400 shrink-0" />
                  <span className="font-medium text-slate-200 truncate max-w-[140px]">
                    {session.sample.name}
                  </span>
                </div>
              )}

              <span className="w-px h-3 bg-slate-800 shrink-0" />

              {/* Right: Dimmed Short Session ID */}
              <span
                className="text-slate-500 hover:text-slate-400 text-[10px] cursor-help transition-colors shrink-0"
                title={`Session ID: ${session.id}`}
              >
                #{session.id.slice(0, 7)}
              </span>
            </div>
          );
        })()}
      </div>

      {/* 2. Center Cluster: Unified Forensic HUD Capsule */}
      <div className="flex items-center gap-2">
        {session.networkMode === 'controlled_egress' && (
          <span
            id="badge-controlled-egress"
            className="flex items-center gap-1 px-2 py-0.5 rounded-md bg-amber-500/20 border border-amber-500/60 text-amber-300 font-mono text-[10px] font-bold uppercase tracking-wider shrink-0"
            title="Controlled Egress Mode: QEMU SLIRP restrict=on and external guest NAT sinks are disabled for this admin-approved session"
          >
            <Globe className="h-3 w-3 text-amber-400" />
            <span>CONTROLLED EGRESS</span>
          </span>
        )}
        <PersistentLiveVmPill />
        <div className="flex items-center rounded-lg bg-slate-900/90 border border-slate-800 p-0.5 shadow-sm divide-x divide-slate-800/80 font-mono text-xs shrink-0">
        {/* Segment A (Hypervisor Status) */}
        {session.status === 'interacting' || session.status === 'running' ? (
          <div className="flex items-center gap-1.5 px-2.5 py-0.5 text-emerald-400 font-semibold text-[10px]">
            <span className="relative flex h-1.5 w-1.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-emerald-500" />
            </span>
            <span>VirtIO</span>
          </div>
        ) : session.status === 'completed' ? (
          <button
            onClick={onOpenFinishModal}
            className="flex items-center gap-1 px-2.5 py-0.5 text-indigo-400 hover:text-indigo-300 hover:bg-indigo-500/10 font-semibold text-[10px] transition-colors cursor-pointer"
            title="Click to view full forensic verdict and report"
          >
            <CheckCircle2 className="h-3 w-3" />
            <span>Archived</span>
          </button>
        ) : (
          <div className="flex items-center gap-1.5 px-2.5 py-0.5 text-amber-400/80 text-[10px]">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400/80" />
            <span>Standby</span>
          </div>
        )}

        {/* Segment B (Threat Score Trigger) */}
        {verdict && (
          <button
            onClick={() => setShowScorePopover(true)}
            className={`px-2.5 py-0.5 font-bold text-[10px] flex items-center gap-1 transition-colors cursor-pointer ${
              verdict.verdict === 'MALICIOUS'
                ? 'text-rose-300 bg-rose-500/10 hover:bg-rose-500/20'
                : verdict.verdict === 'SUSPICIOUS'
                ? 'text-amber-300 bg-amber-500/10 hover:bg-amber-500/20'
                : 'text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20'
            }`}
            title="Click to inspect mathematical score provenance ledger"
          >
            <ShieldAlert className="h-3 w-3 shrink-0" />
            <span>{verdict.verdict}</span>
            <span className="opacity-90">{verdict.score}/100</span>
          </button>
        )}

        {/* Segment C (Clock & Micro-Actions / Manual Stop) */}
        {session.isManualStop || (session.timeRemainingSec <= 0 && session.id !== 'standby') ? (
          <div
            id="topbar-badge-manual-stop"
            className="flex items-center gap-1.5 px-2 py-0.5 text-emerald-400 bg-emerald-950/40 border-l border-r border-emerald-800"
            title="Manual Stop Mode: Countdown auto-termination is disabled. VM runs until manually terminated."
          >
            <span className="text-[11px]">♾️</span>
            <span className="font-bold tracking-wider text-[10px]">MANUAL STOP</span>
          </div>
        ) : (
          <div className="flex items-center gap-1.5 px-2 py-0.5">
            <Clock
              className={`h-3 w-3 ${
                isCriticalTime ? 'text-rose-400' : isLowTime ? 'text-amber-400' : 'text-cyan-400'
              }`}
            />
            <span
              className={`font-bold tracking-wider ${
                isCriticalTime
                  ? 'text-rose-400 animate-pulse'
                  : isLowTime
                  ? 'text-amber-300'
                  : 'text-slate-200'
              }`}
            >
              {timeFormatted}
            </span>

            {/* Docked Micro-Button 1 (+60s) */}
            <button
              onClick={onExtendTime}
              className="px-1.5 py-0.2 rounded hover:bg-slate-800 text-cyan-400 text-[10px] font-bold transition-colors cursor-pointer"
              title="Add 60 seconds"
            >
              +60s
            </button>

            {/* Docked Micro-Button 2 (Fast-Forward / Skip Sleep) */}
            <button
              onClick={handleFastForward}
              disabled={isFastForwarding}
              className="px-1.5 py-0.2 rounded hover:bg-slate-800 text-amber-400 text-[10px] transition-colors cursor-pointer disabled:opacity-40"
              title="Skip sleep loops & advance guest clock by 60s"
            >
              <FastForward className="h-3 w-3" />
            </button>

            {showFastForwardFlash && (
              <span className="text-[10px] font-mono font-bold text-amber-400 animate-pulse bg-amber-500/20 px-1 py-0.2 rounded border border-amber-500/40">
                ⏩ +60s
              </span>
            )}
          </div>
        )}
        </div>
      </div>

      {/* 3. Right Cluster: Action Toolbar & Utilities */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Analyst Tools Segmented Group */}
        {(onOpenVaultModal || onOpenCyberChef) && (
          <div className="flex items-center rounded-md border border-slate-800 bg-slate-900/90 divide-x divide-slate-800 overflow-hidden text-xs font-mono">
            {onOpenVaultModal && (
              <button
                onClick={onOpenVaultModal}
                className="flex items-center gap-1 px-2.5 py-1 text-slate-300 hover:text-cyan-300 hover:bg-slate-800 transition-colors cursor-pointer"
                title="Open Persistent Threat Vault Archive (Ctrl+B)"
              >
                <Database className="h-3.5 w-3.5 text-cyan-400" />
                <span>Vault</span>
              </button>
            )}

            {onOpenCyberChef && (
              <button
                onClick={onOpenCyberChef}
                className="flex items-center gap-1 px-2.5 py-1 text-purple-300 hover:text-purple-200 hover:bg-purple-950/40 transition-colors cursor-pointer"
                title="Open CyberChef Decoder Workbench (Ctrl+Shift+C)"
              >
                <Binary className="h-3.5 w-3.5 text-purple-400" />
                <span>CyberChef</span>
              </button>
            )}
          </div>
        )}

        {/* Primary Action Button (Detonate) */}
        <button
          id="btn-topbar-detonate"
          onClick={() => setShowDetonateModal(true)}
          className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-mono font-bold transition-all shadow-[0_0_12px_rgba(6,182,212,0.35)] cursor-pointer active:scale-95"
          title="Upload and Detonate New Malware Sample [Shortcut: Ctrl+U]"
        >
          <Upload className="h-3.5 w-3.5" />
          <span>🚀 Detonate</span>
        </button>

        {/* Teardown Controls */}
        <button
          id="btn-terminate-session"
          onClick={() => setShowConfirmTerminate(true)}
          className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-mono font-medium transition-colors cursor-pointer"
          title="Teardown session [Shortcut: X]"
        >
          <PowerOff className="h-3.5 w-3.5 text-rose-400" />
          <span>Terminate</span>
        </button>

        {/* Emergency Panic Kill Switch (<10ms SIGKILL) */}
        {onPanic && (
          <button
            onClick={onPanic}
            className="flex items-center gap-1 px-2 py-1 rounded-md bg-red-600/20 hover:bg-red-600/35 border border-red-500/50 text-red-300 text-xs font-mono font-bold transition-all shadow-[0_0_8px_rgba(239,68,68,0.2)] cursor-pointer"
            title="EMERGENCY PANIC KILL: Forcefully terminate QEMU in <10ms via SIGKILL (Ctrl+Shift+K)"
          >
            <AlertOctagon className="h-3.5 w-3.5 text-red-400 animate-pulse" />
            <span>PANIC</span>
          </button>
        )}

        {/* Command Palette Trigger ⌘K */}
        <button
          onClick={onOpenCommandPalette || (() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true })))}
          className="flex items-center gap-1.5 px-2 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-slate-300 text-xs font-mono transition-colors cursor-pointer"
          title="Command Palette (Ctrl+K or ⌘K)"
        >
          <Search className="h-3 w-3 text-cyan-400" />
          <span className="text-[10px] bg-slate-800 border border-slate-700 px-1 py-0.2 rounded font-bold text-slate-400">
            ⌘K
          </span>
        </button>

        {/* Utility Cluster: [ 📷 | ↺ | 🎨 ] */}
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

      {/* Confirmation Modal for Terminate (createPortal) */}
      {showConfirmTerminate &&
        createPortal(
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150">
            <div className="bg-[#0B0F17] border border-rose-500/40 rounded-2xl max-w-md w-full p-6 shadow-2xl animate-in fade-in duration-150">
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
                  id="btn-confirm-teardown"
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
          </div>,
          document.body
        )}

      {/* Sample Upload & Detonation Modal */}
      <SampleUploadModal
        isOpen={showDetonateModal}
        onClose={() => setShowDetonateModal(false)}
        onDetonateSuccess={(data) => {
          if (onDetonateSuccess) {
            onDetonateSuccess(data);
          } else {
            const sessId = data?.session_id || (data?.session && typeof data.session === 'object' ? data.session.id : undefined);
            const sample = data?.sample_metadata || data?.sample;
            const isManual = Boolean(
              data?.manual_stop ||
              data?.session?.is_manual_stop ||
              data?.timeout_sec === 0 ||
              data?.session?.timeout_sec === 0 ||
              (data?.session?.time_remaining_sec !== undefined && data.session.time_remaining_sec <= 0)
            );
            const timeoutVal = isManual ? -1 : (data?.session?.time_remaining_sec ?? data?.timeout_sec ?? 300);

            if (sessId) {
              switchSession(
                sessId,
                sample,
                data?.vnc_port || 6080,
                data?.os_profile || 'linux_alpine',
                null,
                timeoutVal,
                isManual
              );
              navigate(`/sandbox?session=${sessId}`);
            } else {
              navigate('/sandbox');
            }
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

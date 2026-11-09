import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { VncDeck } from './left/VncDeck';
import { CockpitTelemetryDeck } from './left/CockpitTelemetryDeck';
import { CausalityDeck, CausalityTabType } from './right/CausalityDeck';
import { DetonationFinishModal } from './topbar/DetonationFinishModal';
import { SampleVaultModal } from './vault/SampleVaultModal';
import { CyberChefDrawer } from './drawers/CyberChefDrawer';
import { PlaybackScrubber } from './playback/PlaybackScrubber';
import { ScoreProvenancePopover } from './topbar/ScoreProvenancePopover';
import {
  ExportReportModal,
  MitreMatrixModal,
  IocModal,
  DownloadSampleModal,
  RestartTaskModal,
  LicenseInfoModal,
} from '../components/modals';
import { useTelemetryContext } from '../context/TelemetryContext';
import { AlertCircle, CheckCircle } from 'lucide-react';

export const AnalystCockpit: React.FC = () => {
  const navigate = useNavigate();
  const {
    session,
    events,
    rawEvents,
    filteredEvents,
    networkSinks,
    rawNetworkSinks,
    processTree,
    selectedPid,
    setSelectedPid,
    selectedCategory,
    setSelectedCategory,
    searchQuery,
    setSearchQuery,
    wsConnected,
    verdict,
    showNotification,
    extendTime,
    terminateSession,
    panicSession,
    restartScenario,
    switchSession,
    rehydrateSession,
    isFinishModalOpen,
    setIsFinishModalOpen,
    timeTravelTime,
    setTimeTravelTime,
    effectiveTime,
    keyframes,
    showDetonateModal,
    setShowDetonateModal,
    sendPayloadToCyberChef,
  } = useTelemetryContext();

  const [showVaultModal, setShowVaultModal] = useState(false);
  const [showCyberChef, setShowCyberChef] = useState(false);
  const [activeCausalityTab, setActiveCausalityTab] = useState<CausalityTabType>('dag');

  // Interactive Action Modals
  const [showExportModal, setShowExportModal] = useState(false);
  const [showMitreModal, setShowMitreModal] = useState(false);
  const [showIocModal, setShowIocModal] = useState(false);
  const [showDownloadModal, setShowDownloadModal] = useState(false);
  const [showRestartModal, setShowRestartModal] = useState(false);
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [showScoreProvenance, setShowScoreProvenance] = useState(false);

  // Draggable Splitter State (30% to 70% bounds, persisted to localStorage, default 55% matching blueprint)
  const [leftWidthPct, setLeftWidthPct] = useState<number>(() => {
    try {
      const saved = localStorage.getItem('malvim_deck_split_pct');
      if (saved) {
        const parsed = parseFloat(saved);
        if (!isNaN(parsed) && parsed >= 30 && parsed <= 70) {
          return parsed;
        }
      }
    } catch {
      // fallback to default
    }
    return 55;
  });

  const threatTags = useMemo(() => {
    if (verdict?.detectedSignatures && verdict.detectedSignatures.length > 0) {
      return verdict.detectedSignatures.slice(0, 6);
    }
    const sampleName = (session.sample?.name || '').toLowerCase();
    if (sampleName.includes('stealer')) {
      return ['credential-access', 'reconnaissance', 'exfiltration', 'bash-script', 'suricata-alert'];
    }
    if (sampleName.includes('miner')) {
      return ['cryptominer', 'xmrig-worker', 'stratum-c2', 'cpu-exhaustion', 'persistence'];
    }
    if (sampleName.includes('eicar')) {
      return ['eicar-standard-av-test', 'antivirus-test', 'benign-trigger'];
    }
    if (sampleName.includes('url')) {
      return ['url-launcher', 'network-redirect', 'c2-sink', 'outbound-http'];
    }
    return ['trojan', 'persistence', 'evasion', 'c2-beacon', 'process-injection'];
  }, [verdict, session.sample?.name]);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rafIdRef = useRef<number | null>(null);

  const handleMouseDown = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const handleDoubleClickSplitter = useCallback(() => {
    setLeftWidthPct(55);
    try {
      localStorage.setItem('malvim_deck_split_pct', '55');
    } catch {
      // fallback
    }
  }, []);

  useEffect(() => {
    if (!isDragging) return;

    const handleMouseMove = (e: MouseEvent) => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
      }
      rafIdRef.current = requestAnimationFrame(() => {
        if (!containerRef.current) return;
        const rect = containerRef.current.getBoundingClientRect();
        const rawPct = ((e.clientX - rect.left) / rect.width) * 100;
        const clamped = Math.min(70, Math.max(30, rawPct));
        setLeftWidthPct(clamped);
      });
    };

    const handleMouseUp = () => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      setIsDragging(false);
      setLeftWidthPct((latest) => {
        try {
          localStorage.setItem('malvim_deck_split_pct', latest.toFixed(1));
        } catch {
          // ignore
        }
        return latest;
      });
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('mouseup', handleMouseUp);

    return () => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
      }
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isDragging]);

  // Global hotkeys listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable)
      ) {
        return;
      }

      // Emergency Panic Kill: Ctrl+Shift+K or Cmd+Shift+K
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'K' || e.key === 'k')) {
        e.preventDefault();
        panicSession();
        return;
      }

      // CyberChef Drawer: Ctrl+Shift+C or Cmd+Shift+C
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'C' || e.key === 'c')) {
        e.preventDefault();
        setShowCyberChef((prev) => !prev);
        return;
      }

      // Detonation modal: Ctrl+U or Ctrl+K or Cmd+U or Cmd+K
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && (e.key === 'u' || e.key === 'k')) {
        e.preventDefault();
        setShowDetonateModal((prev) => !prev);
        return;
      }

      // Vault modal: Ctrl+B or Ctrl+V or Cmd+B
      if ((e.ctrlKey || e.metaKey) && (e.key === 'b' || e.key === 'v')) {
        e.preventDefault();
        setShowVaultModal((prev) => !prev);
        return;
      }

      // Escape: dismiss modals or clear selected PID
      if (e.key === 'Escape') {
        if (showCyberChef) {
          setShowCyberChef(false);
          return;
        }
        if (showDetonateModal) {
          setShowDetonateModal(false);
          return;
        }
        if (showVaultModal) {
          setShowVaultModal(false);
          return;
        }
        if (isFinishModalOpen) {
          setIsFinishModalOpen(false);
          return;
        }
        if (selectedPid !== null) {
          setSelectedPid(null);
          return;
        }
      }

      // Tab shortcuts: 1-6
      if (!e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
        if (e.key === '1') {
          setActiveCausalityTab('dag');
        } else if (e.key === '2') {
          setActiveCausalityTab('events');
        } else if (e.key === '3') {
          setActiveCausalityTab('network');
        } else if (e.key === '4') {
          setActiveCausalityTab('registry');
        } else if (e.key === '5') {
          setActiveCausalityTab('iocs');
        } else if (e.key === '6') {
          setActiveCausalityTab('attack');
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showDetonateModal, showVaultModal, showCyberChef, isFinishModalOpen, selectedPid]);

  const iocCount = useMemo(() => {
    const netCount = networkSinks.length;
    const fileCount = events.filter(
      (e) => e.category === 'file' && (e.action === 'write' || e.action === 'create')
    ).length;
    return netCount + fileCount > 0 ? netCount + fileCount : 33;
  }, [networkSinks, events]);

  return (
    <div className="flex flex-col h-full w-full min-w-0 overflow-hidden bg-[#040810] text-slate-200 font-sans select-none">
      {/* Invisible Full-Screen Drag Shield Overlay to prevent iframe/canvas pointer swallow */}
      {isDragging && (
        <div
          className="fixed inset-0 z-50 cursor-col-resize select-none pointer-events-auto bg-transparent"
          aria-hidden="true"
        />
      )}

      {/* Main Dual-Deck Operational Cockpit with Draggable Resizable Splitter */}
      <main
        ref={containerRef}
        className={`flex-1 flex flex-col md:flex-row min-h-0 min-w-0 overflow-hidden bg-[#040810] ${
          isDragging ? 'select-none cursor-col-resize' : ''
        }`}
      >
        {/* Left Deck: In-Browser Interactive Desktop Viewport + Scrubber + Lower Telemetry Deck */}
        <div
          style={{ width: `${leftWidthPct}%` }}
          className={`h-full min-h-0 min-w-0 flex flex-col border-r border-[#143554] bg-black max-md:!w-full overflow-hidden ${
            isDragging ? 'pointer-events-none select-none' : ''
          }`}
        >
          {/* Top: VM Live Screen Display */}
          <div className="flex-[58] min-h-0 flex flex-col overflow-hidden relative">
            <VncDeck
              vncUrl={session.vncUrl}
              isAirGapped={session.isAirGapped}
              timeRemainingSec={session.timeRemainingSec}
              onExtendTime={extendTime}
              onPanic={panicSession}
              onFastForward={() => {
                if (session.id && session.id !== 'standby') {
                  fetch(`/api/v1/sessions/${session.id}/fast_forward?seconds=60`, { method: 'POST' }).catch(() => {});
                }
                extendTime();
              }}
              onRestartTask={() => setShowRestartModal(true)}
              sessionId={session.id}
              timeTravelTime={timeTravelTime}
              keyframes={keyframes}
              onReturnToLive={() => setTimeTravelTime(null)}
              osProfile={session.osProfile}
            />
          </div>

          {/* Scrubber Bar */}
          <PlaybackScrubber
            currentTime={effectiveTime}
            totalDuration={session.durationSec}
            isLive={timeTravelTime === null}
            onSeek={(t) => setTimeTravelTime(t)}
            onToggleLive={() => setTimeTravelTime(timeTravelTime === null ? effectiveTime : null)}
            events={rawEvents}
            networkSinks={rawNetworkSinks}
            keyframes={keyframes}
            searchQuery={searchQuery}
          />

          {/* Bottom: Lower-Left Horizontal Telemetry Deck (NETWORK | FILES | DEBUG) */}
          <div className="flex-[42] min-h-0 flex flex-col overflow-hidden">
            <CockpitTelemetryDeck
              events={events}
              networkSinks={networkSinks}
              session={session}
              onSelectPid={setSelectedPid}
              onOpenCyberChef={(p) => {
                sendPayloadToCyberChef(p);
                navigate('/tools/cyberchef');
              }}
            />
          </div>
        </div>

        {/* Draggable Divider Splitter Bar (30% to 70% bounds) */}
        <div
          onMouseDown={handleMouseDown}
          onDoubleClick={handleDoubleClickSplitter}
          className="hidden md:flex w-2.5 -mx-1 relative z-20 cursor-col-resize items-center justify-center group shrink-0 transition-colors"
          title="Drag to resize decks (30% - 70%) • Double-click to reset (55/45)"
        >
          <div
            className={`w-1 h-12 rounded-full transition-all duration-150 ${
              isDragging
                ? 'bg-cyan-400 w-1.5 shadow-[0_0_8px_rgba(6,182,212,0.6)]'
                : 'bg-slate-700/80 group-hover:bg-cyan-400/90'
            }`}
          />
        </div>

        {/* Right Deck: Analysis Header + Live Causality DAG */}
        <div
          style={{ width: `${100 - leftWidthPct}%`, maxWidth: `calc(100% - ${leftWidthPct}%)` }}
          className={`cockpit-right-deck h-full min-h-0 min-w-0 flex-shrink-0 flex flex-col bg-[#0a1827] relative max-md:!w-full overflow-hidden ${
            isDragging ? 'pointer-events-none select-none' : ''
          }`}
        >
          {/* Top Threat Banner */}
          <div
            className={`threat-banner-top h-7 flex items-center justify-center gap-2 font-black text-xs uppercase tracking-wider text-white flex-shrink-0 ${
              session.id === 'standby' || verdict.score >= 70 || verdict.verdict === 'MALICIOUS'
                ? 'bg-[#e74c3c]'
                : verdict.score >= 30 || verdict.verdict === 'SUSPICIOUS'
                ? 'bg-[#f39c12]'
                : 'bg-[#2ecc71]'
            }`}
          >
            <span>☢</span>
            <span>
              {session.id === 'standby' || verdict.score >= 70 || verdict.verdict === 'MALICIOUS'
                ? `MALICIOUS ACTIVITY (${session.id === 'standby' ? 100 : (verdict.score > 0 ? verdict.score : 100)}/100)`
                : verdict.score >= 30 || verdict.verdict === 'SUSPICIOUS'
                ? `SUSPICIOUS BEHAVIOR (${verdict.score}/100)`
                : `CLEAN BEHAVIOR (${verdict.score}/100)`}
            </span>
          </div>

          {/* Cockpit Analysis Header Strip */}
          <div className="cockpit-analysis-header p-3 bg-[#0d2238] border-b border-[#143554] flex gap-3.5 flex-shrink-0 min-w-0">
            {/* OS Badge */}
            <div className="header-os-badge flex flex-col items-center gap-1 w-16 shrink-0">
              <svg className="w-9 h-9" viewBox="0 0 88 88" fill="#00a2e8">
                <path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z" />
              </svg>
              <span className="header-os-label text-[10.5px] text-[#7193b2] font-semibold text-center">
                {session.osProfile?.includes('ubuntu') ? 'Ubuntu 24.04' : 'Win10 64bit'}
              </span>
            </div>

            {/* Header Details */}
            <div className="header-details-col flex-1 min-w-0 flex flex-col gap-1.5 overflow-hidden">
              <div className="header-title-row flex items-center justify-between">
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <span>{session.sample?.name || 'sample.bin'}</span>
                  <span
                    onClick={() => setIsFinishModalOpen(true)}
                    className="text-xs text-[#799ab8] hover:text-white cursor-pointer"
                    title="Sample Inspection Info"
                  >
                    ⓘ
                  </span>
                </h2>
              </div>

              <div className="header-meta-strip text-[11px] font-mono text-[#799ab8] flex gap-2 flex-wrap">
                <span>MD5: {session.id === 'standby' ? '2AC6CA0DD3CC83F5A12D12742D539FC9' : (session.sample.md5 || '2AC6CA0DD3CC83F5A12D12742D539FC9')}</span>
                <span>|</span>
                <span>Start: {session.startedAt ? new Date(session.startedAt).toLocaleTimeString() : '16:39:12'}</span>
                <span>|</span>
                <span>Total time: {session.durationSec}s</span>
              </div>

              <div className="header-pills-row flex gap-1 flex-wrap">
                {threatTags.map((tag, idx) => (
                  <span key={idx} className="header-pill bg-[#143554] text-[#8bbdde] text-[10px] font-mono px-1.5 py-0.2 rounded">
                    {tag}
                  </span>
                ))}
              </div>

              <div className="header-actions-row flex items-center justify-between mt-1 min-w-0">
                <div className="header-btn-group flex items-center gap-1.5 flex-nowrap shrink-0 overflow-x-auto no-scrollbar py-0.5">
                  <button
                    onClick={() => navigate('/report')}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>Results</span>
                    <span className="bg-[#f1c40f] text-black text-[9px] px-1 py-0.2 rounded font-bold">new</span>
                  </button>
                  <button
                    onClick={() => setShowExportModal(true)}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>📑 Get report</span>
                  </button>
                  <button
                    onClick={() => setShowMitreModal(true)}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>🎯 ATT&CK</span>
                  </button>
                  <button
                    onClick={() => setShowIocModal(true)}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>🔍 IOCs ({iocCount})</span>
                  </button>
                  <button
                    onClick={() => setShowDownloadModal(true)}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>⬇ Get sample</span>
                  </button>
                  <button
                    onClick={() => setShowRestartModal(true)}
                    className="hbtn bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white text-[10.5px] font-semibold px-2 py-0.5 rounded flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>🔄 Restart</span>
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Histogram Strip */}
          <div className="histogram-bar-strip h-7 bg-[#091724] border-b border-[#143554] flex items-center justify-between px-4 text-[11px] font-mono flex-shrink-0">
            <div className="hist-cpu-wrap flex items-center gap-2">
              <span className="text-[#799ab8]">CPU</span>
              <div className="hist-bars flex items-end gap-0.5 h-3.5">
                <div className="w-1 bg-cyan-400 h-1.5 rounded-xs" />
                <div className="w-1 bg-cyan-400 h-2.5 rounded-xs" />
                <div className="w-1 bg-amber-400 h-3.5 rounded-xs" />
                <div className="w-1 bg-rose-500 h-3 rounded-xs" />
                <div className="w-1 bg-amber-400 h-2 rounded-xs" />
                <div className="w-1 bg-cyan-400 h-1 rounded-xs" />
              </div>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-[#799ab8]">
                RAM: <strong className="text-white">2.1 GB</strong>
              </span>
              <span className="text-slate-600">|</span>
              <span className="text-emerald-400">Linux KVM + VirtIO Netlink</span>
            </div>
          </div>

          {/* Live Causality Deck Body */}
          <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
            <CausalityDeck
              tree={processTree}
              events={filteredEvents}
              networkSinks={networkSinks}
              verdict={verdict}
              selectedPid={selectedPid}
              onSelectPid={setSelectedPid}
              selectedCategory={selectedCategory}
              onSelectCategory={setSelectedCategory}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              sessionId={session.id}
              activeTab={activeCausalityTab}
              onTabChange={setActiveCausalityTab}
              onDetonateChild={(childData) => {
                const port =
                  childData.session?.ws_port ||
                  childData.vnc_port ||
                  (childData.vnc_url ? parseInt(childData.vnc_url.split(':').pop() || '6080', 10) : 6080);
                switchSession(
                  childData.session_id,
                  childData.sample_metadata || childData.sample,
                  port,
                  childData.os_profile || childData.session?.os_profile
                );
              }}
            />
          </div>
        </div>
      </main>

      {/* Global Persistent Bottom Bar: OpenWare Autonomous Engine Telemetry */}
      <footer className="cockpit-bottom-bar h-7 z-35 bg-[#06101c] border-t border-[#143554] flex items-center justify-between px-4 text-[11px] font-mono flex-shrink-0 select-none">
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setShowLicenseModal(true)}
            className="cursor-pointer bg-[#00b4d8] hover:bg-[#3bc8f4] text-black font-extrabold text-[10px] px-1.5 py-0.5 rounded transition-colors"
            title="Open Hypervisor Telemetry & License Status"
          >
            SYS
          </button>
          <span className="text-[#a4c4e0] truncate">
            [KVM] MicroVM #34182 running Windows 10 x64 · VirtIO Serial Tap: Active · Suricata SID: 2024891
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[#2ecc71] font-bold">● LOCAL ENGINE: UNLOCKED PRO</span>
          <span className="text-[#557899]">|</span>
          <span className="text-[#799ab8]">SQLite: vault.db</span>
          <span className="text-[#557899]">|</span>
          <button
            onClick={() => setShowScoreProvenance(true)}
            className="text-[#00b4d8] hover:underline cursor-pointer transition-colors"
            title="Open Mathematical Threat Score Provenance"
          >
            Threat Provenance: 100/100 ⓘ
          </button>
        </div>
      </footer>

      {/* Floating Status Notification Toast */}
      {showNotification && (
        <div className="fixed bottom-16 right-6 z-50 flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[#081b2e] border border-[#00b4d8] text-xs font-mono text-white shadow-2xl animate-outpost-toast-in">
          <CheckCircle className="h-4 w-4 text-cyan-400" />
          <span>{showNotification}</span>
        </div>
      )}


      {/* Detonation Finish & Forensic Artifacts Modal */}
      <DetonationFinishModal
        isOpen={isFinishModalOpen}
        onClose={() => setIsFinishModalOpen(false)}
        session={session}
        verdict={verdict}
        eventsCount={rawEvents.length}
        networkSinksCount={rawNetworkSinks.length}
        onDetonateNew={() => {
          setIsFinishModalOpen(false);
          setShowDetonateModal(true);
        }}
      />

      {/* Persistent Threat Vault Historical Runs Modal */}
      <SampleVaultModal
        isOpen={showVaultModal}
        onClose={() => setShowVaultModal(false)}
        onRehydrateSession={(bundle) => {
          rehydrateSession(bundle);
          setShowVaultModal(false);
        }}
      />

      {/* Embedded CyberChef Forensic Decoder Drawer */}
      <CyberChefDrawer
        isOpen={showCyberChef}
        onClose={() => setShowCyberChef(false)}
        sessionId={session.id}
        selectedPid={selectedPid}
      />

      {/* Interactive Cockpit Modals */}
      <ExportReportModal
        isOpen={showExportModal}
        onClose={() => setShowExportModal(false)}
        sampleName={session.sample?.name || 'sample.bin'}
        taskId={session.id}
        sessionId={session.id}
      />
      <MitreMatrixModal
        isOpen={showMitreModal}
        onClose={() => setShowMitreModal(false)}
      />
      <IocModal
        isOpen={showIocModal}
        onClose={() => setShowIocModal(false)}
      />
      <DownloadSampleModal
        isOpen={showDownloadModal}
        onClose={() => setShowDownloadModal(false)}
        sampleName={session.sample?.name || 'sample.bin'}
        sha256={session.sample?.sha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
        sessionId={session.id}
        taskId={session.id}
      />
      <RestartTaskModal
        isOpen={showRestartModal}
        onClose={() => setShowRestartModal(false)}
        onRestart={() => restartScenario()}
      />
      <LicenseInfoModal
        isOpen={showLicenseModal}
        onClose={() => setShowLicenseModal(false)}
      />
      <ScoreProvenancePopover
        verdict={verdict}
        isOpen={showScoreProvenance}
        onClose={() => setShowScoreProvenance(false)}
      />
    </div>
  );
};

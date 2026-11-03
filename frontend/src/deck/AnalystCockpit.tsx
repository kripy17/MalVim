import React, { useState, useEffect, useRef, useCallback } from 'react';
import { TopBar } from './topbar/TopBar';
import { VncDeck } from './left/VncDeck';
import { CausalityDeck, CausalityTabType } from './right/CausalityDeck';
import { DetonationFinishModal } from './topbar/DetonationFinishModal';
import { SampleVaultModal } from './vault/SampleVaultModal';
import { CyberChefDrawer } from './drawers/CyberChefDrawer';
import { PlaybackScrubber } from './playback/PlaybackScrubber';
import { useTelemetryFeed } from './services/useTelemetryFeed';
import { AlertCircle, CheckCircle } from 'lucide-react';

export const AnalystCockpit: React.FC = () => {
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
  } = useTelemetryFeed();

  const [activeTheme, setActiveTheme] = useState('dark-obsidian');
  const [showDetonateModal, setShowDetonateModal] = useState(false);
  const [showVaultModal, setShowVaultModal] = useState(false);
  const [showCyberChef, setShowCyberChef] = useState(false);
  const [activeCausalityTab, setActiveCausalityTab] = useState<CausalityTabType>('dag');

  // Draggable Splitter State (30% to 70% bounds, persisted to localStorage)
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
      // Don't trigger shortcuts if focus is in an input, textarea, or contentEditable element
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

  // Handle Theme switching
  const handleSelectTheme = (theme: string, palette?: string) => {
    document.documentElement.setAttribute('data-theme', theme);
    if (palette) {
      document.documentElement.setAttribute('data-palette', palette);
      localStorage.setItem('malvim-palette', palette);
    } else {
      document.documentElement.removeAttribute('data-palette');
      localStorage.removeItem('malvim-palette');
    }
    localStorage.setItem('malvim-theme', theme);
    setActiveTheme(palette ? palette : theme);
  };

  return (
    <div className="flex flex-col h-screen w-screen overflow-hidden bg-base text-primary font-sans select-none">
      {/* Top Navigation Chrome */}
      <TopBar
        session={session}
        verdict={verdict}
        onExtendTime={extendTime}
        onTerminate={terminateSession}
        onPanic={panicSession}
        onScreenshot={() => {}}
        onRestart={restartScenario}
        wsConnected={wsConnected}
        activeTheme={activeTheme}
        onSelectTheme={handleSelectTheme}
        isOpenDetonateModal={showDetonateModal}
        onOpenDetonateModal={() => setShowDetonateModal(true)}
        onCloseDetonateModal={() => setShowDetonateModal(false)}
        onOpenFinishModal={() => setIsFinishModalOpen(true)}
        onOpenVaultModal={() => setShowVaultModal(true)}
        onOpenCyberChef={() => setShowCyberChef(true)}
        onDetonateSuccess={(data) => {
          const port =
            data.session?.ws_port ||
            data.vnc_port ||
            (data.vnc_url ? parseInt(data.vnc_url.split(':').pop() || '6080', 10) : undefined);
          switchSession(
            data.session_id,
            data.sample_metadata || data.sample,
            port,
            data.os_profile || data.session?.os_profile
          );
        }}
      />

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
        className={`flex-1 p-2 flex flex-col md:flex-row min-h-0 overflow-hidden bg-[#080C14] ${
          isDragging ? 'select-none cursor-col-resize' : ''
        }`}
      >
        {/* Left Deck: In-Browser Interactive Desktop Viewport */}
        <div
          style={{ width: `${leftWidthPct}%` }}
          className={`h-full min-h-0 flex flex-col pr-0.5 max-md:!w-full ${
            isDragging ? 'pointer-events-none select-none' : ''
          }`}
        >
          <VncDeck
            vncUrl={session.vncUrl}
            isAirGapped={session.isAirGapped}
            timeRemainingSec={session.timeRemainingSec}
            onExtendTime={extendTime}
            sessionId={session.id}
            timeTravelTime={timeTravelTime}
            keyframes={keyframes}
            onReturnToLive={() => setTimeTravelTime(null)}
            osProfile={session.osProfile}
          />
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

        {/* Right Deck: Live Causality DAG & Behavioral Telemetry Stream */}
        <div
          style={{ width: `${100 - leftWidthPct}%` }}
          className={`h-full min-h-0 flex flex-col pl-0.5 max-md:!w-full ${
            isDragging ? 'pointer-events-none select-none' : ''
          }`}
        >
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
      </main>

      {/* Visual Time-Travel Scrubbing & Synchronous Detonation Playback */}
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

      {/* Floating Status Notification Toast */}
      {showNotification && (
        <div className="fixed bottom-16 right-6 z-50 flex items-center gap-2 px-4 py-2.5 rounded-xl bg-overlay border border-strong text-xs font-mono text-primary shadow-2xl animate-outpost-toast-in">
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
    </div>
  );
};

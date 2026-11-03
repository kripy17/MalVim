import React, { useState, useEffect } from 'react';
import { TopBar } from './topbar/TopBar';
import { VncDeck } from './left/VncDeck';
import { CausalityDeck, CausalityTabType } from './right/CausalityDeck';
import { DetonationFinishModal } from './topbar/DetonationFinishModal';
import { SampleVaultModal } from './vault/SampleVaultModal';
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
  const [activeCausalityTab, setActiveCausalityTab] = useState<CausalityTabType>('dag');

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

      // Detonation modal: Ctrl+U or Ctrl+K or Cmd+U or Cmd+K
      if ((e.ctrlKey || e.metaKey) && (e.key === 'u' || e.key === 'k')) {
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
  }, [showDetonateModal, showVaultModal, isFinishModalOpen, selectedPid]);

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
        onExtendTime={extendTime}
        onTerminate={terminateSession}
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

      {/* Main Dual-Deck Operational Cockpit */}
      <main className="flex-1 p-3 grid grid-cols-1 lg:grid-cols-12 gap-3 min-h-0 overflow-hidden">
        {/* Left Deck: In-Browser Interactive Desktop Viewport */}
        <div className="lg:col-span-7 h-full min-h-0 flex flex-col">
          <VncDeck
            vncUrl={session.vncUrl}
            isAirGapped={session.isAirGapped}
            timeRemainingSec={session.timeRemainingSec}
            onExtendTime={extendTime}
            sessionId={session.id}
            timeTravelTime={timeTravelTime}
            keyframes={keyframes}
            onReturnToLive={() => setTimeTravelTime(null)}
          />
        </div>

        {/* Right Deck: Live Causality DAG & Behavioral Telemetry Stream */}
        <div className="lg:col-span-5 h-full min-h-0 flex flex-col">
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
    </div>
  );
};

import React, { useState, useEffect } from 'react';
import { TopBar } from './topbar/TopBar';
import { VncDeck } from './left/VncDeck';
import { CausalityDeck } from './right/CausalityDeck';
import { DetonationFinishModal } from './topbar/DetonationFinishModal';
import { useTelemetryFeed } from './services/useTelemetryFeed';
import { AlertCircle, CheckCircle } from 'lucide-react';

export const AnalystCockpit: React.FC = () => {
  const {
    session,
    events,
    filteredEvents,
    networkSinks,
    processTree,
    selectedPid,
    setSelectedPid,
    selectedCategory,
    setSelectedCategory,
    searchQuery,
    setSearchQuery,
    connectionMode,
    setConnectionMode,
    wsConnected,
    verdict,
    showNotification,
    extendTime,
    terminateSession,
    restartScenario,
    switchSession,
    isFinishModalOpen,
    setIsFinishModalOpen,
  } = useTelemetryFeed();

  const [activeTheme, setActiveTheme] = useState('dark-obsidian');
  const [showDetonateModal, setShowDetonateModal] = useState(false);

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
        connectionMode={connectionMode}
        onToggleConnectionMode={setConnectionMode}
        wsConnected={wsConnected}
        activeTheme={activeTheme}
        onSelectTheme={handleSelectTheme}
        isOpenDetonateModal={showDetonateModal}
        onOpenDetonateModal={() => setShowDetonateModal(true)}
        onCloseDetonateModal={() => setShowDetonateModal(false)}
        onOpenFinishModal={() => setIsFinishModalOpen(true)}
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
            connectionMode={connectionMode}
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
            connectionMode={connectionMode}
            sessionId={session.id}
          />
        </div>
      </main>

      {/* Floating Status Notification Toast */}
      {showNotification && (
        <div className="fixed bottom-6 right-6 z-50 flex items-center gap-2 px-4 py-2.5 rounded-xl bg-overlay border border-strong text-xs font-mono text-primary shadow-2xl animate-outpost-toast-in">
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
        eventsCount={events.length}
        networkSinksCount={networkSinks.length}
        onDetonateNew={() => {
          setIsFinishModalOpen(false);
          setShowDetonateModal(true);
        }}
      />
    </div>
  );
};

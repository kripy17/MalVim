import React, { useEffect, Suspense } from 'react';
import './theme/anyrun_blueprint.css';
import { BrowserRouter, Routes, Route, Navigate, useNavigate, useLocation } from 'react-router-dom';
import { TelemetryProvider, useTelemetryContext } from './context/TelemetryContext';
import { NavigationRail } from './components/navigation/NavigationRail';
import { SampleUploadModal } from './deck/topbar/SampleUploadModal';
import { HotkeyHelpModal } from './components/modals/HotkeyHelpModal';
import { AuthUnlockModal } from './components/modals/AuthUnlockModal';
import { CommandPalette } from './components/palette/CommandPalette';
import { AppErrorBoundary } from './components/common/AppErrorBoundary';
import { ToastContainer } from './components/common/ToastContainer';
import { PersistentLiveVmPill } from './components/common/PersistentLiveVmPill';
import {
  getAuthState,
  installGlobalAuthFetchInterceptor,
  syncAuthSessionFromServer,
  type AuthState,
} from './utils/authClient';
import { Lock, ShieldCheck } from 'lucide-react';

installGlobalAuthFetchInterceptor();

// Route-level code-splitting (Lazy Loading for sub-500kB chunks)
const WelcomeView = React.lazy(() => import('./views/WelcomeView').then((m) => ({ default: m.WelcomeView })));
const VaultView = React.lazy(() => import('./views/VaultView').then((m) => ({ default: m.VaultView })));
const SandboxView = React.lazy(() => import('./views/SandboxView').then((m) => ({ default: m.SandboxView })));
const CyberChefView = React.lazy(() => import('./views/CyberChefView').then((m) => ({ default: m.CyberChefView })));
const ReportView = React.lazy(() => import('./views/ReportView').then((m) => ({ default: m.ReportView })));
const DifferentialView = React.lazy(() => import('./views/DifferentialView').then((m) => ({ default: m.DifferentialView })));
const RetroHuntView = React.lazy(() => import('./views/RetroHuntView').then((m) => ({ default: m.RetroHuntView })));
const PurpleTeamView = React.lazy(() => import('./views/PurpleTeamView').then((m) => ({ default: m.PurpleTeamView })));
const ClusterDashboardView = React.lazy(() => import('./views/ClusterDashboardView').then((m) => ({ default: m.ClusterDashboardView })));
const SettingsView = React.lazy(() => import('./views/SettingsView').then((m) => ({ default: m.SettingsView })));
const ThreatIntelView = React.lazy(() => import('./views/ThreatIntelView').then((m) => ({ default: m.ThreatIntelView })));

const ViewLoadingFallback: React.FC = () => (
  <div className="h-full w-full flex flex-col items-center justify-center bg-[#060b13] text-[#00b4d8] font-mono text-xs gap-3 select-none">
    <div className="w-8 h-8 rounded-full border-2 border-[#1a3654] border-t-[#00b4d8] animate-spin" />
    <span className="tracking-wider uppercase text-slate-400">Loading Forensic View...</span>
  </div>
);

const AppLayout: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const {
    session,
    showDetonateModal,
    setShowDetonateModal,
    showHotkeyHelpModal,
    setShowHotkeyHelpModal,
    switchSession,
    showNotification,
    toasts,
    dismissToast,
    stagedSampleFile,
    setStagedSampleFile,
  } = useTelemetryContext();

  const [showCommandPalette, setShowCommandPalette] = React.useState(false);
  const [showAuthModal, setShowAuthModal] = React.useState(false);
  const [authModalReason, setAuthModalReason] = React.useState<string | undefined>(undefined);
  const [authState, setAuthState] = React.useState<AuthState>(() => getAuthState());

  // Global Auth Event Listeners (triggered automatically on 401 or credential change)
  useEffect(() => {
    const handleAuthRequired = (e: Event) => {
      const detail = (e as CustomEvent)?.detail;
      setAuthModalReason(detail?.reason || 'Authentication credentials required for this operation.');
      setShowAuthModal(true);
    };

    const handleAuthUpdated = (e: Event) => {
      const detail = (e as CustomEvent)?.detail;
      setAuthState(detail || getAuthState());
    };

    window.addEventListener('openware:auth-required', handleAuthRequired);
    window.addEventListener('openware:auth-updated', handleAuthUpdated);
    void syncAuthSessionFromServer().then((state) => setAuthState(state));
    return () => {
      window.removeEventListener('openware:auth-required', handleAuthRequired);
      window.removeEventListener('openware:auth-updated', handleAuthUpdated);
    };
  }, []);

  // Fast Beacon Teardown: terminate active hypervisor session when analyst unloads/closes tab
  useEffect(() => {
    const handleBeforeUnload = () => {
      if (
        session &&
        session.id &&
        session.id !== 'standby' &&
        session.status !== 'completed' &&
        session.status !== 'terminating' &&
        (session.status === 'running' || session.status === 'interacting' || session.timeRemainingSec > 0)
      ) {
        try {
          const endpoint = `/api/v1/sessions/${encodeURIComponent(session.id)}/terminate`;
          const curAuth = getAuthState();
          if (curAuth.isAuthenticated) {
            fetch(endpoint, { method: 'POST', keepalive: true }).catch(() => {});
          } else if (navigator.sendBeacon) {
            navigator.sendBeacon(endpoint);
          } else {
            fetch(endpoint, { method: 'POST', keepalive: true }).catch(() => {});
          }
        } catch (e) {
          console.warn('Failed to send teardown beacon:', e);
        }
      }
    };

    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [session]);

  // Cross-window and reactive theme listener
  useEffect(() => {
    const applySavedTheme = () => {
      try {
        const theme =
          localStorage.getItem('malvim_theme') ||
          localStorage.getItem('malvim-theme') ||
          'blueprint';
        document.documentElement.setAttribute('data-theme', theme);
      } catch {}
    };

    const handleThemeEvent = (e: any) => {
      const theme = e.detail?.theme;
      if (theme) {
        document.documentElement.setAttribute('data-theme', theme);
      }
    };

    let channel: BroadcastChannel | null = null;
    try {
      channel = new BroadcastChannel('malvim_theme_channel');
      channel.onmessage = (event) => {
        if (event.data?.theme) {
          document.documentElement.setAttribute('data-theme', event.data.theme);
        }
      };
    } catch {}

    window.addEventListener('malvim:theme_change', handleThemeEvent);
    window.addEventListener('storage', applySavedTheme);

    return () => {
      window.removeEventListener('malvim:theme_change', handleThemeEvent);
      window.removeEventListener('storage', applySavedTheme);
      channel?.close();
    };
  }, []);

  // Expose global showPage helper for tests and external scripts
  useEffect(() => {
    (window as any).showPage = (page: string) => {
      switch (page.toLowerCase()) {
        case 'welcome':
          navigate('/welcome');
          break;
        case 'cockpit':
        case 'sandbox':
          navigate('/sandbox');
          break;
        case 'cyberchef':
        case 'tools/cyberchef':
          navigate('/tools/cyberchef');
          break;
        case 'report':
          navigate('/report');
          break;
        case 'differential':
          navigate('/differential');
          break;
        case 'retro-hunt':
        case 'retro_hunt':
        case 'tools/retro-hunt':
          navigate('/tools/retro-hunt');
          break;
        case 'purple-team':
        case 'purple_team':
        case 'tools/purple-team':
          navigate('/tools/purple-team');
          break;
        case 'cluster':
        case 'tools/cluster':
        case 'harvester':
          navigate('/tools/cluster');
          break;
        case 'palette':
        case 'command-palette':
        case 'command_palette':
          setShowCommandPalette(true);
          break;
        case 'submissions':
        case 'vault':
          navigate('/vault');
          break;
        case 'intel':
        case 'threat-intel':
        case 'threat_intel':
          navigate('/intel');
          break;
        case 'settings':
          navigate('/settings');
          break;
        default:
          navigate('/welcome');
      }
    };

    return () => {
      delete (window as any).showPage;
    };
  }, [navigate]);

  // Global Keyboard Shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Global Ctrl+K / Cmd+K trigger palette anywhere even if inside inputs
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        setShowCommandPalette((prev) => !prev);
        return;
      }

      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable ||
          Boolean(target.closest?.('#vnc-canvas, .novnc-canvas, [data-novnc], canvas, .noVNC_canvas')))
      ) {
        return;
      }

      // If in Cockpit (/sandbox), tactical hotkeys (1-3 layout, Space pause, X terminate, C cyberchef) take precedence
      const isSandbox =
        (typeof window !== 'undefined' && window.location.pathname.startsWith('/sandbox')) ||
        location.pathname.startsWith('/sandbox');

      if (isSandbox) {
        if (e.key === '?') {
          setShowHotkeyHelpModal((prev) => !prev);
        } else if (e.key === 'Escape') {
          setShowDetonateModal(false);
          setShowHotkeyHelpModal(false);
        }
        return;
      }

      if (e.key === '1') {
        navigate('/welcome');
      } else if (e.key === '2') {
        navigate('/vault');
      } else if (e.key === '3') {
        navigate('/sandbox');
      } else if (e.key === '4') {
        navigate('/report');
      } else if (e.key === '+' || e.key === '=') {
        setShowDetonateModal(true);
      } else if (e.key === '?') {
        setShowHotkeyHelpModal(true);
      } else if (e.key === 'Escape') {
        setShowDetonateModal(false);
        setShowHotkeyHelpModal(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [navigate, location.pathname, setShowDetonateModal, setShowHotkeyHelpModal]);

  const handleDetonateSuccess = (data: any) => {
    const sessId =
      data?.session_id ||
      (data?.session && typeof data.session === 'object' ? (data.session.session_id || data.session.id) : undefined);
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
      setShowDetonateModal(false);
      navigate(`/sandbox?session=${sessId}`);
    } else {
      setShowDetonateModal(false);
      navigate('/sandbox');
    }
  };

  const isDetachedScreen = new URLSearchParams(location.search).get('detached') === 'screen';

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#060b13] text-slate-100 font-sans antialiased">
      {/* Navigation Rail (210px expanded / 56px collapsed) */}
      {!isDetachedScreen && <NavigationRail />}

      {/* Main View Area with Suspense Lazy-Loading Fallback */}
      <main className="flex-1 h-screen overflow-hidden flex flex-col relative bg-[#060b13]">
        {/* Global Persistent Live VM Top Bar across all views outside sandbox */}
        {!isDetachedScreen && !location.pathname.startsWith('/sandbox') && (
          <header className="h-10 bg-[#071321] border-b border-[#143554] px-4 flex items-center justify-between z-30 shrink-0 select-none">
            <div className="flex items-center gap-3">
              <span className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-bold uppercase tracking-wider">
                <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
                OpenWare SOC Workbench
              </span>
              <span className="text-slate-600 text-xs">|</span>
              <span className="text-slate-400 font-mono text-xs capitalize">
                {location.pathname.replace('/', '').replace('tools/', '').replace('-', ' ') || 'Dashboard'}
              </span>
            </div>
            <div className="flex items-center gap-3">
              <PersistentLiveVmPill />
              <button
                type="button"
                id="btn-global-auth-status"
                onClick={() => {
                  setAuthModalReason(undefined);
                  setShowAuthModal(true);
                }}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border font-mono text-[10.5px] font-bold transition-all cursor-pointer ${
                  authState.isAuthenticated
                    ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300 hover:bg-emerald-900/50'
                    : 'bg-[#081526] border-[#1a3654] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300'
                }`}
                title={
                  authState.isAuthenticated
                    ? `Authenticated as ${authState.userId || 'user'} (${authState.role || 'analyst'}) — Click to manage session`
                    : 'Click to authenticate with Analyst or Admin API Key'
                }
              >
                {authState.isAuthenticated ? (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="uppercase">{authState.role || 'analyst'}</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-3.5 h-3.5 text-amber-400" />
                    <span>Auth</span>
                  </>
                )}
              </button>
            </div>
          </header>
        )}
        <Suspense fallback={<ViewLoadingFallback />}>
          <Routes>
            <Route path="/" element={<Navigate to="/welcome" replace />} />
            <Route path="/welcome" element={<WelcomeView />} />
            <Route path="/vault" element={<VaultView />} />
            <Route path="/cockpit" element={<Navigate to="/sandbox" replace />} />
            <Route path="/sandbox" element={<SandboxView />} />
            <Route path="/sandbox/:sessionId" element={<SandboxView />} />
            <Route path="/tools/cyberchef" element={<CyberChefView />} />
            <Route path="/cyberchef" element={<CyberChefView />} />
            <Route path="/report" element={<ReportView />} />
            <Route path="/report/:sessionId" element={<ReportView />} />
            <Route path="/differential" element={<DifferentialView />} />
            <Route path="/tools/retro-hunt" element={<RetroHuntView />} />
            <Route path="/retro-hunt" element={<Navigate to="/tools/retro-hunt" replace />} />
            <Route path="/tools/purple-team" element={<PurpleTeamView />} />
            <Route path="/purple-team" element={<Navigate to="/tools/purple-team" replace />} />
            <Route path="/tools/cluster" element={<ClusterDashboardView />} />
            <Route path="/cluster" element={<Navigate to="/tools/cluster" replace />} />
            <Route path="/intel" element={<ThreatIntelView />} />
            <Route path="/settings" element={<SettingsView />} />
            <Route path="*" element={<Navigate to="/welcome" replace />} />
          </Routes>
        </Suspense>
      </main>

      {/* Global Modals */}
      <SampleUploadModal
        isOpen={showDetonateModal}
        onClose={() => {
          setStagedSampleFile(null);
          setShowDetonateModal(false);
        }}
        onDetonateSuccess={(data) => {
          setStagedSampleFile(null);
          handleDetonateSuccess(data);
        }}
      />

      <HotkeyHelpModal
        isOpen={showHotkeyHelpModal}
        onClose={() => setShowHotkeyHelpModal(false)}
      />

      <CommandPalette
        isOpen={showCommandPalette}
        onClose={() => setShowCommandPalette(false)}
      />

      <AuthUnlockModal
        isOpen={showAuthModal}
        onClose={() => {
          setShowAuthModal(false);
          setAuthModalReason(undefined);
        }}
        reason={authModalReason}
        onAuthenticated={(state) => {
          setAuthState(state);
        }}
      />

      {/* Unified Global Toast Notification System */}
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />

      {/* Backward-compatible Transient Notification Pill (Bottom-left in Sandbox to stay clear of Score ring) */}
      {showNotification && (
        <div
          className={`fixed ${
            location.pathname.startsWith('/sandbox') ? 'bottom-10 left-4' : 'bottom-4 left-4'
          } bg-[#0b1726] border border-[#00b4d8] text-white px-4 py-2 rounded-xl shadow-2xl font-mono text-xs z-50 flex items-center gap-2`}
        >
          <span className="w-2 h-2 rounded-full bg-[#00b4d8]" />
          <span>{showNotification}</span>
        </div>
      )}
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AppErrorBoundary>
      <BrowserRouter>
        <TelemetryProvider>
          <AppLayout />
        </TelemetryProvider>
      </BrowserRouter>
    </AppErrorBoundary>
  );
};

export default App;

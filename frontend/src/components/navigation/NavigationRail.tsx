import React from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import {
  Database,
  Monitor,
  Wrench,
  FileText,
  Plus,
  HelpCircle,
  Shield,
  Split,
  SearchCode,
  Crosshair,
  Server,
  Settings,
  Globe,
} from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { useBackendHealth } from '../../hooks/useBackendHealth';
import { BackendDiagnosticsModal } from '../modals/BackendDiagnosticsModal';

export const NavigationRail: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;
  const { isHealthy, error: healthError, retry: retryHealth } = useBackendHealth();
  const [showDiagModal, setShowDiagModal] = React.useState(false);

  // Native Blueprint Auto-Collapse Rules:
  // - /sandbox, /vault, /tools/cyberchef, /cyberchef: 56px collapsed
  // - /welcome, /report: 210px expanded
  const isCollapsed =
    currentPath.startsWith('/sandbox') ||
    currentPath === '/vault' ||
    currentPath.startsWith('/tools/cyberchef') ||
    currentPath === '/cyberchef' ||
    currentPath.startsWith('/differential') ||
    currentPath.startsWith('/tools/retro-hunt') ||
    currentPath.startsWith('/tools/purple-team') ||
    currentPath.startsWith('/purple-team') ||
    currentPath.startsWith('/tools/cluster') ||
    currentPath === '/cluster';

  const { setShowDetonateModal, setShowHotkeyHelpModal, wsConnected } = useTelemetryContext();

  const navItems = [
    {
      label: 'Threat Vault',
      path: '/vault',
      icon: Database,
      title: 'Local SQLite Threat Vault (vault.db)',
    },
    {
      label: 'Interactive Cockpit',
      path: '/sandbox',
      icon: Monitor,
      title: 'QEMU KVM Interactive Cockpit',
      status: wsConnected ? 'live' : undefined,
    },
    {
      label: 'Differential Matrix',
      path: '/differential',
      icon: Split,
      title: 'Multi-Environment Differential Detonation Matrix',
    },
    {
      label: 'Retroactive Hunter',
      path: '/tools/retro-hunt',
      icon: SearchCode,
      title: 'Threat Vault Retroactive Rule Hunter (Sigma/YARA)',
    },
    {
      label: 'Purple Team',
      path: '/tools/purple-team',
      icon: Crosshair,
      title: 'ATT&CK Purple Team Atomic Benchmark',
    },
    {
      label: 'Cluster & Pools',
      path: '/tools/cluster',
      icon: Server,
      title: 'Scaled Cluster, MicroVM Pools & Threat Harvester',
    },
    {
      label: 'CyberChef Studio',
      path: '/tools/cyberchef',
      icon: Wrench,
      title: 'CyberChef Deobfuscation Studio',
    },
    {
      label: 'Forensic Dossier',
      path: '/report',
      icon: FileText,
      title: 'Executive Forensic Dossier',
    },
    {
      label: 'Threat Intel Hub',
      path: '/intel',
      icon: Globe,
      title: 'Global Threat Intel, C2 Network Indicators & Firewall EDL Blocklist',
    },
    {
      label: 'Workbench Settings',
      path: '/settings',
      icon: Settings,
      title: 'Workbench Preferences, Themes, Defaults & SIEM Integrations',
    },
  ];

  const isActive = (path: string) => {
    if (path === '/sandbox' && (currentPath === '/sandbox' || currentPath.startsWith('/sandbox/'))) {
      return true;
    }
    if (path === '/vault' && currentPath === '/vault') return true;
    if (path === '/tools/cyberchef' && (currentPath === '/tools/cyberchef' || currentPath === '/cyberchef')) return true;
    if (path === '/report' && (currentPath === '/report' || currentPath.startsWith('/report/'))) return true;
    if (path === '/differential' && currentPath.startsWith('/differential')) return true;
    if (path === '/tools/retro-hunt' && currentPath.startsWith('/tools/retro-hunt')) return true;
    if (path === '/tools/purple-team' && (currentPath.startsWith('/tools/purple-team') || currentPath.startsWith('/purple-team'))) return true;
    if (path === '/tools/cluster' && (currentPath.startsWith('/tools/cluster') || currentPath === '/cluster')) return true;
    if (path === '/intel' && currentPath.startsWith('/intel')) return true;
    if (path === '/settings' && currentPath.startsWith('/settings')) return true;
    return false;
  };

  return (
    <aside
      id="main-rail"
      className={`ar-rail ${isCollapsed ? 'collapsed' : ''} h-screen bg-[#081422] border-r border-[#143554] flex flex-col flex-shrink-0 transition-all duration-200 z-40 select-none ${
        isCollapsed ? 'w-[56px]' : 'w-[210px]'
      }`}
      style={{ width: isCollapsed ? '56px' : '210px' }}
    >
      {/* Brand Header */}
      <div
        onClick={() => navigate('/welcome')}
        className={`rail-header p-[14px_12px_10px_12px] flex items-center ${
          isCollapsed ? 'justify-center' : 'gap-2.5'
        } cursor-pointer group hover:bg-[#0c1f33] transition-colors`}
        title="OpenWare v0.1 Autonomous Malware Workbench"
      >
        <div className="ar-logo-mark w-7 h-7 rounded bg-[#00b4d8]/15 border border-[#00b4d8]/40 flex items-center justify-center flex-shrink-0 text-[#00b4d8]">
          <Shield className="w-4 h-4" />
        </div>
        {!isCollapsed && (
          <div className="ar-logo-text flex items-center gap-1.5 overflow-hidden">
            <span className="text-[14px] font-extrabold text-white tracking-wider">OPENWARE</span>
            <span className="text-[9.5px] font-mono text-[#00b4d8] bg-[#00b4d8]/15 border border-[#00b4d8]/30 px-1 py-0.2 rounded font-semibold">
              v0.1
            </span>
          </div>
        )}
      </div>

      {/* New Analysis Primary CTA Button (38x38 square when collapsed) */}
      <div className="rail-btn-wrap p-[10px_12px_14px_12px]">
        <button
          id="btn-nav-new-analysis"
          onClick={() => setShowDetonateModal(true)}
          className={`ar-new-task-btn bg-[#00b4d8] hover:bg-[#3bc8f4] active:bg-[#0096b7] text-[#03131D] font-bold rounded flex items-center justify-center cursor-pointer shadow-[0_2px_10px_rgba(0,180,216,0.35)] transition-all ${
            isCollapsed ? 'w-[38px] h-[38px] p-0 mx-auto' : 'w-full h-[38px] text-[12.5px] px-3 gap-2'
          }`}
          title="New Detonation Analysis"
        >
          <Plus className="w-4 h-4 flex-shrink-0 stroke-[2.5]" />
          {!isCollapsed && <span className="font-bold tracking-tight">New Analysis</span>}
        </button>
      </div>

      {/* Main Navigation Links */}
      <div className="rail-menu-list flex-1 flex flex-col gap-1 px-2 overflow-y-auto">
        {navItems.map((item) => {
          const active = isActive(item.path);
          const Icon = item.icon;
          return (
            <button
              key={item.path}
              onClick={() => navigate(item.path)}
              className={`ar-nav-item flex items-center gap-3 rounded text-[12.5px] font-medium transition-all cursor-pointer ${
                active
                  ? 'active bg-[#00b4d8]/15 text-[#00b4d8] font-semibold border-l-2 border-[#00b4d8] shadow-sm'
                  : 'text-[#c4d7e6] hover:bg-white/5 hover:text-white'
              } ${isCollapsed ? 'justify-center p-[10px_0]' : 'p-[9px_10px]'}`}
              title={item.title}
            >
              <Icon className="w-[17px] h-[17px] flex-shrink-0" />
              {!isCollapsed && (
                <div className="flex items-center justify-between w-full min-w-0 pr-1">
                  <span className="truncate pr-1">{item.label}</span>
                  {item.status === 'live' && (
                    <span
                      className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse ml-auto shrink-0"
                      title="Live Telemetry Connected"
                    />
                  )}
                </div>
              )}
            </button>
          );
        })}
      </div>

      {/* Dynamic Backend Health & System Status Strip */}
      {!isCollapsed ? (
        <div className="rail-footer-strip p-2.5 border-t border-[#1a3654] flex flex-col gap-2 bg-[#060b13]">
          <div
            onClick={() => setShowDiagModal(true)}
            className={`p-2 rounded-xl border font-mono text-[9.5px] flex flex-col gap-1 cursor-pointer transition-all ${
              isHealthy
                ? 'bg-[#0b1726] border-[#1a3654] hover:border-[#00b4d8]/60 text-slate-400'
                : 'bg-rose-950/30 border-rose-500/50 hover:border-rose-400 text-rose-200 shadow-[0_0_12px_rgba(244,63,94,0.2)]'
            }`}
            title="Click for Backend Diagnostics"
          >
            <div className="flex items-center justify-between gap-1 font-bold min-w-0">
              <span className={`flex items-center gap-1 whitespace-nowrap truncate ${isHealthy ? 'text-emerald-400' : 'text-rose-400 font-extrabold'}`}>
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${isHealthy ? 'bg-emerald-400' : 'bg-rose-500 animate-pulse'}`} />
                <span className="truncate">{isHealthy ? 'ONLINE :8000' : 'OFFLINE'}</span>
              </span>
              <span className={`text-[8.5px] whitespace-nowrap shrink-0 ${isHealthy ? 'text-slate-500' : 'text-rose-400 font-bold underline'}`}>
                {isHealthy ? 'KVM READY' : 'FIX'}
              </span>
            </div>
            <div className="text-slate-400 truncate">
              {isHealthy ? 'Storage: SQLite vault.db' : 'Port 8000 Unreachable'}
            </div>
            <div className={isHealthy ? 'text-cyan-400/90 text-[8.5px]' : 'text-rose-300 text-[8.5px]'}>
              {isHealthy ? 'Zero External Leaks' : 'Detonations Disabled'}
            </div>
          </div>
        </div>
      ) : (
        <div className="border-t border-[#1a3654] p-2 flex justify-center bg-[#060b13]">
          <button
            type="button"
            onClick={() => setShowDiagModal(true)}
            className={`w-3.5 h-3.5 rounded-full flex items-center justify-center transition-all cursor-pointer ${
              isHealthy ? 'bg-emerald-500/20 hover:bg-emerald-500/40' : 'bg-rose-500/30 hover:bg-rose-500/60 animate-pulse'
            }`}
            title={isHealthy ? 'Backend Online (127.0.0.1:8000)' : 'Backend Offline! Click for diagnostics'}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${isHealthy ? 'bg-emerald-400' : 'bg-rose-400'}`} />
          </button>
        </div>
      )}

      {/* Action icons bar (Hotkeys only, no chevrons) */}
      <div
        className={`rail-footer-list border-t border-[#1a3654] flex items-center ${
          isCollapsed ? 'justify-center p-[10px_0]' : 'p-2.5 justify-start'
        } text-slate-400 text-xs bg-[#060b13]`}
      >
        <button
          onClick={() => setShowHotkeyHelpModal(true)}
          className={`ar-nav-item flex items-center gap-1.5 hover:text-white transition-colors cursor-pointer rounded hover:bg-slate-800/60 font-mono text-[11px] ${
            isCollapsed ? 'p-1.5 justify-center' : 'p-1'
          }`}
          title="Keyboard Shortcuts [?]"
        >
          <HelpCircle className="w-4 h-4 flex-shrink-0" />
          {!isCollapsed && <span>Hotkeys [?]</span>}
        </button>
      </div>

      <BackendDiagnosticsModal
        isOpen={showDiagModal}
        onClose={() => setShowDiagModal(false)}
        isHealthy={isHealthy}
        error={healthError}
        onRetry={retryHealth}
      />
    </aside>
  );
};

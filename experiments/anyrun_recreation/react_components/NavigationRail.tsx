import React from 'react';

export type ActiveNavPage = 'welcome' | 'vault' | 'cockpit' | 'cyberchef' | 'report';

export interface NavigationRailProps {
  activePage: ActiveNavPage;
  isCollapsed?: boolean;
  onPageChange: (page: ActiveNavPage) => void;
  onNewAnalysis: () => void;
  onOpenHotkeyHelp?: () => void;
}

export const NavigationRail: React.FC<NavigationRailProps> = ({
  activePage,
  isCollapsed = false,
  onPageChange,
  onNewAnalysis,
  onOpenHotkeyHelp,
}) => {
  return (
    <aside
      className={`h-screen bg-[#081624] border-r border-[#143554] flex flex-col flex-shrink-0 transition-all duration-200 z-50 select-none ${
        isCollapsed ? 'w-[56px]' : 'w-[220px]'
      }`}
    >
      {/* Brand Header */}
      <div
        onClick={() => onPageChange('welcome')}
        className="p-[14px_14px_10px_14px] flex items-center gap-[10px] cursor-pointer"
        title="OPENWARE v0.1-pro Autonomous Malware Workbench"
      >
        <svg className="w-7 h-7 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="#00b4d8" strokeWidth="2">
          <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="rgba(0,180,216,0.15)" />
          <circle cx="12" cy="12" r="3" fill="#00b4d8" />
          <line x1="12" y1="2" x2="12" y2="9" stroke="#00b4d8" strokeWidth="2" />
        </svg>
        {!isCollapsed && (
          <div className="text-[16px] font-extrabold text-white flex items-center gap-1.5 whitespace-nowrap">
            <span>OPENWARE</span>
            <span className="text-[10px] font-mono text-[#00b4d8] bg-[#00b4d8]/15 border border-[#00b4d8]/40 px-1.5 py-0.2 rounded">
              v0.1
            </span>
          </div>
        )}
      </div>

      {/* New Analysis CTA Button */}
      <div className="p-[10px_14px_14px_14px]">
        <button
          onClick={onNewAnalysis}
          className={`bg-[#00b4d8] hover:bg-[#3bc8f4] text-[#03131D] font-bold rounded flex items-center justify-center gap-2 cursor-pointer shadow-[0_2px_8px_rgba(0,180,216,0.35)] transition-all ${
            isCollapsed ? 'w-[38px] h-[38px] p-0 mx-auto' : 'w-full h-[38px] text-[13px]'
          }`}
        >
          <svg className="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
            <line x1="12" y1="5" x2="12" y2="19" />
            <line x1="5" y1="12" x2="19" y2="12" />
          </svg>
          {!isCollapsed && <span>New Analysis</span>}
        </button>
      </div>

      {/* Main Navigation Links */}
      <div className="flex-1 flex flex-col gap-1 px-2 overflow-y-auto">
        <button
          onClick={() => onPageChange('vault')}
          className={`flex items-center gap-3 p-[9px_12px] rounded text-[13px] font-medium transition-colors cursor-pointer ${
            activePage === 'vault'
              ? 'bg-[#00b4d8]/15 text-[#00b4d8] font-semibold border-l-2 border-[#00b4d8]'
              : 'text-[#c4d7e6] hover:bg-white/5 hover:text-white'
          } ${isCollapsed ? 'justify-center p-[10px_0]' : ''}`}
          title="Local SQLite Threat Vault (vault.db)"
        >
          <svg className="w-[18px] h-[18px] flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <ellipse cx="12" cy="5" rx="9" ry="3"></ellipse>
            <path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path>
            <path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path>
          </svg>
          {!isCollapsed && <span>Threat Vault</span>}
        </button>

        <button
          onClick={() => onPageChange('cockpit')}
          className={`flex items-center gap-3 p-[9px_12px] rounded text-[13px] font-medium transition-colors cursor-pointer ${
            activePage === 'cockpit'
              ? 'bg-[#00b4d8]/15 text-[#00b4d8] font-semibold border-l-2 border-[#00b4d8]'
              : 'text-[#c4d7e6] hover:bg-white/5 hover:text-white'
          } ${isCollapsed ? 'justify-center p-[10px_0]' : ''}`}
          title="QEMU KVM Interactive Cockpit"
        >
          <svg className="w-[18px] h-[18px] flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <rect x="2" y="3" width="20" height="14" rx="2" ry="2" />
            <line x1="8" y1="21" x2="16" y2="21" />
            <line x1="12" y1="17" x2="12" y2="21" />
          </svg>
          {!isCollapsed && <span>Cockpit VM</span>}
        </button>

        <button
          onClick={() => onPageChange('cyberchef')}
          className={`flex items-center gap-3 p-[9px_12px] rounded text-[13px] font-medium transition-colors cursor-pointer ${
            activePage === 'cyberchef'
              ? 'bg-[#00b4d8]/15 text-[#00b4d8] font-semibold border-l-2 border-[#00b4d8]'
              : 'text-[#c4d7e6] hover:bg-white/5 hover:text-white'
          } ${isCollapsed ? 'justify-center p-[10px_0]' : ''}`}
          title="CyberChef Deobfuscation Studio"
        >
          <svg className="w-[18px] h-[18px] flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"></path>
          </svg>
          {!isCollapsed && <span>CyberChef</span>}
        </button>

        <button
          onClick={() => onPageChange('report')}
          className={`flex items-center gap-3 p-[9px_12px] rounded text-[13px] font-medium transition-colors cursor-pointer ${
            activePage === 'report'
              ? 'bg-[#00b4d8]/15 text-[#00b4d8] font-semibold border-l-2 border-[#00b4d8]'
              : 'text-[#c4d7e6] hover:bg-white/5 hover:text-white'
          } ${isCollapsed ? 'justify-center p-[10px_0]' : ''}`}
          title="Executive Forensic Dossier"
        >
          <svg className="w-[18px] h-[18px] flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
            <polyline points="14 2 14 8 20 8" />
            <line x1="16" y1="13" x2="8" y2="13" />
            <line x1="16" y1="17" x2="8" y2="17" />
          </svg>
          {!isCollapsed && <span>Forensic Dossier</span>}
        </button>
      </div>

      {/* Footer Info: KVM Hypervisor + SQLite Vault */}
      <div className="p-3 border-t border-[#143554] flex flex-col gap-2">
        {!isCollapsed && (
          <div className="p-2 rounded bg-[#06111d] border border-[#143554] font-mono text-[10px] text-slate-400">
            <div className="text-emerald-400 font-bold">● KVM HYPERVISOR</div>
            <div>Storage: SQLite vault.db</div>
            <div>Zero External Leaks</div>
          </div>
        )}
        <button
          onClick={onOpenHotkeyHelp}
          className={`flex items-center gap-2 text-slate-400 hover:text-white text-xs font-mono cursor-pointer transition-colors ${
            isCollapsed ? 'justify-center' : ''
          }`}
          title="Keyboard Shortcuts [?]"
        >
          <span>⌨️</span>
          {!isCollapsed && <span>Hotkeys [?]</span>}
        </button>
      </div>
    </aside>
  );
};

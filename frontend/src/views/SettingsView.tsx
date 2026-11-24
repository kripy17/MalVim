import React, { useState, useEffect } from 'react';
import {
  Palette,
  Sliders,
  ShieldCheck,
  Server,
  Save,
  Check,
  Monitor,
  Terminal,
  Layers,
  Sparkles,
  ExternalLink,
  Laptop,
} from 'lucide-react';
import { useTelemetryContext } from '../context/TelemetryContext';

interface DetonationDefaults {
  timeoutSec: number;
  osProfile: string;
  networkPolicy: 'restrict' | 'mitm' | 'airgap';
  layout: 'split' | 'max_vm' | 'max_data';
}

interface SiemPresets {
  splunk: { endpoint: string; token: string; index: string };
  sentinel: { workspaceId: string; sharedKey: string; logType: string };
  elastic: { endpoint: string; apiKey: string; index: string };
}

export const SettingsView: React.FC = () => {
  const { showToast } = useTelemetryContext();

  // 1. Theme Switcher State
  const [currentTheme, setCurrentTheme] = useState<string>(() => {
    try {
      return (
        localStorage.getItem('malvim_theme') ||
        localStorage.getItem('malvim-theme') ||
        'blueprint'
      );
    } catch {
      return 'blueprint';
    }
  });

  // 2. Detonation Defaults State
  const [defaults, setDefaults] = useState<DetonationDefaults>(() => {
    try {
      const saved = localStorage.getItem('malvim_settings_defaults');
      if (saved) {
        return JSON.parse(saved);
      }
    } catch {
      // fallback
    }
    return {
      timeoutSec: 300,
      osProfile: 'windows_10',
      networkPolicy: 'restrict',
      layout: 'split',
    };
  });

  // 3. SIEM Presets State
  const [siemPresets, setSiemPresets] = useState<SiemPresets>(() => {
    try {
      const saved = localStorage.getItem('openware_soar_presets');
      if (saved) {
        return JSON.parse(saved);
      }
    } catch {
      // fallback
    }
    return {
      splunk: {
        endpoint: 'https://splunk.enterprise.local:8088/services/collector/event',
        token: '',
        index: 'openware-sandbox',
      },
      sentinel: {
        workspaceId: '',
        sharedKey: '',
        logType: 'OpenWareDetonation',
      },
      elastic: {
        endpoint: 'http://127.0.0.1:9200',
        apiKey: '',
        index: 'openware-events',
      },
    };
  });

  const [savedDefaultsSuccess, setSavedDefaultsSuccess] = useState(false);
  const [savedSiemSuccess, setSavedSiemSuccess] = useState(false);

  // Apply Theme on change
  const handleApplyTheme = (themeId: string) => {
    setCurrentTheme(themeId);
    try {
      localStorage.setItem('malvim_theme', themeId);
      localStorage.setItem('malvim-theme', themeId);
      document.documentElement.setAttribute('data-theme', themeId);
      showToast(`Applied ${themeId === 'oled_black' ? 'Pure OLED Black' : themeId === 'terminal_emerald' ? 'Terminal Emerald' : 'ANY.RUN Blueprint'} theme`);
    } catch (e) {
      console.error('Failed to save theme', e);
    }
  };

  // Save Detonation Defaults
  const handleSaveDefaults = (e: React.FormEvent) => {
    e.preventDefault();
    try {
      localStorage.setItem('malvim_settings_defaults', JSON.stringify(defaults));
      setSavedDefaultsSuccess(true);
      showToast('Detonation defaults saved successfully');
      setTimeout(() => setSavedDefaultsSuccess(false), 2500);
    } catch (e) {
      console.error('Failed to save defaults', e);
    }
  };

  // Save SIEM Presets
  const handleSaveSiem = (e: React.FormEvent) => {
    e.preventDefault();
    try {
      localStorage.setItem('openware_soar_presets', JSON.stringify(siemPresets));
      setSavedSiemSuccess(true);
      showToast('SIEM presets saved successfully');
      setTimeout(() => setSavedSiemSuccess(false), 2500);
    } catch (e) {
      console.error('Failed to save SIEM presets', e);
    }
  };

  const themes = [
    {
      id: 'oled_black',
      name: 'Pure OLED Black',
      desc: 'True #000000 dark mode with deep black contrast and zero backlight bleed.',
      swatches: ['#000000', '#0a0a0a', '#1e1e1e', '#00e5ff'],
      badge: 'Maximum Contrast',
    },
    {
      id: 'blueprint',
      name: 'ANY.RUN Blueprint',
      desc: 'Signature deep cyber navy (#060b13) with tactical cyan glow and telemetry accents.',
      swatches: ['#060b13', '#0b1726', '#143554', '#00b4d8'],
      badge: 'SOC Standard',
    },
    {
      id: 'terminal_emerald',
      name: 'Terminal Emerald',
      desc: 'Obsidian emerald (#020804) inspired by vintage amber/green CRT monitors.',
      swatches: ['#020804', '#051409', '#134221', '#10b981'],
      badge: 'Hacker Aesthetic',
    },
  ];

  return (
    <div className="flex-1 h-screen overflow-y-auto bg-[#060b13] text-slate-200 p-6 font-sans">
      <div className="max-w-5xl mx-auto space-y-8 pb-16">
        {/* Header */}
        <div className="border-b border-[#143554] pb-4">
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-wider mb-1">
            <Sliders className="w-4 h-4" />
            <span>SOC Workbench Configuration</span>
          </div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-3">
            Grounded Workbench Settings
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Configure visual analyst themes, detonation defaults, host loopback bridge ports, and SIEM forwarders.
          </p>
        </div>

        {/* Section 1: Visual Theme Engine */}
        <section className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Palette className="w-4 h-4 text-cyan-400" />
              <span>Theme Engine (DOM Synchronized)</span>
            </h2>
            <span className="text-xs font-mono text-slate-400">
              Active: <strong className="text-cyan-300 capitalize">{currentTheme.replace('_', ' ')}</strong>
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {themes.map((t) => {
              const isSelected = currentTheme === t.id;
              return (
                <div
                  key={t.id}
                  id={`theme-card-${t.id}`}
                  onClick={() => handleApplyTheme(t.id)}
                  className={`p-4 rounded-xl border cursor-pointer transition-all relative flex flex-col justify-between ${
                    isSelected
                      ? 'border-cyan-400 bg-[#0c1f33] shadow-[0_0_15px_rgba(6,182,212,0.25)]'
                      : 'border-[#143554] bg-[#071524] hover:border-slate-500 hover:bg-[#0a1b2e]'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-bold text-sm text-white flex items-center gap-1.5">
                        {t.name}
                      </span>
                      {isSelected && (
                        <span className="flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-400/50 text-[10px] font-mono font-bold">
                          <Check className="w-3 h-3" /> Active
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed mb-4">{t.desc}</p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5">
                      {t.swatches.map((color, idx) => (
                        <div
                          key={idx}
                          className="w-5 h-5 rounded border border-white/20 shadow-sm"
                          style={{ backgroundColor: color }}
                          title={color}
                        />
                      ))}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500">{t.badge}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Section 2: Detonation Defaults */}
        <section className="bg-[#071524] border border-[#143554] rounded-xl p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-[#143554] pb-3">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Monitor className="w-4 h-4 text-emerald-400" />
              <span>Detonation & Layout Defaults</span>
            </h2>
            <span className="text-xs text-slate-400 font-mono">
              Auto-Loaded into Detonate Modal
            </span>
          </div>

          <form onSubmit={handleSaveDefaults} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Default Timeout */}
              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1.5 uppercase font-bold">
                  Default Session Timer
                </label>
                <select
                  id="settings-default-timeout"
                  value={defaults.timeoutSec}
                  onChange={(e) =>
                    setDefaults({ ...defaults, timeoutSec: Number(e.target.value) })
                  }
                  className="w-full bg-[#0b1726] border border-[#1a3654] rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                >
                  <option value={300}>300s (5 Min - Recommended SOC Standard)</option>
                  <option value={60}>60s (Quick Triage)</option>
                  <option value={120}>120s (Fast Detonation)</option>
                  <option value={600}>600s (10 Min Extended)</option>
                  <option value={900}>900s (15 Min In-Depth)</option>
                  <option value={0}>0s (♾️ Manual Stop Mode - Analyst Controlled)</option>
                </select>
              </div>

              {/* Default OS Profile */}
              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1.5 uppercase font-bold">
                  Default Target OS
                </label>
                <select
                  id="settings-default-os"
                  value={defaults.osProfile}
                  onChange={(e) =>
                    setDefaults({ ...defaults, osProfile: e.target.value })
                  }
                  className="w-full bg-[#0b1726] border border-[#1a3654] rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                >
                  <option value="windows_10">Windows 10 Pro (x64 Sysmon Telemetry)</option>
                  <option value="linux_alpine">Alpine Linux 3.19 (Kernel Direct Boot)</option>
                  <option value="linux_ubuntu">Ubuntu 22.04 LTS (Desktop X11)</option>
                </select>
              </div>

              {/* Default Network Policy */}
              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1.5 uppercase font-bold">
                  Default Network Policy
                </label>
                <select
                  id="settings-default-network"
                  value={defaults.networkPolicy}
                  onChange={(e) =>
                    setDefaults({
                      ...defaults,
                      networkPolicy: e.target.value as any,
                    })
                  }
                  className="w-full bg-[#0b1726] border border-[#1a3654] rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                >
                  <option value="restrict">Host Isolation (Restrict / Isolated Guest LAN)</option>
                  <option value="mitm">MitM Full Intercept (Decrypted TLS & C2 Bodies)</option>
                  <option value="airgap">Strict Airgap (Zero Network)</option>
                </select>
              </div>

              {/* Default Cockpit Layout */}
              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1.5 uppercase font-bold">
                  Default Cockpit Layout
                </label>
                <select
                  id="settings-default-layout"
                  value={defaults.layout}
                  onChange={(e) =>
                    setDefaults({
                      ...defaults,
                      layout: e.target.value as any,
                    })
                  }
                  className="w-full bg-[#0b1726] border border-[#1a3654] rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                >
                  <option value="split">Balanced Split (55% VM / 45% Telemetry)</option>
                  <option value="max_vm">Max VM (100% Interactive Canvas)</option>
                  <option value="max_data">Max Data (100% Process Tree & DAG)</option>
                </select>
              </div>
            </div>

            <div className="flex items-center justify-end pt-2">
              <button
                type="submit"
                id="btn-save-defaults"
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-mono text-xs font-bold shadow-lg transition-all cursor-pointer"
              >
                {savedDefaultsSuccess ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
                {savedDefaultsSuccess ? 'Saved Defaults!' : 'Save Detonation Defaults'}
              </button>
            </div>
          </form>
        </section>

        {/* Section 3: Direct Guest Access Bridge (SSH & RDP) */}
        <section className="bg-[#071524] border border-[#143554] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#143554] pb-3">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>Direct Guest Access Bridge Ports</span>
            </h2>
            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-mono">
              Strictly Host-Only 127.0.0.1
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-3 rounded-lg bg-[#0b1726] border border-[#1a3654] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs flex items-center gap-1.5">
                  🖥️ Windows RDP Bridge
                </span>
                <span className="font-mono text-xs text-cyan-400 font-bold">127.0.0.1:33890 - 33900</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-tight">
                Forwards QEMU Windows guest port 3389 to host loopback. Use <code>mstsc.exe</code> or Remmina for native 60 FPS remote desktop.
              </p>
            </div>

            <div className="p-3 rounded-lg bg-[#0b1726] border border-[#1a3654] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs flex items-center gap-1.5">
                  🔑 Linux Shell SSH Bridge
                </span>
                <span className="font-mono text-xs text-emerald-400 font-bold">127.0.0.1:2200 - 2210</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-tight">
                Forwards QEMU Linux guest port 22 to host loopback. Direct terminal SSH access without web terminal latency.
              </p>
            </div>
          </div>

          <div className="p-2.5 rounded bg-[#06101e] border border-cyan-900/50 text-[11px] text-slate-400 font-mono">
            🛡️ <strong className="text-cyan-300">Security Guarantee:</strong> Port forwardings use QEMU <code>hostfwd=tcp:127.0.0.1</code>. No malware packets can escape into your local office/home LAN.
          </div>
        </section>

        {/* Section 4: Saved SIEM & SOAR Presets */}
        <section className="bg-[#071524] border border-[#143554] rounded-xl p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-[#143554] pb-3">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Server className="w-4 h-4 text-purple-400" />
              <span>Saved SIEM & SOAR Integration Presets</span>
            </h2>
            <span className="text-xs text-slate-400 font-mono">
              Interoperable with 1-Click Export Modal
            </span>
          </div>

          <form onSubmit={handleSaveSiem} className="space-y-4">
            {/* Splunk HEC */}
            <div className="p-3 rounded-lg bg-[#0b1726] border border-[#1a3654] space-y-2">
              <span className="font-semibold text-white text-xs block text-cyan-300">
                1. Splunk HTTP Event Collector (HEC)
              </span>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="HEC Endpoint URL"
                  value={siemPresets.splunk.endpoint}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      splunk: { ...siemPresets.splunk, endpoint: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="password"
                  placeholder="HEC Token (GUID)"
                  value={siemPresets.splunk.token}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      splunk: { ...siemPresets.splunk, token: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="text"
                  placeholder="Index Name (openware-sandbox)"
                  value={siemPresets.splunk.index}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      splunk: { ...siemPresets.splunk, index: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            {/* Microsoft Sentinel */}
            <div className="p-3 rounded-lg bg-[#0b1726] border border-[#1a3654] space-y-2">
              <span className="font-semibold text-white text-xs block text-blue-300">
                2. Microsoft Sentinel (Log Analytics)
              </span>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="Azure Workspace ID"
                  value={siemPresets.sentinel.workspaceId}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      sentinel: { ...siemPresets.sentinel, workspaceId: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="password"
                  placeholder="Shared Key / Bearer"
                  value={siemPresets.sentinel.sharedKey}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      sentinel: { ...siemPresets.sentinel, sharedKey: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="text"
                  placeholder="Custom Log Type (OpenWareDetonation)"
                  value={siemPresets.sentinel.logType}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      sentinel: { ...siemPresets.sentinel, logType: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            {/* Elasticsearch */}
            <div className="p-3 rounded-lg bg-[#0b1726] border border-[#1a3654] space-y-2">
              <span className="font-semibold text-white text-xs block text-amber-300">
                3. Elastic Security (_bulk NDJSON)
              </span>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="Elasticsearch URL"
                  value={siemPresets.elastic.endpoint}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      elastic: { ...siemPresets.elastic, endpoint: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="password"
                  placeholder="API Key or base64 token"
                  value={siemPresets.elastic.apiKey}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      elastic: { ...siemPresets.elastic, apiKey: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="text"
                  placeholder="Index Name (openware-events)"
                  value={siemPresets.elastic.index}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      elastic: { ...siemPresets.elastic, index: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-[#143554] rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex items-center justify-end pt-2">
              <button
                type="submit"
                id="btn-save-siem"
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-mono text-xs font-bold shadow-lg transition-all cursor-pointer"
              >
                {savedSiemSuccess ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
                {savedSiemSuccess ? 'Saved SIEM Presets!' : 'Save SIEM Presets'}
              </button>
            </div>
          </form>
        </section>
      </div>
    </div>
  );
};
export default SettingsView;

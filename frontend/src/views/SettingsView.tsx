import React, { useState, useEffect, useCallback } from 'react';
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
  Database,
  Trash2,
  RefreshCw,
  AlertTriangle,
  HardDrive,
  Cpu,
  Activity,
  CheckCircle2,
  XCircle,
  Copy,
  Zap,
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

interface DoctorCheck {
  name: string;
  category: string;
  status: 'ok' | 'warning' | 'error';
  message: string;
  remediation?: string;
}

interface DoctorReport {
  overall_status: string;
  kvm_available: boolean;
  qemu_version: string;
  free_disk_gb: number;
  total_checks: number;
  passed_checks: number;
  warnings_count: number;
  errors_count: number;
  checks: DoctorCheck[];
}

interface SystemResources {
  cpu_percent: number;
  cpu_count: number;
  ram_total_mb: number;
  ram_used_mb: number;
  ram_free_mb: number;
  ram_available_mb: number;
  ram_percent_used: number;
  ram_percent_available: number;
  active_sessions: number;
  max_concurrent_sessions: number;
  queued_sessions: number;
  min_free_buffer_mb: number;
  status: string;
}

export const SettingsView: React.FC = () => {
  const { showToast } = useTelemetryContext();

  // 1. Theme Switcher State
  const [currentTheme, setCurrentTheme] = useState<string>(() => {
    try {
      return (
        localStorage.getItem('malvim_theme') ||
        localStorage.getItem('malvim-theme') ||
        'oled_black'
      );
    } catch {
      return 'oled_black';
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

  // 3. SIEM Presets State (never load or store raw secrets in localStorage)
  const [siemPresets, setSiemPresets] = useState<SiemPresets>(() => {
    const defaultsPresets: SiemPresets = {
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
        endpoint: 'https://elastic.enterprise.local:9200',
        apiKey: '',
        index: 'openware-events',
      },
    };
    try {
      const saved = localStorage.getItem('openware_soar_presets');
      if (saved) {
        const parsed = JSON.parse(saved);
        return {
          splunk: {
            endpoint: parsed?.splunk?.endpoint || defaultsPresets.splunk.endpoint,
            token: '',
            index: parsed?.splunk?.index || defaultsPresets.splunk.index,
          },
          sentinel: {
            workspaceId: parsed?.sentinel?.workspaceId || '',
            sharedKey: '',
            logType: parsed?.sentinel?.logType || defaultsPresets.sentinel.logType,
          },
          elastic: {
            endpoint: parsed?.elastic?.endpoint || defaultsPresets.elastic.endpoint,
            apiKey: '',
            index: parsed?.elastic?.index || defaultsPresets.elastic.index,
          },
        };
      }
    } catch {
      // fallback
    }
    return defaultsPresets;
  });

  const [savedDefaultsSuccess, setSavedDefaultsSuccess] = useState(false);
  const [savedSiemSuccess, setSavedSiemSuccess] = useState(false);

  // 4. Storage & Threat Vault Housekeeping State
  const [retentionPolicy, setRetentionPolicy] = useState<string>(() => {
    try {
      return localStorage.getItem('malvim_retention_policy') || 'all';
    } catch {
      return 'all';
    }
  });

  const [storageStats, setStorageStats] = useState<{
    vault_db_bytes: number;
    keyframes_bytes: number;
    pcaps_bytes: number;
    orphaned_overlays_bytes: number;
    total_disk_free_bytes: number;
  } | null>(null);

  const [isCleaningStorage, setIsCleaningStorage] = useState(false);
  const [isClearingVault, setIsClearingVault] = useState(false);
  const [showClearVaultModal, setShowClearVaultModal] = useState(false);
  const [confirmInput, setConfirmInput] = useState('');
  const [clearOlderDays, setClearOlderDays] = useState<number | null>(null);

  // 5. Host Diagnostics & Resources State
  const [doctorReport, setDoctorReport] = useState<DoctorReport | null>(null);
  const [systemResources, setSystemResources] = useState<SystemResources | null>(null);
  const [isLoadingDiagnostics, setIsLoadingDiagnostics] = useState(false);

  // 6. SIEM Testing State
  const [testingTarget, setTestingTarget] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<Record<string, { success: boolean; message: string }>>({});
  const [copiedSnippet, setCopiedSnippet] = useState<string | null>(null);

  const formatBytes = (bytes: number): string => {
    if (!bytes || bytes <= 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
  };

  const fetchStorageStats = useCallback(() => {
    fetch('/api/v1/system/storage_stats')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setStorageStats(data);
      })
      .catch(() => {});
  }, []);

  const fetchHostDiagnostics = useCallback(async () => {
    setIsLoadingDiagnostics(true);
    try {
      const [docRes, resRes] = await Promise.all([
        fetch('/api/v1/system/doctor'),
        fetch('/api/v1/system/resources'),
      ]);
      if (docRes.ok) {
        setDoctorReport(await docRes.json());
      }
      if (resRes.ok) {
        setSystemResources(await resRes.json());
      }
    } catch {
      // Diagnostics fetch error
    } finally {
      setIsLoadingDiagnostics(false);
    }
  }, []);

  useEffect(() => {
    fetchStorageStats();
    fetchHostDiagnostics();
  }, [fetchStorageStats, fetchHostDiagnostics]);

  const handleSaveRetention = (policy: string) => {
    setRetentionPolicy(policy);
    try {
      localStorage.setItem('malvim_retention_policy', policy);
      showToast(
        `Data retention policy updated: ${
          policy === 'all' ? 'Keep Indefinitely' : `Auto-purge > ${policy}`
        }`
      );
    } catch {
      // fallback
    }
  };

  const handleCleanStorage = async () => {
    setIsCleaningStorage(true);
    try {
      const res = await fetch('/api/v1/system/clean_storage', {
        method: 'POST',
      });
      if (res.ok) {
        const data = await res.json();
        showToast(
          `🧹 Cleaned storage! Freed ${formatBytes(data.freed_bytes)} across ${
            data.files_removed
          } files.`
        );
        fetchStorageStats();
      } else if (res.status === 401 || res.status === 403) {
        showToast('Administrator authentication required to clean storage');
      } else {
        showToast('Failed to clean storage');
      }
    } catch {
      showToast('Error cleaning storage');
    } finally {
      setIsCleaningStorage(false);
    }
  };

  const handleConfirmClearVault = async () => {
    if (confirmInput.trim() !== 'CONFIRM') return;
    setIsClearingVault(true);
    try {
      const url =
        clearOlderDays !== null
          ? `/api/v1/vault/clear?older_than_days=${clearOlderDays}`
          : '/api/v1/vault/clear';
      const res = await fetch(url, {
        method: 'DELETE',
      });
      if (res.ok) {
        const data = await res.json();
        showToast(`🗑️ Vault cleared! Removed ${data.cleared_count} session entries.`);
        setShowClearVaultModal(false);
        setConfirmInput('');
        fetchStorageStats();
      } else if (res.status === 401 || res.status === 403) {
        showToast('Administrator authentication required to clear vault history');
      } else {
        showToast('Failed to clear vault history');
      }
    } catch {
      showToast('Error clearing vault');
    } finally {
      setIsClearingVault(false);
    }
  };

  // Apply Theme on change
  const handleApplyTheme = (themeId: string) => {
    setCurrentTheme(themeId);
    try {
      localStorage.setItem('malvim_theme', themeId);
      localStorage.setItem('malvim-theme', themeId);
      document.documentElement.setAttribute('data-theme', themeId);

      // Dispatch cross-window and in-page events for instant synchronization
      try {
        const channel = new BroadcastChannel('malvim_theme_channel');
        channel.postMessage({ theme: themeId });
        channel.close();
      } catch {}
      window.dispatchEvent(new CustomEvent('malvim:theme_change', { detail: { theme: themeId } }));

      showToast(
        `Applied ${
          themeId === 'oled_black'
            ? 'Pure OLED Black'
            : themeId === 'terminal_emerald'
            ? 'Terminal Emerald'
            : 'ANY.RUN Blueprint'
        } theme`
      );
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

  // Save SIEM Presets (persist non-secret configuration only; secrets remain session-only in memory)
  const handleSaveSiem = (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const sanitizedPresets = {
        splunk: {
          endpoint: siemPresets.splunk.endpoint,
          index: siemPresets.splunk.index,
        },
        sentinel: {
          workspaceId: siemPresets.sentinel.workspaceId,
          logType: siemPresets.sentinel.logType,
        },
        elastic: {
          endpoint: siemPresets.elastic.endpoint,
          index: siemPresets.elastic.index,
        },
      };
      localStorage.setItem('openware_soar_presets', JSON.stringify(sanitizedPresets));
      setSavedSiemSuccess(true);
      showToast('SIEM non-secret presets saved (API tokens remain memory-only)');
      setTimeout(() => setSavedSiemSuccess(false), 2500);
    } catch (e) {
      console.error('Failed to save SIEM presets', e);
    }
  };

  // Validate & Dry-Run SIEM Destination
  const handleTestSiem = async (target: 'splunk' | 'sentinel' | 'elastic') => {
    let configPayload: Record<string, any> = {};
    if (target === 'splunk') {
      const endpoint = siemPresets.splunk.endpoint.trim();
      const token = siemPresets.splunk.token.trim();
      if (!endpoint || !token) {
        setTestResult((prev) => ({
          ...prev,
          splunk: { success: false, message: 'Splunk endpoint URL and HEC token are required' },
        }));
        return;
      }
      configPayload = {
        endpoint,
        api_key: token,
        index_name: siemPresets.splunk.index.trim(),
      };
    } else if (target === 'sentinel') {
      const workspaceId = siemPresets.sentinel.workspaceId.trim();
      const sharedKey = siemPresets.sentinel.sharedKey.trim();
      if (!workspaceId || !sharedKey) {
        setTestResult((prev) => ({
          ...prev,
          sentinel: { success: false, message: 'Workspace ID and Shared Key are required' },
        }));
        return;
      }
      configPayload = {
        workspaceId,
        sharedKey,
        logType: siemPresets.sentinel.logType.trim(),
      };
    } else if (target === 'elastic') {
      const endpoint = siemPresets.elastic.endpoint.trim();
      const apiKey = siemPresets.elastic.apiKey.trim();
      if (!endpoint || !apiKey) {
        setTestResult((prev) => ({
          ...prev,
          elastic: { success: false, message: 'Elasticsearch endpoint URL and API key are required' },
        }));
        return;
      }
      configPayload = {
        endpoint,
        api_key: apiKey,
        index_name: siemPresets.elastic.index.trim(),
      };
    }

    setTestingTarget(target);
    try {
      const res = await fetch('/api/v1/system/siem/test', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target === 'elastic' ? 'elasticsearch' : target, config: configPayload }),
      });

      const data = await res.json();
      if (res.ok) {
        setTestResult((prev) => ({
          ...prev,
          [target]: { success: true, message: `Dry-run OK (${data.details?.payload_size_bytes || 0} bytes formatted)` },
        }));
        showToast(`✓ ${target.toUpperCase()} endpoint & payload validated (dry-run)`);
      } else {
        setTestResult((prev) => ({
          ...prev,
          [target]: { success: false, message: data.detail || 'Validation failed' },
        }));
        showToast(`✗ ${target.toUpperCase()} validation failed`);
      }
    } catch (err: any) {
      setTestResult((prev) => ({
        ...prev,
        [target]: { success: false, message: err.message || 'Connection error' },
      }));
    } finally {
      setTestingTarget(null);
    }
  };

  const handleCopySnippet = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedSnippet(label);
    showToast(`Copied ${label} command!`);
    setTimeout(() => setCopiedSnippet(null), 2000);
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
    <div className="flex-1 h-screen overflow-y-auto bg-[#030712] text-slate-200 p-4 lg:p-6 font-sans">
      <div className="max-w-6xl mx-auto space-y-6 pb-20">
        {/* Sticky Header with Breadcrumb & System Health Pill */}
        <div className="sticky top-0 z-30 bg-[#030712]/95 backdrop-blur-md pb-4 pt-1 border-b border-cyan-500/20 flex items-center justify-between gap-4 flex-wrap">
          <div>
            <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-wider mb-1">
              <Sliders className="w-4 h-4 text-cyan-400" />
              <span>Platform Settings & Host Diagnostics</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-black text-white tracking-tight flex items-center gap-3">
              SOC Workbench Configuration
            </h1>
          </div>

          <div className="flex items-center gap-2.5">
            <span
              id="system-status-pill"
              className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-xs font-bold shadow-sm"
            >
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              {doctorReport?.overall_status === 'healthy' ? 'SYSTEM HEALTHY' : 'DIAGNOSTICS READY'}
            </span>

            <button
              type="button"
              id="btn-refresh-diagnostics"
              onClick={() => {
                fetchHostDiagnostics();
                fetchStorageStats();
              }}
              disabled={isLoadingDiagnostics}
              className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-[#071524] hover:bg-[#0b1f36] border border-cyan-500/30 text-cyan-300 font-mono text-xs font-bold transition-all cursor-pointer shadow disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoadingDiagnostics ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Section 1: Host Health & Diagnostics Doctor */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <Activity className="w-5 h-5 text-cyan-400" />
              <div>
                <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                  Host Diagnostic Doctor (KVM / QEMU / Forensic Stack)
                </h2>
                <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                  Automated verification of virtualization hypervisors, drivers, and dependencies
                </div>
              </div>
            </div>
            {doctorReport && (
              <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 font-mono text-[11px] font-bold">
                {doctorReport.passed_checks} / {doctorReport.total_checks} Checks Passing
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {doctorReport?.checks.map((c, idx) => {
              const isOk = c.status === 'ok';
              return (
                <div
                  key={idx}
                  className={`p-3 rounded-xl border flex flex-col justify-between transition-all ${
                    isOk
                      ? 'bg-[#030712]/70 border-emerald-500/20 hover:border-emerald-500/40'
                      : 'bg-[#030712]/70 border-amber-500/30 hover:border-amber-500/50'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-bold text-xs text-white">{c.name}</span>
                    {isOk ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono mt-1.5 leading-relaxed">
                    {c.message}
                  </p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Section 2: Live Host Resources & Concurrency Gauges */}
        <section className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-4 shadow-lg shadow-cyan-950/20">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span className="flex items-center gap-1.5">
                <Cpu className="w-4 h-4 text-cyan-400" /> CPU Load
              </span>
              <span className="text-cyan-300 font-bold">{systemResources?.cpu_count || 4} Cores</span>
            </div>
            <div className="text-xl font-black font-mono text-white">
              {systemResources?.cpu_percent ? `${systemResources.cpu_percent.toFixed(1)}%` : '0.0%'}
            </div>
            <div className="w-full bg-[#030712] rounded-full h-1.5 mt-2 overflow-hidden border border-cyan-500/20">
              <div
                className="bg-cyan-400 h-1.5 rounded-full transition-all duration-500"
                style={{ width: `${Math.min(100, systemResources?.cpu_percent || 0)}%` }}
              />
            </div>
          </div>

          <div className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-4 shadow-lg shadow-cyan-950/20">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span className="flex items-center gap-1.5">
                <HardDrive className="w-4 h-4 text-emerald-400" /> RAM Usage
              </span>
              <span className="text-emerald-300 font-bold">
                {Math.round((systemResources?.ram_total_mb || 0) / 1024)} GB Total
              </span>
            </div>
            <div className="text-xl font-black font-mono text-white">
              {systemResources?.ram_percent_used ? `${systemResources.ram_percent_used.toFixed(0)}%` : '0%'}
            </div>
            <div className="w-full bg-[#030712] rounded-full h-1.5 mt-2 overflow-hidden border border-emerald-500/20">
              <div
                className="bg-emerald-400 h-1.5 rounded-full transition-all duration-500"
                style={{ width: `${Math.min(100, systemResources?.ram_percent_used || 0)}%` }}
              />
            </div>
          </div>

          <div className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-4 shadow-lg shadow-cyan-950/20">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span className="flex items-center gap-1.5">
                <Monitor className="w-4 h-4 text-purple-400" /> Active Sessions
              </span>
              <span className="text-purple-300 font-bold">Max {systemResources?.max_concurrent_sessions || 16}</span>
            </div>
            <div className="text-xl font-black font-mono text-white">
              {systemResources?.active_sessions || 0}
              <span className="text-xs font-normal text-slate-400 ml-1.5">running</span>
            </div>
            <div className="text-xs text-slate-500 font-mono mt-2">
              Queue: {systemResources?.queued_sessions || 0} waiting
            </div>
          </div>

          <div className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-4 shadow-lg shadow-cyan-950/20">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span className="flex items-center gap-1.5">
                <Database className="w-4 h-4 text-rose-400" /> Host Free Disk
              </span>
              <span className="text-rose-300 font-bold">SSD Pool</span>
            </div>
            <div className="text-xl font-black font-mono text-white">
              {doctorReport?.free_disk_gb ? `${doctorReport.free_disk_gb.toFixed(1)} GB` : formatBytes(storageStats?.total_disk_free_bytes || 0)}
            </div>
            <div className="text-xs text-emerald-400 font-mono mt-2 flex items-center gap-1">
              <Check className="w-3 h-3" /> Safe Operating Threshold
            </div>
          </div>
        </section>

        {/* Section 3: Visual Theme Engine */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <Palette className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Theme Engine (Live DOM Synchronized)
              </h2>
            </div>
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
                      ? 'border-cyan-400 bg-[#030712] shadow-[0_0_15px_rgba(6,182,212,0.25)]'
                      : 'border-cyan-500/20 bg-[#030712]/60 hover:border-cyan-400/50 hover:bg-[#030712]'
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

        {/* Section 4: Detonation Defaults */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <Monitor className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Detonation & Layout Defaults
              </h2>
            </div>
            <span className="text-xs text-slate-400 font-mono">
              Auto-Loaded into Detonation Modals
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
                  className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                >
                  <option value="windows_10">Windows 10 Pro (x64 Sysmon Telemetry)</option>
                  <option value="linux_alpine">Alpine Linux 3.19 (Kernel Direct Boot)</option>
                  <option value="linux_ubuntu">Ubuntu 24.04 LTS (Desktop X11)</option>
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
                  className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl px-3 py-2 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                className="flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-mono text-xs font-bold shadow-lg transition-all cursor-pointer"
              >
                {savedDefaultsSuccess ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
                {savedDefaultsSuccess ? 'Saved Defaults!' : 'Save Detonation Defaults'}
              </button>
            </div>
          </form>
        </section>

        {/* Section 5: Direct Guest Access Bridge (SSH & RDP) */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Direct Guest Access Bridge Ports
              </h2>
            </div>
            <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-mono font-bold">
              Strictly Host-Only 127.0.0.1
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-[#030712] border border-cyan-500/20 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs flex items-center gap-1.5">
                  🖥️ Windows RDP Bridge
                </span>
                <span className="font-mono text-xs text-cyan-400 font-bold">127.0.0.1:33890 - 33900</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Forwards QEMU Windows guest port 3389 to host loopback. Use <code>mstsc.exe</code> or Remmina for native 60 FPS remote desktop.
              </p>
              <div className="flex items-center justify-between pt-1">
                <code className="text-[10px] font-mono text-slate-300 bg-black/60 px-2 py-1 rounded border border-white/10">
                  mstsc /v:127.0.0.1:33890
                </code>
                <button
                  type="button"
                  onClick={() => handleCopySnippet('mstsc /v:127.0.0.1:33890', 'RDP')}
                  className="flex items-center gap-1 text-[10px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  <Copy className="w-3 h-3" /> {copiedSnippet === 'RDP' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#030712] border border-cyan-500/20 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs flex items-center gap-1.5">
                  🔑 Linux Shell SSH Bridge
                </span>
                <span className="font-mono text-xs text-emerald-400 font-bold">127.0.0.1:2200 - 2210</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Forwards QEMU Linux guest port 22 to host loopback. Direct terminal SSH access without web terminal latency.
              </p>
              <div className="flex items-center justify-between pt-1">
                <code className="text-[10px] font-mono text-slate-300 bg-black/60 px-2 py-1 rounded border border-white/10">
                  ssh root@127.0.0.1 -p 2200
                </code>
                <button
                  type="button"
                  onClick={() => handleCopySnippet('ssh root@127.0.0.1 -p 2200', 'SSH')}
                  className="flex items-center gap-1 text-[10px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  <Copy className="w-3 h-3" /> {copiedSnippet === 'SSH' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </div>

          <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/30 text-[11px] text-slate-300 font-mono flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              <strong className="text-cyan-300">Security Guarantee:</strong> Port forwardings use QEMU <code>hostfwd=tcp:127.0.0.1</code>. No malware packets can escape into your local office/home LAN.
            </span>
          </div>
        </section>

        {/* Section 6: Saved SIEM & SOAR Presets with Live Test Connection */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-purple-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Saved SIEM & SOAR Integration Presets
              </h2>
            </div>
            <span className="text-xs text-slate-400 font-mono">
              ECS v8.x Automated Normalization
            </span>
          </div>

          <form onSubmit={handleSaveSiem} className="space-y-4">
            {/* Splunk HEC */}
            <div className="p-4 rounded-xl bg-[#030712] border border-cyan-500/20 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs block text-cyan-300 font-mono">
                  1. Splunk HTTP Event Collector (HEC)
                </span>
                <div className="flex items-center gap-2">
                  {testResult['splunk'] && (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                        testResult['splunk'].success
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                      }`}
                    >
                      {testResult['splunk'].message}
                    </span>
                  )}
                  <button
                    type="button"
                    id="btn-test-splunk"
                    onClick={() => handleTestSiem('splunk')}
                    disabled={testingTarget === 'splunk'}
                    className="px-2.5 py-1 rounded bg-[#071524] hover:bg-[#0c1f33] border border-cyan-500/30 text-cyan-300 text-[10px] font-mono font-bold transition-all cursor-pointer disabled:opacity-50"
                  >
                    {testingTarget === 'splunk' ? 'Testing...' : '⚡ Test Connection'}
                  </button>
                </div>
              </div>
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            {/* Microsoft Sentinel */}
            <div className="p-4 rounded-xl bg-[#030712] border border-cyan-500/20 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs block text-blue-300 font-mono">
                  2. Microsoft Sentinel (Log Analytics)
                </span>
                <div className="flex items-center gap-2">
                  {testResult['sentinel'] && (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                        testResult['sentinel'].success
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                      }`}
                    >
                      {testResult['sentinel'].message}
                    </span>
                  )}
                  <button
                    type="button"
                    id="btn-test-sentinel"
                    onClick={() => handleTestSiem('sentinel')}
                    disabled={testingTarget === 'sentinel'}
                    className="px-2.5 py-1 rounded bg-[#071524] hover:bg-[#0c1f33] border border-blue-500/30 text-blue-300 text-[10px] font-mono font-bold transition-all cursor-pointer disabled:opacity-50"
                  >
                    {testingTarget === 'sentinel' ? 'Testing...' : '⚡ Test Connection'}
                  </button>
                </div>
              </div>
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            {/* Elasticsearch */}
            <div className="p-4 rounded-xl bg-[#030712] border border-cyan-500/20 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white text-xs block text-amber-300 font-mono">
                  3. Elastic Security (_bulk NDJSON)
                </span>
                <div className="flex items-center gap-2">
                  {testResult['elastic'] && (
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                        testResult['elastic'].success
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                      }`}
                    >
                      {testResult['elastic'].message}
                    </span>
                  )}
                  <button
                    type="button"
                    id="btn-test-elastic"
                    onClick={() => handleTestSiem('elastic')}
                    disabled={testingTarget === 'elastic'}
                    className="px-2.5 py-1 rounded bg-[#071524] hover:bg-[#0c1f33] border border-amber-500/30 text-amber-300 text-[10px] font-mono font-bold transition-all cursor-pointer disabled:opacity-50"
                  >
                    {testingTarget === 'elastic' ? 'Testing...' : '⚡ Test Connection'}
                  </button>
                </div>
              </div>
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
                <input
                  type="password"
                  placeholder="API Key or Token"
                  value={siemPresets.elastic.apiKey}
                  onChange={(e) =>
                    setSiemPresets({
                      ...siemPresets,
                      elastic: { ...siemPresets.elastic, apiKey: e.target.value },
                    })
                  }
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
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
                  className="bg-[#071524] border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex items-center justify-end pt-2">
              <button
                type="submit"
                id="btn-save-siem"
                className="flex items-center gap-2 px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-mono text-xs font-bold shadow-lg transition-all cursor-pointer"
              >
                {savedSiemSuccess ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
                {savedSiemSuccess ? 'Saved SIEM Presets!' : 'Save SIEM Presets'}
              </button>
            </div>
          </form>
        </section>

        {/* Section 7: Data Retention & Threat Vault Housekeeping */}
        <section className="bg-[#071524] border border-cyan-500/30 rounded-2xl p-5 shadow-xl shadow-cyan-950/20 space-y-5">
          <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-rose-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Data Retention & Threat Vault Housekeeping
              </h2>
            </div>
            <button
              type="button"
              id="btn-refresh-storage"
              onClick={fetchStorageStats}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-mono flex items-center gap-1 cursor-pointer"
              title="Refresh live storage metrics"
            >
              <RefreshCw className="w-3 h-3" /> Refresh Storage
            </button>
          </div>

          {/* Retention Policy Selector */}
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5 uppercase font-bold">
              Automated Retention Policy
            </label>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              {[
                { id: 'all', label: 'Keep Indefinitely', desc: 'No automatic deletion' },
                { id: '7d', label: 'Purge > 7 Days', desc: 'Weekly triage cleanup' },
                { id: '30d', label: 'Purge > 30 Days', desc: 'Monthly SOC rollover' },
                { id: '90d', label: 'Purge > 90 Days', desc: 'Quarterly compliance' },
              ].map((p) => {
                const isSelected = retentionPolicy === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => handleSaveRetention(p.id)}
                    className={`p-3 rounded-xl border text-left transition-all cursor-pointer ${
                      isSelected
                        ? 'border-cyan-400 bg-cyan-950/40 text-white'
                        : 'border-cyan-500/20 bg-[#030712] text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-mono text-xs font-bold">{p.label}</div>
                    <div className="text-[10px] text-slate-400 mt-0.5">{p.desc}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Live Storage Meter Breakdown */}
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-2 uppercase font-bold flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
              <span>Disk Space & Artifact Usage Breakdown</span>
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3">
              <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/20">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Threat Vault DB</div>
                <div className="text-sm font-mono font-bold text-cyan-300 mt-1">
                  {formatBytes(storageStats?.vault_db_bytes || 0)}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/20">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Keyframes & Video</div>
                <div className="text-sm font-mono font-bold text-cyan-300 mt-1">
                  {formatBytes(storageStats?.keyframes_bytes || 0)}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/20">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Network PCAPs</div>
                <div className="text-sm font-mono font-bold text-cyan-300 mt-1">
                  {formatBytes(storageStats?.pcaps_bytes || 0)}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/20">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Orphaned Overlays</div>
                <div className="text-sm font-mono font-bold text-amber-300 mt-1">
                  {formatBytes(storageStats?.orphaned_overlays_bytes || 0)}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-[#030712] border border-cyan-500/20">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Host Free Space</div>
                <div className="text-sm font-mono font-bold text-emerald-300 mt-1">
                  {formatBytes(storageStats?.total_disk_free_bytes || 0)}
                </div>
              </div>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-cyan-500/20">
            <button
              type="button"
              id="btn-clean-storage"
              onClick={handleCleanStorage}
              disabled={isCleaningStorage}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-[#071524] hover:bg-[#0c1f33] text-cyan-300 border border-cyan-500/40 text-xs font-mono font-bold transition-all cursor-pointer shadow disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isCleaningStorage ? 'animate-spin' : ''}`} />
              <span>{isCleaningStorage ? 'Cleaning...' : '🧹 Clean Orphaned Overlays & Temp PCAPs'}</span>
            </button>

            <button
              type="button"
              id="btn-open-clear-vault"
              onClick={() => {
                setConfirmInput('');
                setShowClearVaultModal(true);
              }}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-rose-950/60 hover:bg-rose-900 border border-rose-500/50 text-rose-200 text-xs font-mono font-bold transition-all cursor-pointer shadow"
            >
              <Trash2 className="w-3.5 h-3.5 text-rose-400" />
              <span>🗑️ Clear Threat Vault History</span>
            </button>
          </div>
        </section>

        {/* Clear Threat Vault Confirmation Modal (Wave 6/11 Standardized) */}
        {showClearVaultModal && (
          <div
            id="modal-clear-vault"
            className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4"
          >
            <div className="w-full max-w-md bg-[#071524] border border-rose-500/50 rounded-2xl p-6 shadow-2xl shadow-rose-950/30 space-y-4 font-sans text-slate-200 animate-in fade-in zoom-in-95 duration-150">
              <div className="flex items-center gap-3 border-b border-rose-500/30 pb-3 text-rose-400 font-bold">
                <div className="w-10 h-10 rounded-xl bg-rose-500/20 border border-rose-500/40 flex items-center justify-center shrink-0">
                  <AlertTriangle className="w-5 h-5 text-rose-400" />
                </div>
                <div>
                  <h3 id="clear-vault-modal-title" className="text-base text-white font-bold">
                    Permanently Clear Threat Vault
                  </h3>
                  <div className="text-[11px] font-mono text-rose-300">Irreversible Action</div>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">
                This will purge historical detonation records from SQLite and unlink all associated on-disk session directories (PCAPs, screenshots, dropped files, and telemetry).
              </p>

              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1 font-semibold">
                  Purge Scope:
                </label>
                <select
                  id="select-clear-scope"
                  value={clearOlderDays === null ? 'all' : String(clearOlderDays)}
                  onChange={(e) =>
                    setClearOlderDays(e.target.value === 'all' ? null : Number(e.target.value))
                  }
                  className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-rose-400"
                >
                  <option value="all">Purge ALL Sessions (Full Wipe)</option>
                  <option value="7">Purge Sessions Older Than 7 Days</option>
                  <option value="30">Purge Sessions Older Than 30 Days</option>
                  <option value="90">Purge Sessions Older Than 90 Days</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-mono text-slate-400 mb-1 font-semibold">
                  Type <strong className="text-rose-400 font-bold">CONFIRM</strong> to proceed:
                </label>
                <input
                  type="text"
                  id="input-confirm-clear"
                  value={confirmInput}
                  onChange={(e) => setConfirmInput(e.target.value)}
                  placeholder="CONFIRM"
                  className="w-full bg-[#030712] border border-rose-500/50 rounded-xl px-3 py-2 text-xs font-mono text-white placeholder-slate-600 focus:outline-none focus:border-rose-400"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-cyan-500/20">
                <button
                  type="button"
                  id="btn-cancel-clear-vault"
                  onClick={() => setShowClearVaultModal(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  id="btn-confirm-clear-vault"
                  disabled={confirmInput.trim() !== 'CONFIRM' || isClearingVault}
                  onClick={handleConfirmClearVault}
                  className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white text-xs font-mono font-bold transition-colors cursor-pointer shadow flex items-center gap-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>{isClearingVault ? 'Clearing...' : 'Wipe Threat Vault'}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default SettingsView;

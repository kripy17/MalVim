import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTelemetryContext } from '../context/TelemetryContext';
import {
  FileCode,
  Globe,
  Archive,
  Database,
  Cpu,
  HardDrive,
  ExternalLink,
  Shield,
  Zap,
  Radio,
  Search,
  ArrowRight,
  Clock,
  Sparkles,
  Layers,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Flame,
} from 'lucide-react';

interface VaultStatsData {
  total_detonations: number;
  malicious_count: number;
  suspicious_count: number;
  clean_count: number;
  unique_samples: number;
}

interface RecentSessionItem {
  session_id: string;
  sample_name: string;
  sample_sha256: string;
  verdict_score: number;
  verdict_severity: string;
  created_at_iso: string;
  os_profile: string;
}

interface DoctorData {
  overall_status: string;
  kvm_available: boolean;
  qemu_version: string;
  free_disk_gb: number;
}

interface ResourcesData {
  ram_available_mb: number;
  ram_total_mb: number;
  cpu_percent: number;
  active_sessions: number;
}

export const WelcomeView: React.FC = () => {
  const navigate = useNavigate();
  const { setShowDetonateModal, setDetonateModalInitialTab } = useTelemetryContext();

  const [stats, setStats] = useState<VaultStatsData | null>(null);
  const [recentSessions, setRecentSessions] = useState<RecentSessionItem[]>([]);
  const [doctor, setDoctor] = useState<DoctorData | null>(null);
  const [resources, setResources] = useState<ResourcesData | null>(null);

  useEffect(() => {
    // 1. Fetch Vault Stats
    fetch('/api/v1/vault/stats')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && typeof data.total_detonations === 'number') {
          setStats(data);
        }
      })
      .catch(() => {});

    // 2. Fetch Recent Detonations (limit 3)
    fetch('/api/v1/vault?limit=3')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && Array.isArray(data.entries)) {
          setRecentSessions(data.entries);
        }
      })
      .catch(() => {});

    // 3. Fetch System Doctor Telemetry
    fetch('/api/v1/system/doctor')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setDoctor(data);
      })
      .catch(() => {});

    // 4. Fetch System Resources
    fetch('/api/v1/system/resources')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setResources(data);
      })
      .catch(() => {});
  }, []);

  const handleLaunchFile = () => {
    setDetonateModalInitialTab('file');
    setShowDetonateModal(true);
  };

  const handleLaunchUrl = () => {
    setDetonateModalInitialTab('url');
    setShowDetonateModal(true);
  };

  const handleLaunchArchive = () => {
    setDetonateModalInitialTab('file');
    setShowDetonateModal(true);
  };

  // Format short timestamp
  const formatTimeAgo = (isoString?: string) => {
    if (!isoString) return '';
    try {
      const d = new Date(isoString);
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return isoString.slice(0, 16);
    }
  };

  return (
    <div className="welcome-screen flex-1 overflow-y-auto flex flex-col items-center justify-start min-h-screen py-5 px-4 select-none bg-black">
      <div className="welcome-center-box max-w-[1180px] w-full flex flex-col items-center gap-4">
        
        {/* Header */}
        <div className="welcome-header text-center space-y-1">
          <div className="inline-flex items-center gap-2 px-3 py-0.5 rounded-full bg-cyan-950/60 border border-cyan-500/30 text-cyan-400 font-mono text-[11px] mb-0.5">
            <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
            <span>OpenWare MalVim SOC Workbench v4.0</span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
            Start Your Malware Investigation
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 max-w-2xl mx-auto font-sans">
            Autonomous Hypervisor Detonation Workbench · Real-Time QEMU/KVM MicroVM Execution · Zero External Leaks · Full In-Flight Forensic Introspection.
          </p>
        </div>

        {/* Tactical Intelligence Summary Strip */}
        <div
          id="vault-stats-summary-strip"
          className="w-full bg-[#030712] border border-cyan-500/30 rounded-xl py-2 px-3.5 shadow-lg shadow-cyan-950/20 flex flex-wrap items-center justify-between gap-3 font-mono text-xs"
        >
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span className="text-slate-400">Total Detonations:</span>
            <strong className="text-white text-sm">
              {stats ? stats.total_detonations : '—'}
            </strong>
          </div>

          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse" />
            <span className="text-slate-400">Malicious:</span>
            <strong className="text-rose-400 font-bold">
              {stats ? `${stats.malicious_count}` : '—'}
            </strong>
            {stats && stats.total_detonations > 0 && (
              <span className="px-1.5 py-0.2 rounded bg-rose-950/60 border border-rose-500/40 text-rose-300 text-[10px]">
                {((stats.malicious_count / stats.total_detonations) * 100).toFixed(0)}%
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-amber-400" />
            <span className="text-slate-400">Suspicious:</span>
            <strong className="text-amber-400 font-bold">
              {stats ? stats.suspicious_count : '—'}
            </strong>
          </div>

          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-slate-400">Clean:</span>
            <strong className="text-emerald-400 font-bold">
              {stats ? stats.clean_count : '—'}
            </strong>
          </div>

          <div className="flex items-center gap-2">
            <Layers className="w-3.5 h-3.5 text-purple-400" />
            <span className="text-slate-400">Unique Samples:</span>
            <strong className="text-purple-300 font-bold">
              {stats ? stats.unique_samples : '—'}
            </strong>
          </div>

          <div className="flex items-center gap-1.5 text-slate-500 text-[11px]">
            <span>Press</span>
            <kbd className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 font-bold text-[10px]">
              ⌘K
            </kbd>
            <span>for Command Palette</span>
          </div>
        </div>

        {/* 3 Main Action Cards */}
        <div className="w-full">
          <div className="flex items-center justify-between pb-2 text-xs font-mono text-slate-400">
            <span className="flex items-center gap-2 text-cyan-300 font-bold tracking-wider uppercase">
              <span>⚡</span> Direct Detonation Vectors
            </span>
            <span className="text-slate-500 text-[11px]">
              Select submission mode or press hotkeys
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {/* Card 1: Submit File / Binary */}
            <div
              id="card-launch-file"
              onClick={handleLaunchFile}
              className="group bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-2xl p-4 sm:p-4.5 transition-all shadow-xl shadow-cyan-950/20 cursor-pointer flex flex-col justify-between relative overflow-hidden"
            >
              <div className="absolute top-2.5 right-3">
                <span className="px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 font-mono text-[9.5px] font-bold shadow-sm">
                  [ + ] Hotkey
                </span>
              </div>

              <div>
                <div className="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-2.5 group-hover:scale-105 group-hover:bg-cyan-500/20 transition-all">
                  <FileCode className="w-6 h-6 text-cyan-400" />
                </div>
                <h3 className="text-base font-bold text-white mb-1 group-hover:text-cyan-300 transition-colors">
                  Submit File / Binary
                </h3>
                <p className="text-[11.5px] text-slate-400 leading-snug font-sans">
                  Detonate an executable, script, payload, or office document inside an isolated microVM with real-time VirtIO telemetry.
                </p>
              </div>

              <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono text-cyan-400">
                <span>ELF · PE · Shell · PS1</span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>

            {/* Card 2: Submit URL / Phishing */}
            <div
              id="card-launch-url"
              onClick={handleLaunchUrl}
              className="group bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-2xl p-4 sm:p-4.5 transition-all shadow-xl shadow-cyan-950/20 cursor-pointer flex flex-col justify-between relative overflow-hidden"
            >
              <div className="absolute top-2.5 right-3">
                <span className="px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 font-mono text-[9.5px] font-bold shadow-sm">
                  [ U ] URL Tab
                </span>
              </div>

              <div>
                <div className="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-2.5 group-hover:scale-105 group-hover:bg-cyan-500/20 transition-all">
                  <Globe className="w-6 h-6 text-cyan-400" />
                </div>
                <h3 className="text-base font-bold text-white mb-1 group-hover:text-cyan-300 transition-colors">
                  Submit URL / Phishing
                </h3>
                <p className="text-[11.5px] text-slate-400 leading-snug font-sans">
                  Investigate malicious web links, phishing campaigns, credential harvesters, and browser exploits under Chromium or headless agents.
                </p>
              </div>

              <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono text-cyan-400">
                <span>HTTP/S · DNS Sink · TLS MITM</span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>

            {/* Card 3: Archive & Password Package */}
            <div
              id="card-launch-archive"
              onClick={handleLaunchArchive}
              className="group bg-[#030712] hover:bg-[#071322] border border-amber-500/30 hover:border-amber-400/70 rounded-2xl p-4 sm:p-4.5 transition-all shadow-xl shadow-amber-950/10 cursor-pointer flex flex-col justify-between relative overflow-hidden"
            >
              <div className="absolute top-2.5 right-3 flex items-center gap-1">
                <span className="px-2 py-0.5 rounded bg-amber-950/80 border border-amber-500/40 text-amber-300 font-mono text-[9.5px] font-bold shadow-sm">
                  [ 📦 Archive ]
                </span>
              </div>

              <div>
                <div className="w-11 h-11 rounded-xl bg-amber-500/10 border border-amber-500/20 flex items-center justify-center mb-2.5 group-hover:scale-105 group-hover:bg-amber-500/20 transition-all">
                  <Archive className="w-6 h-6 text-amber-400" />
                </div>
                <h3 className="text-base font-bold text-white mb-1 group-hover:text-amber-300 transition-colors">
                  Archive & Password Package
                </h3>
                <p className="text-[11.5px] text-slate-400 leading-snug font-sans">
                  Triage encrypted <span className="text-slate-300 font-mono">.zip</span>, <span className="text-slate-300 font-mono">.7z</span>, or <span className="text-slate-300 font-mono">.tar.gz</span> malware bundles with SOC password decryption (<code className="text-amber-300 font-mono">infected</code>) and candidate picker.
                </p>
              </div>

              <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs font-mono text-amber-400">
                <span>ZipSlip Shield · Auto-Extract</span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>
          </div>
        </div>

        {/* Recent Detonations Quick-Jump Row */}
        {recentSessions.length > 0 && (
          <div id="recent-detonations-container" className="w-full">
            <div className="flex items-center justify-between pb-2 text-xs font-mono">
              <span className="text-slate-300 font-bold flex items-center gap-2">
                <Clock className="w-3.5 h-3.5 text-cyan-400" />
                <span>Recent Detonations (Quick Jump)</span>
              </span>
              <button
                type="button"
                id="btn-view-all-vault"
                onClick={() => navigate('/vault')}
                className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 text-[11px] font-semibold cursor-pointer transition-colors"
              >
                <span>View Full Vault ({stats?.total_detonations ?? '—'})</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {recentSessions.map((session) => {
                const isMalicious = session.verdict_score >= 60 || session.verdict_severity === 'MALICIOUS';
                const isSuspicious = !isMalicious && (session.verdict_score >= 30 || session.verdict_severity === 'SUSPICIOUS');
                const isClean = !isMalicious && !isSuspicious;

                return (
                  <div
                    key={session.session_id}
                    id={`recent-item-${session.session_id}`}
                    className="bg-[#030712] border border-cyan-500/20 hover:border-cyan-400/50 rounded-xl p-3.5 transition-all flex flex-col justify-between gap-3 shadow-md group"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-bold text-white truncate group-hover:text-cyan-300 transition-colors" title={session.sample_name}>
                          {session.sample_name || 'sample.bin'}
                        </div>
                        <div className="text-[10px] font-mono text-slate-500 truncate mt-0.5" title={session.sample_sha256}>
                          {session.sample_sha256 ? session.sample_sha256.slice(0, 16) + '...' : 'No hash'}
                        </div>
                      </div>

                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-black uppercase tracking-wider shrink-0 font-mono border ${
                          isMalicious
                            ? 'bg-rose-500/15 text-rose-300 border-rose-500/40 shadow-[0_0_8px_rgba(244,63,94,0.3)]'
                            : isSuspicious
                            ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        }`}
                      >
                        {session.verdict_severity || (isMalicious ? 'MALICIOUS' : 'CLEAN')} {session.verdict_score}/100
                      </span>
                    </div>

                    <div className="flex items-center justify-between pt-2 border-t border-slate-800/60 text-[10.5px] font-mono">
                      <span className="text-slate-500">
                        {formatTimeAgo(session.created_at_iso)}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => navigate(`/report?session=${session.session_id}`)}
                          className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition-colors cursor-pointer text-[10px]"
                          title="Open Executive Forensic Report"
                        >
                          Report
                        </button>
                        <button
                          type="button"
                          onClick={() => navigate(`/sandbox?session=${session.session_id}`)}
                          className="px-2 py-0.5 rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-600/50 text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer font-bold text-[10px] flex items-center gap-1"
                          title="Jump to Cockpit Rehydration"
                        >
                          <span>Cockpit</span>
                          <ArrowRight className="w-2.5 h-2.5" />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* 4 Expanded Local Engine Cards */}
        <div className="w-full">
          <div className="flex items-center justify-between pb-2 text-xs font-mono text-slate-400">
            <span className="text-slate-300 font-bold tracking-wider uppercase flex items-center gap-2">
              <Cpu className="w-3.5 h-3.5 text-cyan-400" />
              <span>OpenWare Local Engine Modules</span>
            </span>
            <span className="text-slate-500 text-[11px]">
              Offline SOC appliances running on-premise
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Card 1: Threat Vault */}
            <div
              id="card-engine-vault"
              onClick={() => navigate('/vault')}
              className="bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-xl p-4 cursor-pointer transition-all flex flex-col justify-between gap-3 shadow-md group"
            >
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 font-bold text-sm text-white group-hover:text-cyan-300 transition-colors">
                  <span className="text-lg">🗄️</span> Threat Vault
                </span>
                <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 font-mono text-[10px] font-bold">
                  [ 2 ] Hotkey
                </span>
              </div>
              <p className="text-xs text-slate-400 font-sans leading-relaxed">
                Persistent SQLite archive of detonated samples, MITRE ATT&CK coverage, and extracted IOCs.
              </p>
              <div className="flex items-center justify-between text-[11px] font-mono text-emerald-400 pt-2 border-t border-slate-800/80">
                <span>{stats?.total_detonations ?? '—'} Detonations</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>

            {/* Card 2: CyberChef Studio */}
            <div
              id="card-engine-cyberchef"
              onClick={() => navigate('/tools/cyberchef')}
              className="bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-xl p-4 cursor-pointer transition-all flex flex-col justify-between gap-3 shadow-md group"
            >
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 font-bold text-sm text-white group-hover:text-cyan-300 transition-colors">
                  <span className="text-lg">🔪</span> CyberChef Studio
                </span>
                <span className="px-1.5 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 font-mono text-[10px] font-bold">
                  350+ Ops
                </span>
              </div>
              <p className="text-xs text-slate-400 font-sans leading-relaxed">
                GCHQ recipe pipeline for decoding Base64, XOR, hex payloads, regex hunting, and PE parsing.
              </p>
              <div className="flex items-center justify-between text-[11px] font-mono text-cyan-400 pt-2 border-t border-slate-800/80">
                <span>Offline Embedded</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>

            {/* Card 3: C2 Threat Intel */}
            <div
              id="card-engine-intel"
              onClick={() => navigate('/intel')}
              className="bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-xl p-4 cursor-pointer transition-all flex flex-col justify-between gap-3 shadow-md group"
            >
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 font-bold text-sm text-white group-hover:text-cyan-300 transition-colors">
                  <span className="text-lg">📡</span> C2 Threat Intel
                </span>
                <span className="px-1.5 py-0.5 rounded bg-purple-950/80 border border-purple-500/40 text-purple-300 font-mono text-[10px] font-bold">
                  EDL Feeds
                </span>
              </div>
              <p className="text-xs text-slate-400 font-sans leading-relaxed">
                Active C2 radar, dynamic DNS tracking, and firewall blocklist export for Palo Alto & Fortinet.
              </p>
              <div className="flex items-center justify-between text-[11px] font-mono text-purple-400 pt-2 border-t border-slate-800/80">
                <span>EDL / STIX 2.1</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>

            {/* Card 4: Retrospective Hunter */}
            <div
              id="card-engine-retro-hunt"
              onClick={() => navigate('/tools/retro-hunt')}
              className="bg-[#030712] hover:bg-[#071322] border border-cyan-500/30 hover:border-cyan-400/70 rounded-xl p-4 cursor-pointer transition-all flex flex-col justify-between gap-3 shadow-md group"
            >
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 font-bold text-sm text-white group-hover:text-cyan-300 transition-colors">
                  <span className="text-lg">🔍</span> Retro Hunter
                </span>
                <span className="px-1.5 py-0.5 rounded bg-amber-950/80 border border-amber-500/40 text-amber-300 font-mono text-[10px] font-bold">
                  YARA / Sigma
                </span>
              </div>
              <p className="text-xs text-slate-400 font-sans leading-relaxed">
                Scan historical detonation PCAPs and memory dumps against newly crafted detection signatures.
              </p>
              <div className="flex items-center justify-between text-[11px] font-mono text-amber-400 pt-2 border-t border-slate-800/80">
                <span>Historical Sweeps</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
              </div>
            </div>
          </div>
        </div>

        {/* Live Hardware Engine & Health Telemetry Footer */}
        <div
          id="footer-hw-engine-status"
          className="welcome-footer-bar w-full flex flex-wrap items-center justify-between text-xs text-slate-400 font-mono py-2 px-3.5 rounded-xl bg-[#030712] border border-[#143554]/70 shadow-inner gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-3">
            <span id="footer-kvm-badge" className="flex items-center gap-1.5">
              <span className={`w-2 h-2 rounded-full ${doctor?.kvm_available ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
              <span>Hypervisor:</span>
              <strong className={doctor?.kvm_available ? 'text-emerald-300 font-bold' : 'text-amber-300 font-bold'}>
                {doctor?.kvm_available ? '🟢 KVM Hardware Accelerated' : '🟡 TCG Software Emulation'}
              </strong>
              {doctor?.qemu_version && (
                <span className="text-slate-500 text-[10px]">({doctor.qemu_version.split('\n')[0]})</span>
              )}
            </span>

            <span className="text-[#557899]">|</span>

            <span id="footer-ram-stat" className="flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
              <span>Free RAM:</span>
              <strong className="text-white">
                {resources?.ram_available_mb ? `${Math.round(resources.ram_available_mb)} MB` : 'Checking...'}
              </strong>
              {doctor?.free_disk_gb !== undefined && (
                <>
                  <span className="text-slate-600">·</span>
                  <span>Disk:</span>
                  <strong className="text-white">{doctor.free_disk_gb} GB Free</strong>
                </>
              )}
            </span>

            <span className="text-[#557899]">|</span>

            <span>
              Database: <strong className="text-[#00b4d8]">SQLite WAL (vault.db)</strong>
            </span>

            <span className="text-[#557899]">|</span>

            <span className="text-emerald-400 font-semibold">
              Zero Cloud Leaks · 100% Air-Gapped MicroVM
            </span>
          </div>

          <div className="text-[11px] text-slate-500 font-mono">
            OpenWare SOC v4.0-Enterprise · Clean-Room MIT
          </div>
        </div>

      </div>
    </div>
  );
};

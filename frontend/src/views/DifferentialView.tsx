import React, { useState, useEffect, useMemo } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  Split,
  AlertTriangle,
  ShieldAlert,
  ArrowRightLeft,
  Activity,
  Network,
  FileCode,
  CheckCircle,
  Clock,
  Sparkles,
  Download,
  Copy,
  ExternalLink,
  Search,
  Key,
  Cpu,
  Database,
  Plus,
  X,
  FileText,
  Check,
  ChevronRight,
  Shield,
  Layers,
} from 'lucide-react';
import { DifferentialLaunchModal } from '../components/modals/DifferentialLaunchModal';

interface ProcessDiffItem {
  pid: number;
  name: string;
  cmdline: string;
  present_in: string[];
  threat_level_delta: number;
  diff_status: 'unique_a' | 'unique_b' | 'shared' | 'modified';
}

interface NetworkDiffItem {
  destination: string;
  protocol: string;
  present_in: string[];
  bytes_sent_delta: number;
  diff_status: 'unique_a' | 'unique_b' | 'shared';
}

interface FileDiffItem {
  path: string;
  sha256: string;
  present_in: string[];
  diff_status: 'unique_a' | 'unique_b' | 'shared';
}

interface RegistryDiffItem {
  key_path: string;
  action: string;
  process: string;
  diff_status: 'unique_a' | 'unique_b' | 'shared';
  present_in: string[];
}

interface MutexDiffItem {
  name: string;
  action: string;
  process: string;
  diff_status: 'unique_a' | 'unique_b' | 'shared';
  present_in: string[];
}

interface EvasionAlert {
  category: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  evidence: Record<string, any>;
}

interface DifferentialReportData {
  session_a_id: string;
  session_b_id: string;
  sample_name: string;
  profile_a: string;
  profile_b: string;
  verdict_score_a: number;
  verdict_score_b: number;
  score_delta: number;
  process_diff: ProcessDiffItem[];
  network_diff: NetworkDiffItem[];
  file_diff: FileDiffItem[];
  registry_diff?: RegistryDiffItem[];
  mutex_diff?: MutexDiffItem[];
  evasion_alerts: EvasionAlert[];
  generated_at_iso: string;
}

export const DifferentialView: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  // Resolve query params: accept session_a/session_b or a/b
  const initialA = searchParams.get('session_a') || searchParams.get('a') || '';
  const initialB = searchParams.get('session_b') || searchParams.get('b') || '';

  const [sessionA, setSessionA] = useState<string>(initialA);
  const [sessionB, setSessionB] = useState<string>(initialB);
  const [activeTab, setActiveTab] = useState<'processes' | 'network' | 'files' | 'registry_mutex'>('processes');
  const [statusFilter, setStatusFilter] = useState<'all' | 'unique_a' | 'unique_b' | 'shared'>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DifferentialReportData | null>(null);
  const [recentSessions, setRecentSessions] = useState<
    Array<{ id: string; sample: string; profile: string; score: number; sha256?: string; label: string }>
  >([]);

  // Modals state
  const [isLaunchModalOpen, setIsLaunchModalOpen] = useState<boolean>(false);
  const [isExportModalOpen, setIsExportModalOpen] = useState<boolean>(false);
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Load available sessions from Threat Vault and active SessionManager runs
  useEffect(() => {
    Promise.allSettled([
      fetch('/api/v1/vault?limit=50').then((r) => (r.ok ? r.json() : null)),
      fetch('/api/v1/sessions').then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([vaultRes, liveRes]) => {
        const merged: Array<{ id: string; sample: string; profile: string; score: number; sha256?: string; label: string }> = [];
        const seen = new Set<string>();

        if (liveRes.status === 'fulfilled' && Array.isArray(liveRes.value)) {
          for (const s of liveRes.value) {
            const sid = s.session_id || s.id;
            if (!sid || seen.has(sid)) continue;
            seen.add(sid);
            const sample = s.sample_name || 'live_session';
            const profile = s.os_profile || 'linux_alpine';
            merged.push({
              id: sid,
              sample,
              profile,
              score: s.verdict_score ?? 0,
              sha256: s.sample_sha256 || '',
              label: `${sid.substring(0, 14)}... — ${sample} (${profile}) [LIVE]`,
            });
          }
        }

        if (vaultRes.status === 'fulfilled' && vaultRes.value?.entries && Array.isArray(vaultRes.value.entries)) {
          for (const e of vaultRes.value.entries) {
            if (!e.session_id || seen.has(e.session_id)) continue;
            seen.add(e.session_id);
            merged.push({
              id: e.session_id,
              sample: e.sample_name || 'sample.bin',
              profile: e.os_profile || 'linux_alpine',
              score: e.verdict_score ?? 0,
              sha256: e.sample_sha256 || '',
              label: `${e.session_id.substring(0, 14)}... — ${e.sample_name || 'sample.bin'} (${e.os_profile}) [${e.verdict_score ?? 0}pts]`,
            });
          }
        }

        setRecentSessions(merged);
        setSessionA((prev) => prev || (merged.length > 0 ? merged[0].id : ''));
        setSessionB((prev) => prev || (merged.length > 1 ? merged[1].id : ''));
      })
      .catch(() => {});
  }, []);

  const runDifferential = async (idA = sessionA, idB = sessionB) => {
    if (!idA || !idB) {
      setError('Please specify both Session A and Session B to compare');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/v1/analysis/differential', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_a_id: idA, session_b_id: idB }),
      });
      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `Comparison failed: ${res.statusText}`);
      }
      const data: DifferentialReportData = await res.json();
      setReport(data);
      setSearchParams({ session_a: idA, session_b: idB, a: idA, b: idB });
    } catch (err: any) {
      setError(err.message || 'Failed running differential analysis');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const a = searchParams.get('session_a') || searchParams.get('a');
    const b = searchParams.get('session_b') || searchParams.get('b');
    if (a && b) {
      setSessionA(a);
      setSessionB(b);
      runDifferential(a, b);
    }
  }, [searchParams]);

  // Global escape key listener for modals
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsLaunchModalOpen(false);
        setIsExportModalOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleSwapEnvironments = () => {
    const nextA = sessionB;
    const nextB = sessionA;
    setSessionA(nextA);
    setSessionB(nextB);
    if (nextA && nextB) {
      runDifferential(nextA, nextB);
    }
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 2000);
  };

  // Filtered lists based on active tab, statusFilter, and searchQuery
  const filteredProcesses = useMemo(() => {
    if (!report) return [];
    return report.process_diff.filter((p) => {
      if (statusFilter !== 'all' && p.diff_status !== statusFilter) return false;
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        return (
          p.name.toLowerCase().includes(q) ||
          p.cmdline.toLowerCase().includes(q) ||
          String(p.pid).includes(q)
        );
      }
      return true;
    });
  }, [report, statusFilter, searchQuery]);

  const filteredNetwork = useMemo(() => {
    if (!report) return [];
    return report.network_diff.filter((n) => {
      if (statusFilter !== 'all' && n.diff_status !== statusFilter) return false;
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        return (
          n.destination.toLowerCase().includes(q) ||
          n.protocol.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report, statusFilter, searchQuery]);

  const filteredFiles = useMemo(() => {
    if (!report) return [];
    return report.file_diff.filter((f) => {
      if (statusFilter !== 'all' && f.diff_status !== statusFilter) return false;
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        return (
          f.path.toLowerCase().includes(q) ||
          f.sha256.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report, statusFilter, searchQuery]);

  const combinedRegistryAndMutex = useMemo(() => {
    if (!report) return [];
    const reg = (report.registry_diff || []).map((r) => ({
      ...r,
      kind: 'registry' as const,
      identifier: r.key_path,
    }));
    const mut = (report.mutex_diff || []).map((m) => ({
      ...m,
      kind: 'mutex' as const,
      identifier: m.name,
    }));
    const all = [...reg, ...mut];
    return all.filter((item) => {
      if (statusFilter !== 'all' && item.diff_status !== statusFilter) return false;
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        return (
          item.identifier.toLowerCase().includes(q) ||
          item.action.toLowerCase().includes(q) ||
          item.process.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report, statusFilter, searchQuery]);

  const generateMarkdownReport = (): string => {
    if (!report) return '';
    return `# OpenWare Differential Detonation Matrix Report
Target Sample: ${report.sample_name}
Analysis Timestamp: ${report.generated_at_iso}

## 1. Executive Environment Verdict
- **Environment A (${report.session_a_id})**: ${report.profile_a} — **${report.verdict_score_a} / 100** [${report.verdict_score_a >= 60 ? 'MALICIOUS' : 'BENIGN'}]
- **Environment B (${report.session_b_id})**: ${report.profile_b} — **${report.verdict_score_b} / 100** [${report.verdict_score_b >= 60 ? 'MALICIOUS' : 'BENIGN'}]
- **Behavioral Discrepancy Score Delta**: ${report.score_delta > 0 ? `+${report.score_delta}` : report.score_delta} pts (${Math.abs(report.score_delta) >= 40 ? '⚡ Significant Behavioral Divergence' : 'Behavioral Parity'})

## 2. Evasion & Anti-Analysis Alerts (${report.evasion_alerts.length})
${report.evasion_alerts
  .map(
    (a, i) => `### ${i + 1}. [${a.severity.toUpperCase()}] ${a.title}
- **Category**: ${a.category}
- **Description**: ${a.description}
- **Evidence**: ${JSON.stringify(a.evidence, null, 2)}
`
  )
  .join('\n')}

## 3. Discrepancies Summary
- **Process DAG Discrepancies**: ${report.process_diff.length} items (${report.process_diff.filter((p) => p.diff_status === 'unique_a').length} unique A, ${report.process_diff.filter((p) => p.diff_status === 'unique_b').length} unique B, ${report.process_diff.filter((p) => p.diff_status === 'shared').length} shared)
- **Network Outbound Sinks**: ${report.network_diff.length} items (${report.network_diff.filter((n) => n.diff_status === 'unique_a').length} unique A, ${report.network_diff.filter((n) => n.diff_status === 'unique_b').length} unique B)
- **Filesystem Artifacts**: ${report.file_diff.length} items
- **Registry & Mutex Operations**: ${(report.registry_diff?.length || 0) + (report.mutex_diff?.length || 0)} items
`;
  };

  const downloadJsonReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `differential_report_${report.session_a_id}_${report.session_b_id}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Convert vault entries to options for launch modal
  const vaultSampleOptions = useMemo(() => {
    const map = new Map<string, { sha256: string; name: string; score: number }>();
    recentSessions.forEach((s) => {
      if (s.sha256 && !map.has(s.sha256)) {
        map.set(s.sha256, { sha256: s.sha256, name: s.sample, score: s.score });
      }
    });
    return Array.from(map.values());
  }, [recentSessions]);

  return (
    <div className="flex-1 h-screen overflow-hidden flex flex-col bg-[#030712] text-slate-100 font-sans">
      {/* Top Header Bar */}
      <header className="min-h-14 py-2.5 bg-[#030712]/95 border-b border-cyan-500/20 backdrop-blur-md px-5 flex flex-wrap items-center justify-between gap-3 flex-shrink-0 z-10">
        <div className="flex items-center gap-3 shrink-0">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Split className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-sm font-bold text-white flex items-center gap-2 whitespace-nowrap">
              <span>Differential Detonation Matrix</span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 whitespace-nowrap shrink-0">
                Phase 23 · v2.5
              </span>
            </h1>
            <p className="text-[11px] text-slate-400 whitespace-nowrap">
              Multi-environment behavioral diffing, anti-analysis, and geofencing evasion detection
            </p>
          </div>
        </div>

        {/* Environment Selector Strip & Actions */}
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono min-w-0">
          {/* Env A Selector */}
          <div className="flex items-center gap-1.5 bg-slate-900/60 border border-emerald-500/30 rounded-lg px-2.5 py-1 min-w-0">
            <span className="text-emerald-400 font-bold text-[11px] shrink-0">Env A:</span>
            <select
              id="select-env-a"
              value={sessionA}
              title={sessionA || 'Select Environment A Session'}
              onChange={(e) => setSessionA(e.target.value)}
              className="bg-transparent text-emerald-300 font-mono text-[11px] focus:outline-none min-w-[165px] max-w-[235px] truncate cursor-pointer"
            >
              <option value="" disabled className="bg-slate-950 text-slate-400">Select Session A...</option>
              {sessionA && !recentSessions.some((s) => s.id === sessionA) && (
                <option value={sessionA} className="bg-slate-950 text-emerald-300">{sessionA}</option>
              )}
              {recentSessions.map((s) => (
                <option key={s.id} value={s.id} className="bg-slate-950 text-slate-200">
                  {s.sample} ({s.profile}) [{s.score}pts] · {s.id.substring(0, 12)}
                </option>
              ))}
            </select>
            <input
              id="input-session-a-custom"
              type="text"
              value={sessionA}
              title={sessionA || 'Enter custom Session A ID'}
              onChange={(e) => setSessionA(e.target.value)}
              placeholder="session ID..."
              className="bg-slate-950/60 text-slate-300 focus:text-white font-mono text-[11px] focus:outline-none w-[155px] shrink-0 border-l border-slate-800 pl-2 pr-1 py-0.5 rounded-r"
            />
          </div>

          {/* Interactive Swap Environments Button */}
          <button
            id="btn-swap-environments"
            type="button"
            onClick={handleSwapEnvironments}
            title="Swap Environments A ⇄ B (Reverse Comparison)"
            className="p-1.5 rounded-lg bg-slate-900/80 hover:bg-cyan-500/20 text-slate-400 hover:text-cyan-300 border border-slate-700/60 hover:border-cyan-500/40 transition-colors cursor-pointer shrink-0"
          >
            <ArrowRightLeft className="w-3.5 h-3.5" />
          </button>

          {/* Env B Selector */}
          <div className="flex items-center gap-1.5 bg-slate-900/60 border border-amber-500/30 rounded-lg px-2.5 py-1 min-w-0">
            <span className="text-amber-400 font-bold text-[11px] shrink-0">Env B:</span>
            <select
              id="select-env-b"
              value={sessionB}
              title={sessionB || 'Select Environment B Session'}
              onChange={(e) => setSessionB(e.target.value)}
              className="bg-transparent text-amber-300 font-mono text-[11px] focus:outline-none min-w-[165px] max-w-[235px] truncate cursor-pointer"
            >
              <option value="" disabled className="bg-slate-950 text-slate-400">Select Session B...</option>
              {sessionB && !recentSessions.some((s) => s.id === sessionB) && (
                <option value={sessionB} className="bg-slate-950 text-amber-300">{sessionB}</option>
              )}
              {recentSessions.map((s) => (
                <option key={s.id} value={s.id} className="bg-slate-950 text-slate-200">
                  {s.sample} ({s.profile}) [{s.score}pts] · {s.id.substring(0, 12)}
                </option>
              ))}
            </select>
            <input
              id="input-session-b-custom"
              type="text"
              value={sessionB}
              title={sessionB || 'Enter custom Session B ID'}
              onChange={(e) => setSessionB(e.target.value)}
              placeholder="session ID..."
              className="bg-slate-950/60 text-slate-300 focus:text-white font-mono text-[11px] focus:outline-none w-[155px] shrink-0 border-l border-slate-800 pl-2 pr-1 py-0.5 rounded-r"
            />
          </div>

          {/* Compare Button */}
          <button
            id="btn-run-differential"
            onClick={() => runDifferential()}
            disabled={loading || !sessionA || !sessionB}
            className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs flex items-center gap-1.5 cursor-pointer shadow-lg shadow-cyan-950/40 transition-all whitespace-nowrap"
          >
            {loading ? <Clock className="w-3.5 h-3.5 animate-spin" /> : <Split className="w-3.5 h-3.5" />}
            <span>Compare</span>
          </button>

          {/* Launch New Parallel Detonations */}
          <button
            id="btn-launch-diff"
            onClick={() => setIsLaunchModalOpen(true)}
            className="px-3 py-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-cyan-500/30 text-cyan-300 hover:text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>New Detonation</span>
          </button>

          {/* Export Report Action */}
          {report && (
            <button
              id="btn-export-diff"
              onClick={() => setIsExportModalOpen(true)}
              className="p-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-700/60 text-slate-300 hover:text-white transition-colors cursor-pointer"
              title="Export Diff Report"
            >
              <Download className="w-4 h-4" />
            </button>
          )}
        </div>
      </header>

      {/* Main Comparative Scroll Container */}
      <div className="flex-1 overflow-y-auto p-5 flex flex-col gap-4">
        {error && (
          <div className="p-3 bg-rose-950/40 border border-rose-500/50 rounded-xl flex items-center gap-2 text-rose-300 text-xs font-mono">
            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <>
            {/* Scoreboard Delta Banner */}
            <div className="grid grid-cols-3 gap-3">
              {/* Profile A Score */}
              <div className="bg-slate-950/40 border border-emerald-500/30 rounded-xl p-4 flex flex-col justify-between shadow-lg">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono font-bold text-emerald-400 uppercase tracking-wider flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-emerald-400" />
                    Env A: {report.profile_a}
                  </span>
                  <button
                    onClick={() => navigate(`/report?session=${report.session_a_id}`)}
                    className="text-[10px] font-mono text-emerald-400/80 hover:text-emerald-300 flex items-center gap-1 underline cursor-pointer"
                    title="View full executive forensic report for Env A"
                  >
                    <span>{report.session_a_id.substring(0, 12)}</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </button>
                </div>
                <div className="flex items-baseline gap-2 mt-2">
                  <span className="text-3xl font-extrabold font-mono text-white">
                    {report.verdict_score_a}
                  </span>
                  <span className="text-xs font-mono text-slate-400">/ 100</span>
                  <span
                    className={`ml-auto text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                      report.verdict_score_a >= 60
                        ? 'bg-rose-950/80 text-rose-400 border border-rose-500/50'
                        : 'bg-emerald-950/80 text-emerald-400 border border-emerald-500/50'
                    }`}
                  >
                    {report.verdict_score_a >= 60 ? 'MALICIOUS' : 'BENIGN'}
                  </span>
                </div>
              </div>

              {/* Delta Comparison */}
              <div className="bg-slate-950/40 border border-slate-800 rounded-xl p-4 flex flex-col justify-between text-center shadow-lg">
                <span className="text-[11px] font-mono font-bold text-slate-400 uppercase tracking-wider">
                  Discrepancy Score Delta
                </span>
                <div className="flex items-center justify-center gap-2 mt-1">
                  <span
                    className={`text-3xl font-extrabold font-mono ${
                      Math.abs(report.score_delta) >= 40
                        ? 'text-cyan-400 drop-shadow-[0_0_8px_rgba(6,182,212,0.4)]'
                        : 'text-slate-200'
                    }`}
                  >
                    {report.score_delta > 0 ? `+${report.score_delta}` : report.score_delta}
                  </span>
                  <span className="text-xs font-mono text-slate-400">pts</span>
                </div>
                <span className="text-[10px] font-mono text-slate-400 mt-1">
                  {Math.abs(report.score_delta) >= 40
                    ? '⚡ Significant behavioral divergence detected'
                    : 'Behavioral parity across environments'}
                </span>
              </div>

              {/* Profile B Score */}
              <div className="bg-slate-950/40 border border-amber-500/30 rounded-xl p-4 flex flex-col justify-between shadow-lg">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono font-bold text-amber-400 uppercase tracking-wider flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-amber-400" />
                    Env B: {report.profile_b}
                  </span>
                  <button
                    onClick={() => navigate(`/report?session=${report.session_b_id}`)}
                    className="text-[10px] font-mono text-amber-400/80 hover:text-amber-300 flex items-center gap-1 underline cursor-pointer"
                    title="View full executive forensic report for Env B"
                  >
                    <span>{report.session_b_id.substring(0, 12)}</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </button>
                </div>
                <div className="flex items-baseline gap-2 mt-2">
                  <span className="text-3xl font-extrabold font-mono text-white">
                    {report.verdict_score_b}
                  </span>
                  <span className="text-xs font-mono text-slate-400">/ 100</span>
                  <span
                    className={`ml-auto text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                      report.verdict_score_b >= 60
                        ? 'bg-rose-950/80 text-rose-400 border border-rose-500/50'
                        : 'bg-emerald-950/80 text-emerald-400 border border-emerald-500/50'
                    }`}
                  >
                    {report.verdict_score_b >= 60 ? 'MALICIOUS' : 'BENIGN'}
                  </span>
                </div>
              </div>
            </div>

            {/* Evasion Detection Alerts */}
            {report.evasion_alerts && report.evasion_alerts.length > 0 && (
              <div className="flex flex-col gap-2.5">
                <div className="text-xs font-mono font-bold text-slate-300 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400" />
                  <span>Anti-Analysis & Evasion Heuristics Flagged ({report.evasion_alerts.length})</span>
                </div>

                {report.evasion_alerts.map((alert, idx) => (
                  <div
                    key={idx}
                    className="p-4 bg-slate-950/50 border-l-4 border-l-cyan-500 border border-slate-800 rounded-xl shadow-lg flex flex-col gap-2 font-mono"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 text-rose-400 font-bold text-xs">
                        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                        <span>{alert.title}</span>
                      </div>
                      <span className="text-[10px] px-2.5 py-0.5 rounded-full uppercase font-bold bg-rose-950/80 text-rose-300 border border-rose-500/40">
                        {alert.severity} SEVERITY
                      </span>
                    </div>
                    <p className="text-[11.5px] font-sans text-slate-200">
                      {alert.description}
                    </p>
                    {alert.evidence && (
                      <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-slate-400 pt-1 border-t border-slate-900">
                        {Object.entries(alert.evidence).map(([k, v]) => (
                          <span key={k} className="bg-slate-900/80 px-2 py-0.5 rounded border border-slate-800">
                            <strong className="text-cyan-400">{k}:</strong> {String(v)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {/* Comparative Breakdown Tabs & Filter Controls */}
            <div className="bg-slate-950/40 border border-slate-800 rounded-2xl flex flex-col flex-1 min-h-[380px] overflow-hidden shadow-2xl">
              {/* Tab Header Strip */}
              <div className="h-11 bg-slate-950/80 border-b border-slate-800 px-4 flex items-center justify-between text-xs font-mono flex-shrink-0">
                <div className="flex items-center gap-2">
                  <button
                    id="tab-diff-processes"
                    onClick={() => setActiveTab('processes')}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'processes'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Activity className="w-3.5 h-3.5" />
                    <span>Process DAG Diff ({report.process_diff.length})</span>
                  </button>

                  <button
                    id="tab-diff-network"
                    onClick={() => setActiveTab('network')}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'network'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Network className="w-3.5 h-3.5" />
                    <span>Network Sinks Diff ({report.network_diff.length})</span>
                  </button>

                  <button
                    id="tab-diff-files"
                    onClick={() => setActiveTab('files')}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'files'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <FileCode className="w-3.5 h-3.5" />
                    <span>Files & Artifacts ({report.file_diff.length})</span>
                  </button>

                  <button
                    id="tab-diff-registry-mutex"
                    onClick={() => setActiveTab('registry_mutex')}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'registry_mutex'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Key className="w-3.5 h-3.5" />
                    <span>
                      Registry & Mutexes (
                      {(report.registry_diff?.length || 0) + (report.mutex_diff?.length || 0)})
                    </span>
                  </button>
                </div>

                {/* Legend */}
                <div className="flex items-center gap-3 text-[10.5px]">
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    <span className="w-2 h-2 rounded-full bg-emerald-400" />
                    Unique to Env A
                  </span>
                  <span className="flex items-center gap-1.5 text-amber-400">
                    <span className="w-2 h-2 rounded-full bg-amber-400" />
                    Unique to Env B
                  </span>
                  <span className="flex items-center gap-1.5 text-cyan-400">
                    <span className="w-2 h-2 rounded-full bg-cyan-400" />
                    Shared
                  </span>
                </div>
              </div>

              {/* Filters & Search Toolbar */}
              <div className="px-4 py-2 bg-slate-950/40 border-b border-slate-800/80 flex items-center justify-between gap-4 text-xs font-mono">
                {/* Search Bar */}
                <div className="flex items-center gap-2 bg-slate-900/60 border border-slate-700/60 rounded-lg px-2.5 py-1 flex-1 max-w-sm">
                  <Search className="w-3.5 h-3.5 text-slate-500" />
                  <input
                    id="input-diff-search"
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder={`Filter ${activeTab} items...`}
                    className="bg-transparent text-slate-200 placeholder:text-slate-600 focus:outline-none text-[11px] w-full"
                  />
                  {searchQuery && (
                    <button
                      onClick={() => setSearchQuery('')}
                      className="text-slate-500 hover:text-slate-300 cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>

                {/* Status Filter Pills */}
                <div className="flex items-center gap-1.5">
                  <span className="text-[10px] text-slate-500 uppercase tracking-wider mr-1">Status:</span>
                  <button
                    id="filter-diff-all"
                    onClick={() => setStatusFilter('all')}
                    className={`px-2 py-0.5 rounded text-[10.5px] cursor-pointer transition-colors ${
                      statusFilter === 'all'
                        ? 'bg-slate-800 text-white font-bold border border-slate-600'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    All
                  </button>
                  <button
                    id="filter-diff-unique-a"
                    onClick={() => setStatusFilter('unique_a')}
                    className={`px-2 py-0.5 rounded text-[10.5px] cursor-pointer transition-colors ${
                      statusFilter === 'unique_a'
                        ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-500/50'
                        : 'text-emerald-400/70 hover:text-emerald-300'
                    }`}
                  >
                    Unique A
                  </button>
                  <button
                    id="filter-diff-unique-b"
                    onClick={() => setStatusFilter('unique_b')}
                    className={`px-2 py-0.5 rounded text-[10.5px] cursor-pointer transition-colors ${
                      statusFilter === 'unique_b'
                        ? 'bg-amber-950 text-amber-300 font-bold border border-amber-500/50'
                        : 'text-amber-400/70 hover:text-amber-300'
                    }`}
                  >
                    Unique B
                  </button>
                  <button
                    id="filter-diff-shared"
                    onClick={() => setStatusFilter('shared')}
                    className={`px-2 py-0.5 rounded text-[10.5px] cursor-pointer transition-colors ${
                      statusFilter === 'shared'
                        ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-500/50'
                        : 'text-cyan-400/70 hover:text-cyan-300'
                    }`}
                  >
                    Shared
                  </button>
                </div>
              </div>

              {/* Tab Content Tables */}
              <div className="flex-1 overflow-y-auto">
                {/* Processes Tab */}
                {activeTab === 'processes' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                      <tr>
                        <th className="py-2.5 px-3 w-16">PID</th>
                        <th className="py-2.5 px-3 w-52">Process Name</th>
                        <th className="py-2.5 px-3">Command Line</th>
                        <th className="py-2.5 px-3 w-28 text-center">Status</th>
                        <th className="py-2.5 px-3 w-36 text-right">Occurrence</th>
                        <th className="py-2.5 px-3 w-20 text-center">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredProcesses.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">
                            No matching process execution discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        filteredProcesses.map((proc, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-slate-900/60 transition-colors ${
                              proc.diff_status === 'unique_a'
                                ? 'bg-emerald-950/15'
                                : proc.diff_status === 'unique_b'
                                ? 'bg-amber-950/15'
                                : ''
                            }`}
                          >
                            <td className="py-2.5 px-3 text-slate-400">{proc.pid}</td>
                            <td className="py-2.5 px-3 font-bold text-white flex items-center gap-2">
                              {proc.diff_status === 'unique_a' && (
                                <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" />
                              )}
                              {proc.diff_status === 'unique_b' && (
                                <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
                              )}
                              {proc.diff_status === 'shared' && (
                                <span className="w-2 h-2 rounded-full bg-cyan-400 shrink-0" />
                              )}
                              <span className="truncate">{proc.name}</span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-300 font-mono text-[11px] truncate max-w-md">
                              {proc.cmdline}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  proc.diff_status === 'unique_a'
                                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                    : proc.diff_status === 'unique_b'
                                    ? 'bg-amber-950/80 text-amber-300 border border-amber-500/40'
                                    : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/40'
                                }`}
                              >
                                {proc.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right text-[10px] text-slate-400">
                              {proc.present_in.join(', ')}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <button
                                onClick={() => copyToClipboard(proc.cmdline, `cmd-${idx}`)}
                                className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
                                title="Copy Command Line"
                              >
                                {copiedText === `cmd-${idx}` ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}

                {/* Network Tab */}
                {activeTab === 'network' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                      <tr>
                        <th className="py-2.5 px-3 w-24">Protocol</th>
                        <th className="py-2.5 px-3">Destination Host / IP</th>
                        <th className="py-2.5 px-3 w-32 text-center">Traffic Delta</th>
                        <th className="py-2.5 px-3 w-28 text-center">Status</th>
                        <th className="py-2.5 px-3 w-36 text-right">Occurrence</th>
                        <th className="py-2.5 px-3 w-28 text-center">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredNetwork.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">
                            No matching network communication discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        filteredNetwork.map((net, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-slate-900/60 transition-colors ${
                              net.diff_status === 'unique_a'
                                ? 'bg-emerald-950/15'
                                : net.diff_status === 'unique_b'
                                ? 'bg-amber-950/15'
                                : ''
                            }`}
                          >
                            <td className="py-2.5 px-3 font-bold text-white">{net.protocol}</td>
                            <td className="py-2.5 px-3 text-cyan-300 font-mono text-[11px]">
                              {net.destination}
                            </td>
                            <td className="py-2.5 px-3 text-center text-slate-300">
                              {net.bytes_sent_delta > 0
                                ? `+${net.bytes_sent_delta} B`
                                : `${net.bytes_sent_delta} B`}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  net.diff_status === 'unique_a'
                                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                    : net.diff_status === 'unique_b'
                                    ? 'bg-amber-950/80 text-amber-300 border border-amber-500/40'
                                    : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/40'
                                }`}
                              >
                                {net.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right text-[10px] text-slate-400">
                              {net.present_in.join(', ')}
                            </td>
                            <td className="py-2.5 px-3 text-center flex items-center justify-center gap-1.5">
                              <button
                                onClick={() => copyToClipboard(net.destination, `net-${idx}`)}
                                className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
                                title="Copy Destination"
                              >
                                {copiedText === `net-${idx}` ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                              <button
                                onClick={() => navigate(`/intel?query=${encodeURIComponent(net.destination)}`)}
                                className="p-1 rounded text-cyan-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors cursor-pointer"
                                title="Threat Intel Pivot"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}

                {/* Files Tab */}
                {activeTab === 'files' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                      <tr>
                        <th className="py-2.5 px-3">File / Artifact Path</th>
                        <th className="py-2.5 px-3 w-52">SHA-256 Digest</th>
                        <th className="py-2.5 px-3 w-28 text-center">Status</th>
                        <th className="py-2.5 px-3 w-36 text-right">Occurrence</th>
                        <th className="py-2.5 px-3 w-28 text-center">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredFiles.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-8 text-center text-slate-500 font-mono">
                            No matching dropped artifact or filesystem discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        filteredFiles.map((f, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-slate-900/60 transition-colors ${
                              f.diff_status === 'unique_a'
                                ? 'bg-emerald-950/15'
                                : f.diff_status === 'unique_b'
                                ? 'bg-amber-950/15'
                                : ''
                            }`}
                          >
                            <td className="py-2.5 px-3 text-white font-mono">{f.path}</td>
                            <td className="py-2.5 px-3 text-slate-400 text-[11px] truncate max-w-xs">
                              {f.sha256 ? `${f.sha256.substring(0, 16)}...` : 'N/A'}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  f.diff_status === 'unique_a'
                                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                    : f.diff_status === 'unique_b'
                                    ? 'bg-amber-950/80 text-amber-300 border border-amber-500/40'
                                    : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/40'
                                }`}
                              >
                                {f.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right text-[10px] text-slate-400">
                              {f.present_in.join(', ')}
                            </td>
                            <td className="py-2.5 px-3 text-center flex items-center justify-center gap-1.5">
                              {f.sha256 && (
                                <>
                                  <button
                                    onClick={() => copyToClipboard(f.sha256, `file-${idx}`)}
                                    className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
                                    title="Copy SHA-256"
                                  >
                                    {copiedText === `file-${idx}` ? (
                                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                                    ) : (
                                      <Copy className="w-3.5 h-3.5" />
                                    )}
                                  </button>
                                  <button
                                    onClick={() => navigate(`/cyberchef?input=${encodeURIComponent(f.sha256)}`)}
                                    className="p-1 rounded text-cyan-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors cursor-pointer"
                                    title="Inspect in CyberChef"
                                  >
                                    <Sparkles className="w-3.5 h-3.5" />
                                  </button>
                                  <button
                                    onClick={() => navigate(`/vault?search=${encodeURIComponent(f.sha256)}`)}
                                    className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
                                    title="Search Threat Vault"
                                  >
                                    <Search className="w-3.5 h-3.5" />
                                  </button>
                                </>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}

                {/* Registry & Mutex Tab */}
                {activeTab === 'registry_mutex' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                      <tr>
                        <th className="py-2.5 px-3 w-24">Kind</th>
                        <th className="py-2.5 px-3">Target Key / Mutex Name</th>
                        <th className="py-2.5 px-3 w-36">Process Actor</th>
                        <th className="py-2.5 px-3 w-28 text-center">Status</th>
                        <th className="py-2.5 px-3 w-36 text-right">Occurrence</th>
                        <th className="py-2.5 px-3 w-20 text-center">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {combinedRegistryAndMutex.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">
                            No matching registry or synchronization mutex discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        combinedRegistryAndMutex.map((item, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-slate-900/60 transition-colors ${
                              item.diff_status === 'unique_a'
                                ? 'bg-emerald-950/15'
                                : item.diff_status === 'unique_b'
                                ? 'bg-amber-950/15'
                                : ''
                            }`}
                          >
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  item.kind === 'registry'
                                    ? 'bg-purple-950/80 text-purple-300 border border-purple-500/40'
                                    : 'bg-blue-950/80 text-blue-300 border border-blue-500/40'
                                }`}
                              >
                                {item.kind}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-white text-[11px]">
                              {item.identifier}
                            </td>
                            <td className="py-2.5 px-3 text-slate-400 truncate max-w-xs">
                              {item.process}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  item.diff_status === 'unique_a'
                                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                    : item.diff_status === 'unique_b'
                                    ? 'bg-amber-950/80 text-amber-300 border border-amber-500/40'
                                    : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/40'
                                }`}
                              >
                                {item.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right text-[10px] text-slate-400">
                              {item.present_in.join(', ')}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <button
                                onClick={() => copyToClipboard(item.identifier, `reg-${idx}`)}
                                className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
                                title="Copy Identifier"
                              >
                                {copiedText === `reg-${idx}` ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </>
        )}

        {/* Empty Standby State */}
        {!report && !loading && !error && (
          <div className="flex-1 flex flex-col items-center justify-center text-center p-8 border border-dashed border-slate-800 rounded-2xl bg-slate-950/20">
            <div className="w-16 h-16 rounded-2xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 mb-4 shadow-lg shadow-cyan-950/30">
              <Split className="w-8 h-8 opacity-80" />
            </div>
            <h3 className="text-base font-bold text-white mb-2">Select Two Environments to Compare</h3>
            <p className="text-xs text-slate-400 max-w-md mb-6 font-sans">
              Choose Session A and Session B above to automatically compute process execution trees,
              network flows, persistence mutations, and anti-analysis evasion tactics.
            </p>
            <div className="flex items-center gap-3">
              <button
                id="btn-standby-launch-diff"
                onClick={() => setIsLaunchModalOpen(true)}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer shadow-lg shadow-cyan-950/50 transition-all"
              >
                <Plus className="w-4 h-4 fill-current" />
                <span>Launch Differential Detonations</span>
              </button>

              <button
                id="btn-standby-load-recent"
                onClick={() => {
                  if (recentSessions.length >= 2) {
                    setSessionA(recentSessions[0].id);
                    setSessionB(recentSessions[1].id);
                    runDifferential(recentSessions[0].id, recentSessions[1].id);
                  }
                }}
                className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 text-xs font-mono font-semibold cursor-pointer transition-colors"
              >
                Load Recent Vault Sessions
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Differential Detonation Launch Modal */}
      <DifferentialLaunchModal
        isOpen={isLaunchModalOpen}
        onClose={() => setIsLaunchModalOpen(false)}
        vaultSamples={vaultSampleOptions}
        onLaunched={(idA, idB) => {
          setSessionA(idA);
          setSessionB(idB);
          runDifferential(idA, idB);
        }}
      />

      {/* Export Diff Report Modal */}
      {isExportModalOpen && report && (
        <div
          id="modal-export-diff-overlay"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-150"
        >
          <div
            id="modal-export-diff"
            className="w-full max-w-xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 overflow-hidden flex flex-col max-h-[85vh] animate-in zoom-in-95 duration-150"
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-cyan-500/20 bg-slate-950/60">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                  <Download className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <span>Export Differential Report</span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/40">
                      Summary
                    </span>
                  </h3>
                  <p className="text-xs text-slate-400">
                    Share multi-environment findings, discrepancy metrics, and evasion alerts
                  </p>
                </div>
              </div>
              <button
                id="btn-close-export-diff"
                onClick={() => setIsExportModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-4 overflow-y-auto">
              <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 font-mono text-xs text-slate-300 space-y-1.5">
                <div className="flex justify-between">
                  <span className="text-slate-500">Target Sample:</span>
                  <span className="text-white font-bold">{report.sample_name}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Env A vs Env B:</span>
                  <span className="text-cyan-300">{report.profile_a} ↔ {report.profile_b}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Score Delta:</span>
                  <span className="text-amber-400 font-bold">{report.score_delta} pts</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Evasion Alerts:</span>
                  <span className="text-rose-400 font-bold">{report.evasion_alerts.length}</span>
                </div>
              </div>

              <div className="space-y-2">
                <span className="text-xs font-mono text-slate-400">Markdown Preview:</span>
                <textarea
                  readOnly
                  value={generateMarkdownReport()}
                  rows={8}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] text-slate-300 resize-none focus:outline-none"
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  id="btn-copy-diff-markdown"
                  onClick={() => copyToClipboard(generateMarkdownReport(), 'markdown-report')}
                  className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer transition-colors"
                >
                  {copiedText === 'markdown-report' ? (
                    <>
                      <Check className="w-4 h-4 text-emerald-400" />
                      <span>Copied to Clipboard!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-4 h-4" />
                      <span>Copy Markdown</span>
                    </>
                  )}
                </button>

                <button
                  id="btn-download-diff-json"
                  onClick={downloadJsonReport}
                  className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer shadow-lg shadow-cyan-950/50 transition-all"
                >
                  <Download className="w-4 h-4" />
                  <span>Download JSON</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

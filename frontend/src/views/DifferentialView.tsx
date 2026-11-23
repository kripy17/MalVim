import React, { useState, useEffect } from 'react';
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
} from 'lucide-react';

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
  const [activeTab, setActiveTab] = useState<'processes' | 'network' | 'files'>('processes');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DifferentialReportData | null>(null);
  const [recentSessions, setRecentSessions] = useState<
    Array<{ id: string; sample: string; profile: string; score: number; label: string }>
  >([]);

  // Load available sessions from Threat Vault (up to 50 real entries)
  useEffect(() => {
    fetch('/api/v1/vault?limit=50')
      .then((res) => res.json())
      .then((data) => {
        if (data.entries && Array.isArray(data.entries)) {
          const mapped = data.entries.map((e: any) => ({
            id: e.session_id,
            sample: e.sample_name || 'sample.bin',
            profile: e.os_profile || 'linux_alpine',
            score: e.verdict_score ?? 0,
            label: `${e.session_id.substring(0, 14)}... — ${e.sample_name || 'sample.bin'} (${e.os_profile}) [${e.verdict_score ?? 0}pts]`,
          }));
          setRecentSessions(mapped);
          // Only auto-populate if neither URL params nor selection state exists
          setSessionA((prev) => prev || (mapped.length > 0 ? mapped[0].id : ''));
          setSessionB((prev) => prev || (mapped.length > 1 ? mapped[1].id : ''));
        }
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

  return (
    <div className="flex-1 h-screen overflow-hidden flex flex-col bg-[#040810] text-slate-100 font-sans">
      {/* Top Header Bar */}
      <header className="h-14 bg-[#081422] border-b border-[#143554] px-5 flex items-center justify-between flex-shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded bg-[#00b4d8]/15 border border-[#00b4d8]/40 flex items-center justify-center text-[#00b4d8]">
            <Split className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-sm font-bold text-white flex items-center gap-2">
              <span>Differential Detonation Matrix</span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40">
                Phase 23 · v2.0
              </span>
            </h1>
            <p className="text-[11px] text-[#799ab8]">
              Automated multi-environment behavioral diffing, anti-analysis, and geofencing evasion detection
            </p>
          </div>
        </div>

        {/* Environment Selector Strip */}
        <div className="flex items-center gap-2 text-xs font-mono">
          <div className="flex items-center gap-1.5 bg-[#040c14] border border-[#143554] rounded px-2.5 py-1">
            <span className="text-emerald-400 font-bold text-[11px] shrink-0">Env A:</span>
            <select
              value={sessionA}
              onChange={(e) => setSessionA(e.target.value)}
              className="bg-transparent text-emerald-300 font-mono text-[11px] focus:outline-none max-w-[200px] truncate cursor-pointer"
            >
              <option value="" disabled className="bg-[#0b1726] text-slate-400">Select Session A...</option>
              {sessionA && !recentSessions.some((s) => s.id === sessionA) && (
                <option value={sessionA} className="bg-[#0b1726] text-emerald-300">{sessionA}</option>
              )}
              {recentSessions.map((s) => (
                <option key={s.id} value={s.id} className="bg-[#0b1726] text-slate-200">
                  {s.sample} ({s.profile}) [{s.score}pts] · {s.id.substring(0, 10)}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={sessionA}
              onChange={(e) => setSessionA(e.target.value)}
              placeholder="or custom ID"
              className="bg-transparent text-slate-400 focus:text-white font-mono text-[10.5px] focus:outline-none w-24 border-l border-slate-800 pl-1.5"
            />
          </div>

          <ArrowRightLeft className="w-3.5 h-3.5 text-[#799ab8] shrink-0" />

          <div className="flex items-center gap-1.5 bg-[#040c14] border border-[#143554] rounded px-2.5 py-1">
            <span className="text-amber-400 font-bold text-[11px] shrink-0">Env B:</span>
            <select
              value={sessionB}
              onChange={(e) => setSessionB(e.target.value)}
              className="bg-transparent text-amber-300 font-mono text-[11px] focus:outline-none max-w-[200px] truncate cursor-pointer"
            >
              <option value="" disabled className="bg-[#0b1726] text-slate-400">Select Session B...</option>
              {sessionB && !recentSessions.some((s) => s.id === sessionB) && (
                <option value={sessionB} className="bg-[#0b1726] text-amber-300">{sessionB}</option>
              )}
              {recentSessions.map((s) => (
                <option key={s.id} value={s.id} className="bg-[#0b1726] text-slate-200">
                  {s.sample} ({s.profile}) [{s.score}pts] · {s.id.substring(0, 10)}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={sessionB}
              onChange={(e) => setSessionB(e.target.value)}
              placeholder="or custom ID"
              className="bg-transparent text-slate-400 focus:text-white font-mono text-[10.5px] focus:outline-none w-24 border-l border-slate-800 pl-1.5"
            />
          </div>

          <button
            onClick={() => runDifferential()}
            disabled={loading || !sessionA || !sessionB}
            className="px-3.5 py-1 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] disabled:opacity-50 text-[#03131D] font-bold text-xs flex items-center gap-1.5 cursor-pointer shadow-md transition-all whitespace-nowrap"
          >
            {loading ? <Clock className="w-3.5 h-3.5 animate-spin" /> : <Split className="w-3.5 h-3.5" />}
            <span>Compare Environments</span>
          </button>
        </div>
      </header>

      {/* Main Comparative Scroll Container */}
      <div className="flex-1 overflow-y-auto p-5 flex flex-col gap-4">
        {error && (
          <div className="p-3 bg-rose-950/40 border border-rose-500/50 rounded flex items-center gap-2 text-rose-300 text-xs font-mono">
            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <>
            {/* Scoreboard Delta Banner */}
            <div className="grid grid-cols-3 gap-3">
              {/* Profile A Score */}
              <div className="bg-[#081422] border border-emerald-500/30 rounded p-4 flex flex-col justify-between">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono font-bold text-emerald-400 uppercase tracking-wider">
                    Environment A ({report.session_a_id})
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">{report.profile_a}</span>
                </div>
                <div className="flex items-baseline gap-2 mt-2">
                  <span className="text-3xl font-extrabold font-mono text-white">
                    {report.verdict_score_a}
                  </span>
                  <span className="text-xs font-mono text-slate-400">/ 100</span>
                  <span
                    className={`ml-auto text-[10px] font-mono font-bold px-2 py-0.5 rounded ${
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
              <div className="bg-[#081422] border border-[#143554] rounded p-4 flex flex-col justify-between text-center">
                <span className="text-[11px] font-mono font-bold text-[#799ab8] uppercase tracking-wider">
                  Discrepancy Score Delta
                </span>
                <div className="flex items-center justify-center gap-2 mt-1">
                  <span
                    className={`text-3xl font-extrabold font-mono ${
                      Math.abs(report.score_delta) >= 40
                        ? 'text-[#00b4d8]'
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
              <div className="bg-[#081422] border border-amber-500/30 rounded p-4 flex flex-col justify-between">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono font-bold text-amber-400 uppercase tracking-wider">
                    Environment B ({report.session_b_id})
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">{report.profile_b}</span>
                </div>
                <div className="flex items-baseline gap-2 mt-2">
                  <span className="text-3xl font-extrabold font-mono text-white">
                    {report.verdict_score_b}
                  </span>
                  <span className="text-xs font-mono text-slate-400">/ 100</span>
                  <span
                    className={`ml-auto text-[10px] font-mono font-bold px-2 py-0.5 rounded ${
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
              <div className="flex flex-col gap-2">
                {report.evasion_alerts.map((alert, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 bg-[#091a2b] border-l-4 border-l-[#00b4d8] border border-[#143554] rounded shadow-lg flex flex-col gap-1.5 font-mono"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 text-rose-400 font-bold text-xs">
                        <ShieldAlert className="w-4 h-4 text-rose-400" />
                        <span>{alert.title}</span>
                      </div>
                      <span className="text-[10px] px-2 py-0.5 rounded uppercase font-bold bg-rose-950/80 text-rose-300 border border-rose-500/40">
                        {alert.severity} SEVERITY
                      </span>
                    </div>
                    <p className="text-[11.5px] font-sans text-slate-200">
                      {alert.description}
                    </p>
                    {alert.evidence && (
                      <div className="flex items-center gap-3 text-[10px] text-[#799ab8] pt-1">
                        {Object.entries(alert.evidence).map(([k, v]) => (
                          <span key={k}>
                            <strong className="text-slate-300">{k}:</strong> {String(v)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {/* Comparative Breakdown Tabs */}
            <div className="bg-[#081422] border border-[#143554] rounded flex flex-col flex-1 min-h-[360px] overflow-hidden">
              {/* Tab Header Strip */}
              <div className="h-10 bg-[#06101c] border-b border-[#143554] px-4 flex items-center justify-between text-xs font-mono flex-shrink-0">
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setActiveTab('processes')}
                    className={`px-3 py-1.5 rounded text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'processes'
                        ? 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Activity className="w-3.5 h-3.5" />
                    <span>Process Execution DAG Diff ({report.process_diff.length})</span>
                  </button>

                  <button
                    onClick={() => setActiveTab('network')}
                    className={`px-3 py-1.5 rounded text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'network'
                        ? 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Network className="w-3.5 h-3.5" />
                    <span>Network Sinks Diff ({report.network_diff.length})</span>
                  </button>

                  <button
                    onClick={() => setActiveTab('files')}
                    className={`px-3 py-1.5 rounded text-[11px] font-bold flex items-center gap-1.5 cursor-pointer transition-colors ${
                      activeTab === 'files'
                        ? 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <FileCode className="w-3.5 h-3.5" />
                    <span>Dropped Files & Persistence ({report.file_diff.length})</span>
                  </button>
                </div>

                {/* Legend */}
                <div className="flex items-center gap-3 text-[10.5px]">
                  <span className="flex items-center gap-1 text-emerald-400">
                    <span className="w-2 h-2 rounded-full bg-emerald-400" />
                    Unique to Env A
                  </span>
                  <span className="flex items-center gap-1 text-amber-400">
                    <span className="w-2 h-2 rounded-full bg-amber-400" />
                    Unique to Env B
                  </span>
                  <span className="flex items-center gap-1 text-[#00b4d8]">
                    <span className="w-2 h-2 rounded-full bg-[#00b4d8]" />
                    Shared
                  </span>
                </div>
              </div>

              {/* Tab Content Tables */}
              <div className="flex-1 overflow-y-auto">
                {activeTab === 'processes' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-[#050e18] text-[#799ab8] border-b border-[#143554] sticky top-0">
                      <tr>
                        <th className="py-2 px-3 w-16">PID</th>
                        <th className="py-2 px-3 w-48">Process Name</th>
                        <th className="py-2 px-3">Command Line</th>
                        <th className="py-2 px-3 w-28 text-center">Status</th>
                        <th className="py-2 px-3 w-32 text-right">Occurrence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#143554]/50">
                      {report.process_diff.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-8 text-center text-slate-500 font-mono">
                            No process execution discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        report.process_diff.map((proc, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-[#0c1f33] transition-colors ${
                              proc.diff_status === 'unique_a'
                                ? 'bg-emerald-950/20'
                                : proc.diff_status === 'unique_b'
                                ? 'bg-amber-950/20'
                                : ''
                            }`}
                          >
                            <td className="py-2 px-3 text-[#799ab8]">{proc.pid}</td>
                            <td className="py-2 px-3 font-bold text-white flex items-center gap-1.5">
                              {proc.diff_status === 'unique_a' && (
                                <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" />
                              )}
                              {proc.diff_status === 'unique_b' && (
                                <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
                              )}
                              {proc.diff_status === 'shared' && (
                                <span className="w-2 h-2 rounded-full bg-[#00b4d8] shrink-0" />
                              )}
                              <span className="truncate">{proc.name}</span>
                            </td>
                            <td className="py-2 px-3 text-slate-300 font-mono text-[11px] truncate max-w-md">
                              {proc.cmdline}
                            </td>
                            <td className="py-2 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  proc.diff_status === 'unique_a'
                                    ? 'bg-emerald-900/60 text-emerald-300 border border-emerald-500/40'
                                    : proc.diff_status === 'unique_b'
                                    ? 'bg-amber-900/60 text-amber-300 border border-amber-500/40'
                                    : 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                                }`}
                              >
                                {proc.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-right text-[10px] text-slate-400">
                              {proc.present_in.join(', ')}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}

                {activeTab === 'network' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-[#050e18] text-[#799ab8] border-b border-[#143554] sticky top-0">
                      <tr>
                        <th className="py-2 px-3 w-24">Protocol</th>
                        <th className="py-2 px-3">Destination Host / IP</th>
                        <th className="py-2 px-3 w-32 text-center">Traffic Delta</th>
                        <th className="py-2 px-3 w-28 text-center">Status</th>
                        <th className="py-2 px-3 w-32 text-right">Occurrence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#143554]/50">
                      {report.network_diff.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-8 text-center text-slate-500 font-mono">
                            No network communication discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        report.network_diff.map((net, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-[#0c1f33] transition-colors ${
                              net.diff_status === 'unique_a'
                                ? 'bg-emerald-950/20'
                                : net.diff_status === 'unique_b'
                                ? 'bg-amber-950/20'
                                : ''
                            }`}
                          >
                            <td className="py-2 px-3 font-bold text-white">{net.protocol}</td>
                            <td className="py-2 px-3 text-cyan-300 font-mono text-[11px]">
                              {net.destination}
                            </td>
                            <td className="py-2 px-3 text-center text-[#799ab8]">
                              {net.bytes_sent_delta > 0
                                ? `+${net.bytes_sent_delta} B`
                                : `${net.bytes_sent_delta} B`}
                            </td>
                            <td className="py-2 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  net.diff_status === 'unique_a'
                                    ? 'bg-emerald-900/60 text-emerald-300 border border-emerald-500/40'
                                    : net.diff_status === 'unique_b'
                                    ? 'bg-amber-900/60 text-amber-300 border border-amber-500/40'
                                    : 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                                }`}
                              >
                                {net.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-right text-[10px] text-slate-400">
                              {net.present_in.join(', ')}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}

                {activeTab === 'files' && (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-[#050e18] text-[#799ab8] border-b border-[#143554] sticky top-0">
                      <tr>
                        <th className="py-2 px-3">File / Artifact Path</th>
                        <th className="py-2 px-3 w-48">SHA-256 Digest</th>
                        <th className="py-2 px-3 w-28 text-center">Status</th>
                        <th className="py-2 px-3 w-32 text-right">Occurrence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#143554]/50">
                      {report.file_diff.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-8 text-center text-slate-500 font-mono">
                            No dropped artifact or filesystem discrepancies detected.
                          </td>
                        </tr>
                      ) : (
                        report.file_diff.map((f, idx) => (
                          <tr
                            key={idx}
                            className={`hover:bg-[#0c1f33] transition-colors ${
                              f.diff_status === 'unique_a'
                                ? 'bg-emerald-950/20'
                                : f.diff_status === 'unique_b'
                                ? 'bg-amber-950/20'
                                : ''
                            }`}
                          >
                            <td className="py-2 px-3 text-white font-mono">{f.path}</td>
                            <td className="py-2 px-3 text-[#799ab8] text-[11px] truncate max-w-xs">
                              {f.sha256 ? `${f.sha256.substring(0, 16)}...` : 'N/A'}
                            </td>
                            <td className="py-2 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  f.diff_status === 'unique_a'
                                    ? 'bg-emerald-900/60 text-emerald-300 border border-emerald-500/40'
                                    : f.diff_status === 'unique_b'
                                    ? 'bg-amber-900/60 text-amber-300 border border-amber-500/40'
                                    : 'bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40'
                                }`}
                              >
                                {f.diff_status.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-right text-[10px] text-slate-400">
                              {f.present_in.join(', ')}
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

        {!report && !loading && !error && (
          <div className="flex-1 flex flex-col items-center justify-center text-center p-8 border border-dashed border-[#143554] rounded">
            <Split className="w-10 h-10 text-[#00b4d8] mb-3 opacity-60" />
            <h3 className="text-sm font-bold text-white mb-1">Select Two Sessions to Compare</h3>
            <p className="text-xs text-slate-400 max-w-md mb-4 font-sans">
              Choose Session A and Session B above to automatically compute process execution trees,
              network flows, dropped payload diffs, and anti-analysis evasion tactics.
            </p>
            <div className="flex items-center gap-2">
              <button
                onClick={() => {
                  if (recentSessions.length >= 2) {
                    setSessionA(recentSessions[0].id);
                    setSessionB(recentSessions[1].id);
                    runDifferential(recentSessions[0].id, recentSessions[1].id);
                  }
                }}
                className="px-3.5 py-1.5 rounded bg-[#143554] hover:bg-[#1c4a75] text-[#8bbdde] text-xs font-mono font-semibold cursor-pointer"
              >
                Load Recent Vault Sessions
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

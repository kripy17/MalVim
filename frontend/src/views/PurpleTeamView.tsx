import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Play,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Search,
  Filter,
  Terminal,
  Crosshair,
  BarChart3,
  Layers,
  ChevronDown,
  ChevronRight,
  Sparkles,
  Download,
  Copy,
  Check,
  ExternalLink,
  Target,
  ShieldCheck,
  Flame,
} from 'lucide-react';
import { useTelemetryContext } from '../context/TelemetryContext';

interface AtomicTestCase {
  technique_id: string;
  technique_name: string;
  tactic: string;
  description: string;
  commands: string[];
  expected_telemetry: string[];
}

interface PurpleTeamResult {
  technique_id: string;
  technique_name: string;
  tactic: string;
  executed: boolean;
  detected: boolean;
  matching_events: string[];
  detection_coverage_score: number;
  notes: string;
}

interface PurpleTeamReport {
  session_id: string;
  executed_at: number;
  total_techniques: number;
  detected_techniques: number;
  coverage_percentage: number;
  results: PurpleTeamResult[];
  summary: {
    total_tested?: number;
    detected_count?: number;
    missed_count?: number;
    coverage_percentage?: number;
    rating?: string;
  };
}

interface TargetSessionOption {
  session_id: string;
  sample_name: string;
  source: string;
}

export const PurpleTeamView: React.FC = () => {
  const navigate = useNavigate();
  const { session } = useTelemetryContext();
  const [catalog, setCatalog] = useState<AtomicTestCase[]>([]);
  const [availableSessions, setAvailableSessions] = useState<TargetSessionOption[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>('reference_apt29');
  const [report, setReport] = useState<PurpleTeamReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [tacticFilter, setTacticFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'detected' | 'missed'>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedTechnique, setExpandedTechnique] = useState<string | null>(null);
  const [copiedPayloadId, setCopiedPayloadId] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((prev) => (prev === msg ? null : prev));
    }, 3000);
  };

  // Load catalog and available sessions on mount
  useEffect(() => {
    const fetchInitData = async () => {
      try {
        const [catResp, sessResp] = await Promise.all([
          fetch('/api/v1/purple_team/catalog'),
          fetch('/api/v1/purple_team/sessions'),
        ]);

        if (catResp.ok) {
          const catData: AtomicTestCase[] = await catResp.json();
          setCatalog(catData);
        }

        if (sessResp.ok) {
          const sessData: TargetSessionOption[] = await sessResp.json();
          setAvailableSessions(sessData);

          // If current session is active, select it
          if (session.id && session.id !== 'standby') {
            setSelectedSessionId(session.id);
          } else if (sessData.length > 0) {
            setSelectedSessionId(sessData[0].session_id);
          }
        }
      } catch (err) {
        console.error('Failed to load purple team catalog or sessions:', err);
      }
    };
    fetchInitData();
  }, [session.id]);

  // Run benchmark against selected session
  const handleRunBenchmark = async (targetId?: string) => {
    setLoading(true);
    setError(null);
    const sid = targetId || selectedSessionId || 'reference_apt29';
    try {
      const resp = await fetch('/api/v1/purple_team/benchmark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: sid }),
      });
      if (!resp.ok) {
        throw new Error('Benchmark execution failed');
      }
      const data: PurpleTeamReport = await resp.json();
      setReport(data);
      showToast(`Evaluated ${data.total_techniques} techniques across session (${data.coverage_percentage.toFixed(1)}% coverage)`);
    } catch (err: any) {
      setError(err.message || 'Benchmark error');
    } finally {
      setLoading(false);
    }
  };

  // Run benchmark on initial mount
  useEffect(() => {
    if (catalog.length > 0 && !report) {
      handleRunBenchmark();
    }
  }, [catalog.length]);

  const handleCopyCommand = (cmd: string, id: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedPayloadId(id);
    showToast('Atomic Red Team payload copied to clipboard');
    setTimeout(() => setCopiedPayloadId(null), 2000);
  };

  const handleExportAssessmentJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `purple_team_benchmark_${report.session_id}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported benchmark assessment to JSON');
  };

  // Aggregate tactics list with counts
  const availableTactics = useMemo(() => {
    return Array.from(new Set(catalog.map((t) => t.tactic))).sort();
  }, [catalog]);

  // Technique items with merged report data
  const items = useMemo(() => {
    const rawList = report?.results && report.results.length > 0
      ? report.results
      : catalog.map((c) => ({
          technique_id: c.technique_id,
          technique_name: c.technique_name,
          tactic: c.tactic,
          executed: false,
          detected: false,
          matching_events: [],
          detection_coverage_score: 0,
          notes: 'Awaiting benchmark run',
        }));

    return rawList.filter((item) => {
      if (tacticFilter !== 'all' && item.tactic !== tacticFilter) return false;
      if (statusFilter === 'detected' && !item.detected) return false;
      if (statusFilter === 'missed' && item.detected) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          item.technique_id.toLowerCase().includes(q) ||
          item.technique_name.toLowerCase().includes(q) ||
          item.tactic.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report, catalog, tacticFilter, statusFilter, searchQuery]);

  const coveragePct = report?.coverage_percentage ?? 0;
  const rating = report?.summary?.rating || (report ? (coveragePct >= 70 ? 'GOOD' : 'DEFENSIVE GAPS') : 'READY');

  return (
    <div className="flex-1 flex flex-col h-full overflow-hidden bg-[#030712] text-slate-100 select-none font-sans">
      {/* Top Header Bar */}
      <header className="min-h-14 py-2 bg-slate-950/80 border-b border-cyan-500/20 px-5 flex flex-wrap items-center justify-between gap-3 flex-shrink-0 z-20 backdrop-blur-md">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-orange-950/60 border border-orange-500/30 flex items-center justify-center text-orange-400 shadow-sm shadow-orange-950/40 shrink-0">
            <Crosshair className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 min-w-0">
              <h1 className="text-xs sm:text-sm font-bold text-white tracking-wider whitespace-nowrap">
                ATT&amp;CK PURPLE-TEAM ADVERSARIAL BENCHMARK
              </h1>
              <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full bg-orange-500/10 text-orange-400 border border-orange-500/30 font-semibold whitespace-nowrap shrink-0">
                Atomic Red Team
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-mono flex items-center gap-2 mt-0.5 whitespace-nowrap">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse inline-block shrink-0"></span>
              <span>11 MITRE ATT&amp;CK Techniques</span>
              <span className="text-slate-600">|</span>
              <span className="text-slate-500">Continuous Adversarial Validation Engine</span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono min-w-0">
          {/* Target Session Picker */}
          <div className="flex items-center gap-1.5 bg-slate-900 px-2.5 py-1 rounded-xl border border-slate-800 shrink-0">
            <Target className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="text-slate-400 text-[11px] shrink-0">Target:</span>
            <select
              id="select-purple-target-session"
              value={selectedSessionId}
              onChange={(e) => {
                const sid = e.target.value;
                setSelectedSessionId(sid);
                handleRunBenchmark(sid);
              }}
              className="bg-transparent text-cyan-300 text-xs font-mono outline-none cursor-pointer max-w-[180px] truncate"
            >
              {availableSessions.map((s) => (
                <option key={s.session_id} value={s.session_id} className="bg-slate-950 text-white">
                  {s.sample_name} ({s.source})
                </option>
              ))}
            </select>
          </div>

          {report && (
            <button
              type="button"
              id="btn-export-purple-report"
              onClick={handleExportAssessmentJson}
              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white font-mono text-xs flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap shrink-0"
              title="Export assessment to JSON"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </button>
          )}

          <button
            type="button"
            id="btn-run-purple-benchmark"
            onClick={() => handleRunBenchmark()}
            disabled={loading}
            className="flex items-center gap-2 px-3.5 py-1.5 text-xs font-bold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/50 rounded-lg cursor-pointer transition-all shadow-md shadow-cyan-950/40 disabled:opacity-50 active:scale-95 whitespace-nowrap shrink-0"
          >
            {loading ? (
              <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
            ) : (
              <Play className="w-4 h-4 fill-current text-cyan-400" />
            )}
            <span>Run Benchmark Suite ⚡</span>
          </button>
        </div>
      </header>

      {/* Coverage Scorecard Strip */}
      <div className="p-4 bg-slate-950/40 border-b border-slate-800/80 grid grid-cols-2 md:grid-cols-4 gap-3 shrink-0">
        {/* Card 1: Detection Coverage */}
        <div className="p-3.5 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col justify-between shadow-lg relative overflow-hidden group hover:border-cyan-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-mono text-slate-400 uppercase font-bold tracking-wider">
              Detection Coverage
            </span>
            <div className="p-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <BarChart3 className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span id="metric-purple-coverage" className="text-2xl font-bold font-mono text-cyan-400">
              {coveragePct.toFixed(1)}%
            </span>
            <span className="text-xs text-slate-500 font-mono">MITRE ATT&CK</span>
          </div>
          {/* Progress bar */}
          <div className="w-full bg-slate-900 h-1.5 rounded-full mt-2 overflow-hidden border border-slate-800">
            <div
              className="bg-cyan-400 h-full rounded-full transition-all duration-500 shadow-sm shadow-cyan-400/50"
              style={{ width: `${Math.min(100, Math.max(0, coveragePct))}%` }}
            />
          </div>
        </div>

        {/* Card 2: Techniques Detected */}
        <div className="p-3.5 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col justify-between shadow-lg relative overflow-hidden group hover:border-emerald-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-mono text-slate-400 uppercase font-bold tracking-wider">
              Techniques Detected
            </span>
            <div className="p-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
              <CheckCircle2 className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span id="metric-purple-detected" className="text-2xl font-bold font-mono text-emerald-400">
              {report?.detected_techniques ?? 0}
            </span>
            <span className="text-xs text-slate-500 font-mono">/ {catalog.length} Tested</span>
          </div>
          <div className="text-[10.5px] text-emerald-400/80 font-mono mt-1">
            Telemetry validated via behavioral probes
          </div>
        </div>

        {/* Card 3: Defensive Gaps */}
        <div className="p-3.5 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col justify-between shadow-lg relative overflow-hidden group hover:border-amber-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-mono text-slate-400 uppercase font-bold tracking-wider">
              Defensive Gaps
            </span>
            <div className="p-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span id="metric-purple-gaps" className="text-2xl font-bold font-mono text-amber-400">
              {report ? report.total_techniques - report.detected_techniques : catalog.length}
            </span>
            <span className="text-xs text-slate-500 font-mono">Unobserved</span>
          </div>
          <div className="text-[10.5px] text-amber-400/80 font-mono mt-1">
            Detection rules or sensors recommended
          </div>
        </div>

        {/* Card 4: Benchmark Rating */}
        <div className="p-3.5 bg-slate-950/70 border border-slate-800/80 rounded-2xl flex flex-col justify-between shadow-lg relative overflow-hidden group hover:border-slate-700 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-mono text-slate-400 uppercase font-bold tracking-wider">
              Benchmark Rating
            </span>
            <div className="p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-400">
              <Layers className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-2">
            <span
              id="metric-purple-rating"
              className={`px-2.5 py-1 rounded-full text-xs font-bold font-mono border inline-block ${
                rating === 'EXCELLENT'
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                  : rating === 'GOOD'
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                  : 'bg-amber-500/20 text-amber-300 border-amber-500/40'
              }`}
            >
              {rating}
            </span>
          </div>
          <div className="text-[10.5px] text-slate-500 font-mono mt-1">
            Continuous adversarial baseline
          </div>
        </div>
      </div>

      {/* MITRE ATT&CK Tactics Bar */}
      <div className="px-4 py-2 bg-slate-950/60 border-b border-slate-800/80 flex items-center gap-1.5 overflow-x-auto text-xs shrink-0">
        <span className="text-[10px] font-mono text-slate-500 uppercase font-bold mr-1 shrink-0">
          Tactics:
        </span>
        <button
          type="button"
          onClick={() => setTacticFilter('all')}
          className={`px-2.5 py-1 rounded-lg text-xs font-mono cursor-pointer transition-colors shrink-0 ${
            tacticFilter === 'all'
              ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
              : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          All ({availableTactics.length})
        </button>
        {availableTactics.map((tac) => (
          <button
            key={tac}
            type="button"
            onClick={() => setTacticFilter(tac)}
            className={`px-2.5 py-1 rounded-lg text-xs font-mono cursor-pointer transition-colors shrink-0 ${
              tacticFilter === tac
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            {tac}
          </button>
        ))}
      </div>

      {/* Filter and Search Bar */}
      <div className="p-3 bg-slate-950/90 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3 shrink-0 text-xs font-mono">
        <div className="flex items-center gap-2">
          {/* Status buttons */}
          <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded-xl border border-slate-800">
            <button
              type="button"
              id="filter-status-all"
              onClick={() => setStatusFilter('all')}
              className={`px-3 py-1 rounded-lg cursor-pointer transition-all ${
                statusFilter === 'all'
                  ? 'bg-cyan-600 text-white font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All Techniques ({catalog.length})
            </button>
            <button
              type="button"
              id="filter-status-detected"
              onClick={() => setStatusFilter('detected')}
              className={`px-3 py-1 rounded-lg cursor-pointer transition-all ${
                statusFilter === 'detected'
                  ? 'bg-emerald-600 text-white font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Detected ({report?.detected_techniques ?? 0})
            </button>
            <button
              type="button"
              id="filter-status-missed"
              onClick={() => setStatusFilter('missed')}
              className={`px-3 py-1 rounded-lg cursor-pointer transition-all ${
                statusFilter === 'missed'
                  ? 'bg-amber-600 text-white font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Defensive Gaps ({report ? report.total_techniques - report.detected_techniques : catalog.length})
            </button>
          </div>
        </div>

        {/* Search input */}
        <div className="relative min-w-[260px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            id="input-purple-search"
            placeholder="Search by ID, name, or tactic..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1.5 text-xs text-white font-mono focus:border-cyan-500/50 outline-none placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Main Technique List */}
      <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-2.5">
        {items.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-xs font-mono">
            No techniques match the selected filters.
          </div>
        ) : (
          items.map((item) => {
            const catalogItem = catalog.find((c) => c.technique_id === item.technique_id);
            const isExpanded = expandedTechnique === item.technique_id;

            return (
              <div
                key={item.technique_id}
                className="shrink-0 bg-slate-950/70 border border-slate-800/80 rounded-2xl overflow-hidden shadow-md transition-all hover:border-slate-700"
              >
                {/* Technique Card Header */}
                <div
                  onClick={() => setExpandedTechnique(isExpanded ? null : item.technique_id)}
                  className="p-3.5 bg-slate-950/90 hover:bg-slate-900/60 flex flex-wrap items-center justify-between gap-3 text-xs cursor-pointer select-none transition-colors"
                >
                  <div className="flex items-center gap-3">
                    <button type="button" className="text-slate-400 p-0.5">
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-cyan-400" />
                      ) : (
                        <ChevronRight className="w-4 h-4" />
                      )}
                    </button>
                    <span className="font-mono font-bold text-cyan-400 text-xs">{item.technique_id}</span>
                    <span className="font-bold text-white text-xs">{item.technique_name}</span>
                    <span className="px-2 py-0.5 rounded-full bg-slate-900 text-slate-300 font-mono text-[10px] border border-slate-800">
                      {item.tactic}
                    </span>
                  </div>

                  <div className="flex items-center gap-2.5">
                    {/* Status badge */}
                    {item.detected ? (
                      <span className="flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10.5px] font-mono font-bold">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                        DETECTED ({item.detection_coverage_score}%)
                      </span>
                    ) : (
                      <span className="flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10.5px] font-mono font-bold">
                        <XCircle className="w-3.5 h-3.5 text-amber-400" />
                        DEFENSIVE GAP
                      </span>
                    )}
                  </div>
                </div>

                {/* Expanded Details */}
                {isExpanded && (
                  <div className="p-4 bg-slate-950/40 border-t border-slate-800/80 flex flex-col gap-3 text-xs animate-in fade-in duration-150">
                    <div className="text-slate-300 leading-relaxed font-sans text-xs">
                      {catalogItem?.description || item.notes}
                    </div>

                    {/* Matched Indicators */}
                    {item.matching_events && item.matching_events.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-mono text-slate-400 uppercase font-bold mr-1">
                          Detected Signals:
                        </span>
                        {item.matching_events.map((sig, sIdx) => (
                          <span
                            key={sIdx}
                            className="px-2 py-0.5 rounded-full bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 font-mono text-[10.5px]"
                          >
                            ✓ {sig}
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Commands Payload Box */}
                    {catalogItem?.commands && catalogItem.commands.length > 0 && (
                      <div className="flex flex-col gap-1.5">
                        <div className="text-[10px] font-mono text-slate-400 flex items-center justify-between">
                          <span className="flex items-center gap-1 text-cyan-400 font-bold uppercase">
                            <Terminal className="w-3.5 h-3.5" />
                            Atomic Red Team Adversarial Payload:
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopyCommand(catalogItem.commands.join('\n'), item.technique_id)}
                            className="flex items-center gap-1 text-[10.5px] text-slate-400 hover:text-white px-2 py-0.5 rounded bg-slate-900 border border-slate-800 cursor-pointer"
                          >
                            {copiedPayloadId === item.technique_id ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                <span className="text-emerald-400">Copied!</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3" />
                                <span>Copy Payload</span>
                              </>
                            )}
                          </button>
                        </div>
                        <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 font-mono text-[11px] text-cyan-300 overflow-x-auto select-all leading-relaxed shadow-inner">
                          {catalogItem.commands.join('\n')}
                        </div>
                      </div>
                    )}

                    {/* Expected Telemetry Tokens & Quick Pivots */}
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/60 font-mono text-[11px]">
                      {catalogItem?.expected_telemetry && (
                        <div className="text-slate-400">
                          <span className="text-slate-500">Expected Telemetry Tokens:</span>{' '}
                          <span className="text-cyan-300">{catalogItem.expected_telemetry.join(', ')}</span>
                        </div>
                      )}

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => navigate(`/intel?q=${encodeURIComponent(item.technique_id)}`)}
                          className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-800 text-[10.5px] flex items-center gap-1 cursor-pointer transition-colors"
                        >
                          <Search className="w-3 h-3" />
                          <span>Search Intel</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => navigate('/report')}
                          className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white border border-slate-800 text-[10.5px] flex items-center gap-1 cursor-pointer transition-colors"
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>View Report</span>
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Global Toast */}
      {toastMessage && (
        <div
          id="purple-toast"
          className="fixed bottom-5 right-5 px-4 py-2 bg-slate-950 border border-cyan-500/40 text-cyan-300 rounded-xl shadow-2xl font-mono text-xs z-50 flex items-center gap-2 animate-in slide-in-from-bottom-2 duration-200"
        >
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
};

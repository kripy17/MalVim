import React, { useState, useEffect } from 'react';
import {
  Flame,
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

export const PurpleTeamView: React.FC = () => {
  const { session } = useTelemetryContext();
  const [catalog, setCatalog] = useState<AtomicTestCase[]>([]);
  const [report, setReport] = useState<PurpleTeamReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [tacticFilter, setTacticFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'detected' | 'missed'>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedTechnique, setExpandedTechnique] = useState<string | null>(null);

  // Load catalog on mount
  useEffect(() => {
    const fetchCatalog = async () => {
      try {
        const resp = await fetch('/api/v1/purple_team/catalog');
        if (resp.ok) {
          const data: AtomicTestCase[] = await resp.json();
          setCatalog(data);
        }
      } catch (err) {
        console.error('Failed to load atomic catalog:', err);
      }
    };
    fetchCatalog();
  }, []);

  // Run benchmark against current session
  const handleRunBenchmark = async () => {
    setLoading(true);
    setError(null);
    try {
      const activeSessionId = session.id && session.id !== 'standby' ? session.id : 'current_session';
      const resp = await fetch('/api/v1/purple_team/benchmark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: activeSessionId }),
      });
      if (!resp.ok) {
        throw new Error('Benchmark execution failed');
      }
      const data: PurpleTeamReport = await resp.json();
      setReport(data);
    } catch (err: any) {
      setError(err.message || 'Benchmark error');
    } finally {
      setLoading(false);
    }
  };

  // Initial benchmark run when session is available
  useEffect(() => {
    if (session.id && session.id !== 'standby' && !report) {
      handleRunBenchmark();
    }
  }, [session.id]);

  // Aggregate tactics list
  const availableTactics = Array.from(
    new Set(catalog.map((t) => t.tactic))
  ).sort();

  // Filtered technique results or catalog items
  const items = (report?.results || catalog.map((c) => ({
    technique_id: c.technique_id,
    technique_name: c.technique_name,
    tactic: c.tactic,
    executed: false,
    detected: false,
    matching_events: [],
    detection_coverage_score: 0,
    notes: 'Awaiting benchmark run',
  }))).filter((item) => {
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

  const coveragePct = report?.coverage_percentage ?? 0;
  const rating = report?.summary?.rating || (report ? 'PENDING' : 'READY');

  return (
    <div className="flex-1 flex flex-col h-full overflow-hidden bg-[#080C14] text-slate-200 select-none font-sans">
      {/* Top Header */}
      <div className="p-4 bg-[#0a1424] border-b border-[#143554] flex flex-wrap items-center justify-between gap-4 shrink-0">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-orange-500/15 border border-orange-500/30 text-orange-400">
            <Crosshair className="w-5 h-5" />
          </div>
          <div>
            <div className="text-sm font-bold text-white tracking-wide flex items-center gap-2">
              ATT&CK PURPLE-TEAM ADVERSARIAL BENCHMARK
              <span className="text-[10px] px-2 py-0.2 rounded bg-orange-500/20 text-orange-300 border border-orange-500/30 font-mono">
                Atomic Red Team
              </span>
            </div>
            <div className="text-xs text-slate-400">
              Measure OpenWare detection engineering coverage across 11 standard MITRE ATT&CK adversarial techniques.
            </div>
          </div>
        </div>

        {/* Action Button */}
        <button
          onClick={handleRunBenchmark}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-1.5 text-xs font-bold bg-[#00d2ff] hover:bg-[#3bc8f4] active:bg-[#0096b7] text-[#03131D] rounded cursor-pointer transition-all shadow-[0_2px_10px_rgba(0,180,216,0.35)] disabled:opacity-50"
        >
          {loading ? (
            <RefreshCw className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4 fill-current" />
          )}
          <span>Run Benchmark Suite ⚡</span>
        </button>
      </div>

      {/* Coverage Scorecard Strip */}
      <div className="p-4 bg-[#060c16] border-b border-[#143554] grid grid-cols-2 md:grid-cols-4 gap-3 shrink-0">
        <div className="p-3 bg-[#0a1829] border border-[#143554] rounded-lg flex items-center justify-between">
          <div>
            <div className="text-[10px] font-mono text-slate-400">DETECTION COVERAGE</div>
            <div className="text-2xl font-bold font-mono text-cyan-400 mt-0.5">
              {coveragePct.toFixed(1)}%
            </div>
          </div>
          <div className="p-2 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
            <BarChart3 className="w-5 h-5" />
          </div>
        </div>

        <div className="p-3 bg-[#0a1829] border border-[#143554] rounded-lg flex items-center justify-between">
          <div>
            <div className="text-[10px] font-mono text-slate-400">TECHNIQUES DETECTED</div>
            <div className="text-2xl font-bold font-mono text-emerald-400 mt-0.5">
              {report?.detected_techniques ?? 0}{' '}
              <span className="text-xs text-slate-500">/ {catalog.length}</span>
            </div>
          </div>
          <div className="p-2 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
            <CheckCircle2 className="w-5 h-5" />
          </div>
        </div>

        <div className="p-3 bg-[#0a1829] border border-[#143554] rounded-lg flex items-center justify-between">
          <div>
            <div className="text-[10px] font-mono text-slate-400">DEFENSIVE GAPS</div>
            <div className="text-2xl font-bold font-mono text-amber-400 mt-0.5">
              {report ? report.total_techniques - report.detected_techniques : catalog.length}
            </div>
          </div>
          <div className="p-2 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-400">
            <ShieldAlert className="w-5 h-5" />
          </div>
        </div>

        <div className="p-3 bg-[#0a1829] border border-[#143554] rounded-lg flex items-center justify-between">
          <div>
            <div className="text-[10px] font-mono text-slate-400">BENCHMARK RATING</div>
            <div className="text-lg font-bold font-mono mt-1 text-white">
              <span
                className={`px-2 py-0.5 rounded text-xs border ${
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
          </div>
          <div className="p-2 rounded-full bg-slate-800 border border-slate-700 text-slate-400">
            <Layers className="w-5 h-5" />
          </div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="p-3 bg-[#050A12] border-b border-[#143554] flex flex-wrap items-center justify-between gap-3 shrink-0 text-xs">
        <div className="flex items-center gap-2">
          {/* Tactic dropdown */}
          <div className="flex items-center gap-1.5 font-mono text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Tactic:</span>
            <select
              value={tacticFilter}
              onChange={(e) => setTacticFilter(e.target.value)}
              className="bg-[#08121f] border border-[#143554] text-cyan-400 rounded px-2 py-1 outline-none"
            >
              <option value="all">All Tactics ({availableTactics.length})</option>
              {availableTactics.map((tac) => (
                <option key={tac} value={tac}>{tac}</option>
              ))}
            </select>
          </div>

          {/* Status buttons */}
          <div className="flex items-center gap-1 bg-[#08121f] p-0.5 rounded border border-[#143554]">
            <button
              onClick={() => setStatusFilter('all')}
              className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                statusFilter === 'all' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-slate-400'
              }`}
            >
              All
            </button>
            <button
              onClick={() => setStatusFilter('detected')}
              className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                statusFilter === 'detected' ? 'bg-emerald-500/20 text-emerald-300 font-bold' : 'text-slate-400'
              }`}
            >
              Detected
            </button>
            <button
              onClick={() => setStatusFilter('missed')}
              className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                statusFilter === 'missed' ? 'bg-amber-500/20 text-amber-300 font-bold' : 'text-slate-400'
              }`}
            >
              Gaps
            </button>
          </div>
        </div>

        {/* Search input */}
        <div className="flex items-center gap-2 bg-[#08121f] border border-[#143554] rounded px-2.5 py-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400" />
          <input
            type="text"
            placeholder="Search by ID, name, or tactic..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="bg-transparent text-white text-xs outline-none w-full font-mono placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Main Technique List */}
      <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-2.5">
        {items.length === 0 ? (
          <div className="p-8 text-center text-slate-500 text-xs">
            No techniques match the selected filters.
          </div>
        ) : (
          items.map((item) => {
            const catalogItem = catalog.find((c) => c.technique_id === item.technique_id);
            const isExpanded = expandedTechnique === item.technique_id;

            return (
              <div
                key={item.technique_id}
                className="bg-[#060c16] border border-[#143554] rounded-lg overflow-hidden transition-all"
              >
                {/* Technique Card Header */}
                <div
                  onClick={() => setExpandedTechnique(isExpanded ? null : item.technique_id)}
                  className="p-3 bg-[#0a1424] hover:bg-[#0c1a2e] flex flex-wrap items-center justify-between gap-3 text-xs cursor-pointer select-none transition-colors"
                >
                  <div className="flex items-center gap-3">
                    <button className="text-slate-400 p-0.5">
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4" />
                      ) : (
                        <ChevronRight className="w-4 h-4" />
                      )}
                    </button>
                    <span className="font-mono font-bold text-cyan-400">{item.technique_id}</span>
                    <span className="font-bold text-white">{item.technique_name}</span>
                    <span className="px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 font-mono text-[10px] border border-slate-700">
                      {item.tactic}
                    </span>
                  </div>

                  <div className="flex items-center gap-3">
                    {/* Status badge */}
                    {item.detected ? (
                      <span className="flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10.5px] font-mono font-bold">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        DETECTED ({item.detection_coverage_score}%)
                      </span>
                    ) : (
                      <span className="flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10.5px] font-mono font-bold">
                        <XCircle className="w-3.5 h-3.5" />
                        DEFENSIVE GAP
                      </span>
                    )}
                  </div>
                </div>

                {/* Expanded Details */}
                {isExpanded && (
                  <div className="p-3.5 bg-[#03070e] border-t border-[#143554]/60 flex flex-col gap-3 text-xs">
                    <div className="text-slate-300 leading-relaxed font-sans">
                      {catalogItem?.description || item.notes}
                    </div>

                    {/* Matched Indicators */}
                    {item.matching_events && item.matching_events.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-mono text-slate-500 mr-1">DETECTED SIGNALS:</span>
                        {item.matching_events.map((sig, sIdx) => (
                          <span
                            key={sIdx}
                            className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 font-mono text-[10.5px]"
                          >
                            ✓ {sig}
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Commands */}
                    {catalogItem?.commands && catalogItem.commands.length > 0 && (
                      <div className="flex flex-col gap-1">
                        <div className="text-[10px] font-mono text-slate-400 flex items-center gap-1">
                          <Terminal className="w-3 h-3 text-cyan-400" />
                          <span>ATOMIC RED TEAM PAYLOAD:</span>
                        </div>
                        <div className="p-2 bg-[#010408] rounded border border-[#143554] font-mono text-[11px] text-cyan-300 overflow-x-auto select-all">
                          {catalogItem.commands.join('\n')}
                        </div>
                      </div>
                    )}

                    {/* Expected Telemetry Tokens */}
                    {catalogItem?.expected_telemetry && (
                      <div className="text-[10px] font-mono text-slate-400">
                        <span className="text-slate-500">Expected Telemetry Tokens:</span>{' '}
                        {catalogItem.expected_telemetry.join(', ')}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};

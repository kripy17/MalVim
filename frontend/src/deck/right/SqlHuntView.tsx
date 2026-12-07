import React, { useState, useEffect, useCallback } from 'react';
import {
  Database,
  Play,
  Download,
  Clock,
  Table as TableIcon,
  HelpCircle,
  FileSpreadsheet,
  AlertCircle,
  ChevronRight,
  ChevronDown,
  RefreshCw,
} from 'lucide-react';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

interface SqlPreset {
  id: string;
  name: string;
  description: string;
  sql: string;
}

interface QueryResult {
  columns: string[];
  rows: Record<string, any>[];
  row_count: number;
  execution_ms: number;
  error?: string;
}

interface SqlHuntViewProps {
  sessionId?: string;
  selectedPid?: number | null;
}

const DEFAULT_SQL = 'SELECT process_name, count(*) as count FROM events GROUP BY process_name ORDER BY count DESC LIMIT 20;';

export const SqlHuntView: React.FC<SqlHuntViewProps> = ({ sessionId, selectedPid }) => {
  const [query, setQuery] = useState<string>(DEFAULT_SQL);
  const [presets, setPresets] = useState<SqlPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>('top_processes');
  const [loading, setLoading] = useState<boolean>(false);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showSchema, setShowSchema] = useState<boolean>(false);
  const [sortCol, setSortCol] = useState<string | null>(null);
  const [sortAsc, setSortAsc] = useState<boolean>(true);

  // Fetch presets on mount or sessionId change
  useEffect(() => {
    if (!sessionId) return;
    const fetchPresets = async () => {
      try {
        const resp = await fetch(`/api/v1/sessions/${sessionId}/sql/presets`);
        if (resp.ok) {
          const data = await resp.json();
          if (data.presets && Array.isArray(data.presets)) {
            setPresets(data.presets);
          }
        }
      } catch (err) {
        console.error('Failed to load SQL presets:', err);
      }
    };
    fetchPresets();
  }, [sessionId]);

  const runQuery = useCallback(async (sqlToRun?: string) => {
    const activeSql = sqlToRun || query;
    if (!sessionId || !activeSql.trim()) return;

    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/sql`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: activeSql.trim(), timeout_ms: 2000 }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setError(data.detail || data.error || 'SQL query execution failed');
        setResult(null);
      } else {
        setResult(data);
      }
    } catch (err: any) {
      setError(err.message || 'Network error executing SQL');
      setResult(null);
    } finally {
      setLoading(false);
    }
  }, [sessionId, query]);

  // Run query on mount or when selectedPid changes
  useEffect(() => {
    if (sessionId) {
      if (selectedPid) {
        const pidSql = `SELECT timestamp, category, action, process_name, target FROM events WHERE pid = ${selectedPid} ORDER BY timestamp ASC LIMIT 50;`;
        setQuery(pidSql);
        runQuery(pidSql);
      } else {
        runQuery(DEFAULT_SQL);
      }
    }
  }, [sessionId, selectedPid]);

  const handlePresetChange = (presetId: string) => {
    setSelectedPresetId(presetId);
    const p = presets.find((item) => item.id === presetId);
    if (p) {
      setQuery(p.sql);
      runQuery(p.sql);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      runQuery();
    }
  };

  const downloadCsv = () => {
    if (!result || !result.rows.length) return;
    const cols = result.columns;
    const csvLines = [cols.join(',')];
    for (const r of result.rows) {
      const line = cols.map((c) => {
        const val = r[c] === null || r[c] === undefined ? '' : String(r[c]);
        return `"${val.replace(/"/g, '""')}"`;
      }).join(',');
      csvLines.push(line);
    }
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `hunt_${sessionId || 'export'}_${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const sortedRows = React.useMemo(() => {
    if (!result || !result.rows) return [];
    if (!sortCol) return result.rows;
    return [...result.rows].sort((a, b) => {
      const valA = a[sortCol];
      const valB = b[sortCol];
      if (valA === valB) return 0;
      if (valA === null || valA === undefined) return 1;
      if (valB === null || valB === undefined) return -1;
      if (typeof valA === 'number' && typeof valB === 'number') {
        return sortAsc ? valA - valB : valB - valA;
      }
      return sortAsc
        ? String(valA).localeCompare(String(valB))
        : String(valB).localeCompare(String(valA));
    });
  }, [result, sortCol, sortAsc]);

  const handleHeaderClick = (col: string) => {
    if (sortCol === col) {
      setSortAsc(!sortAsc);
    } else {
      setSortCol(col);
      setSortAsc(true);
    }
  };

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-200 overflow-hidden select-text">
      {/* Top Controls Bar */}
      <div className="p-2.5 bg-[#0D1526] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-cyan-400 font-semibold uppercase tracking-wider">
            <Database className="w-3.5 h-3.5 text-cyan-400" />
            <span>DuckDB Columnar Hunt</span>
          </div>

          {selectedPid !== undefined && selectedPid !== null && (
            <button
              type="button"
              onClick={() => {
                const pidSql = `SELECT timestamp, category, action, process_name, target FROM events WHERE pid = ${selectedPid} ORDER BY timestamp ASC LIMIT 50;`;
                setQuery(pidSql);
                runQuery(pidSql);
              }}
              className="px-2 py-0.5 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-600/60 text-emerald-300 font-mono text-[10.5px] flex items-center gap-1 cursor-pointer transition-colors shadow-sm"
              title="Filter SQL query to events matching active PID"
            >
              <span>🔍 PID: {selectedPid}</span>
            </button>
          )}

          <div className="h-3.5 w-px bg-slate-700 mx-1 hidden sm:block" />

          {/* Preset Selector */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Preset:</span>
            <select
              value={selectedPresetId}
              onChange={(e) => handlePresetChange(e.target.value)}
              className="bg-[#080C14] border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
              <option value="custom">Custom Query...</option>
            </select>
          </div>

          {selectedPid !== undefined && selectedPid !== null && (
            <button
              type="button"
              onClick={() => {
                setQuery(`SELECT * FROM events WHERE pid = ${selectedPid} ORDER BY timestamp ASC LIMIT 50;`);
                setSelectedPresetId('custom');
              }}
              className="px-2 py-0.5 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-600/60 text-emerald-300 text-xs flex items-center gap-1 transition-colors"
              title={`Filter DuckDB query for PID ${selectedPid}`}
            >
              <span>Filter by PID {selectedPid}</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {/* Parquet Download Links */}
          {sessionId && (
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => void downloadAuthenticatedUrl(`/api/v1/sessions/${sessionId}/parquet/events`, `${sessionId}_events.parquet`)}
                title="Download events.parquet"
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center gap-1 text-[11px] transition-colors cursor-pointer"
              >
                <Download className="w-3 h-3 text-cyan-400" />
                <span>events.parquet</span>
              </button>
              <button
                type="button"
                onClick={() => void downloadAuthenticatedUrl(`/api/v1/sessions/${sessionId}/parquet/network_sinks`, `${sessionId}_network_sinks.parquet`)}
                title="Download network.parquet"
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center gap-1 text-[11px] transition-colors cursor-pointer"
              >
                <Download className="w-3 h-3 text-cyan-400" />
                <span>network.parquet</span>
              </button>
            </div>
          )}

          {/* Schema Drawer Button */}
          <button
            onClick={() => setShowSchema(!showSchema)}
            className={`px-2 py-1 rounded border flex items-center gap-1 text-[11px] transition-colors ${
              showSchema
                ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <TableIcon className="w-3 h-3" />
            <span>Schema</span>
            {showSchema ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
          </button>
        </div>
      </div>

      {/* Collapsible Schema Drawer */}
      {showSchema && (
        <div className="bg-[#0A101D] border-b border-slate-800 p-3 text-xs grid grid-cols-1 md:grid-cols-2 gap-4 shrink-0 max-h-48 overflow-y-auto">
          <div className="bg-[#080C14] p-2 rounded border border-slate-800">
            <div className="font-semibold text-cyan-400 mb-1 flex items-center gap-1.5">
              <TableIcon className="w-3.5 h-3.5" />
              <span>events (14 columns)</span>
            </div>
            <div className="text-[11px] text-slate-400 font-mono leading-relaxed">
              event_id (str), session_id (str), timestamp_ns (i64), event_type (str), category (str), pid (i32), ppid (i32), process_name (str), cmdline (str), path (str), target_path (str), ret (i64), severity (str), threat_tags (str)
            </div>
          </div>

          <div className="bg-[#080C14] p-2 rounded border border-slate-800">
            <div className="font-semibold text-cyan-400 mb-1 flex items-center gap-1.5">
              <TableIcon className="w-3.5 h-3.5" />
              <span>network_sinks (17 columns)</span>
            </div>
            <div className="text-[11px] text-slate-400 font-mono leading-relaxed">
              sink_id (str), session_id (str), timestamp_ns (i64), protocol (str), src_ip (str), src_port (i32), dst_ip (str), dst_port (i32), domain (str), http_method (str), http_url (str), status_code (i32), bytes_sent (i64), bytes_recv (i64), ja3 (str), threat_score (i32), ioc_type (str)
            </div>
          </div>
        </div>
      )}

      {/* SQL Editor Area */}
      <div className="p-2.5 bg-[#070B12] border-b border-slate-800 flex flex-col gap-2 shrink-0">
        <div className="relative">
          <textarea
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedPresetId('custom');
            }}
            onKeyDown={handleKeyDown}
            placeholder="SELECT * FROM events LIMIT 50;"
            rows={3}
            className="w-full bg-[#080C14] border border-slate-700 rounded-md p-2 font-mono text-xs text-cyan-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 resize-y"
          />
        </div>

        <div className="flex items-center justify-between text-xs">
          <div className="text-slate-500 text-[11px] flex items-center gap-1">
            <HelpCircle className="w-3 h-3" />
            <span>Read-only sandbox SQL (SELECT, WITH, EXPLAIN). Press <kbd className="px-1 py-0.5 bg-slate-800 border border-slate-700 rounded text-[10px] text-slate-300">Ctrl+Enter</kbd> to run.</span>
          </div>

          <div className="flex items-center gap-2">
            {result && result.rows.length > 0 && (
              <button
                onClick={downloadCsv}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center gap-1.5 text-xs transition-colors"
                title="Export results to CSV"
              >
                <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                <span>Export CSV</span>
              </button>
            )}

            <button
              onClick={() => runQuery()}
              disabled={loading}
              className="px-3.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 text-white font-medium flex items-center gap-1.5 text-xs transition-colors shadow-sm"
            >
              {loading ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5 fill-current" />
              )}
              <span>{loading ? 'Executing...' : 'Run Query'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Query Stats & Status Bar */}
      <div className="px-3 py-1.5 bg-[#0A101D] border-b border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 shrink-0">
        <div className="flex items-center gap-3">
          {result && (
            <>
              <div className="flex items-center gap-1 text-slate-300">
                <span className="font-semibold text-cyan-400">{result.row_count}</span>
                <span>rows returned</span>
              </div>
              <div className="flex items-center gap-1 text-slate-400">
                <Clock className="w-3 h-3 text-emerald-400" />
                <span>{result.execution_ms.toFixed(2)} ms</span>
              </div>
            </>
          )}
          {error && (
            <div className="flex items-center gap-1 text-rose-400">
              <AlertCircle className="w-3.5 h-3.5" />
              <span>Execution Error</span>
            </div>
          )}
        </div>
        <div className="text-slate-500 text-[10px]">
          Engine: DuckDB In-Process Columnar v2.0.0
        </div>
      </div>

      {/* Main Results Table / Output Area */}
      <div className="flex-1 overflow-auto bg-[#080C14]">
        {loading && (
          <div className="flex flex-col items-center justify-center h-48 text-slate-400 gap-2">
            <RefreshCw className="w-6 h-6 animate-spin text-cyan-400" />
            <span className="text-xs">Executing columnar query in DuckDB sandbox...</span>
          </div>
        )}

        {error && !loading && (
          <div className="p-4 m-3 bg-rose-950/40 border border-rose-800 rounded-lg text-rose-200 text-xs flex items-start gap-2.5">
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-rose-300 mb-1">Query Failed</div>
              <div className="font-mono text-rose-200 bg-rose-950/60 p-2 rounded border border-rose-900/60 text-[11px] overflow-x-auto">
                {error}
              </div>
            </div>
          </div>
        )}

        {!loading && !error && result && (
          result.rows.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-500 gap-1.5">
              <TableIcon className="w-7 h-7 text-slate-600" />
              <span className="text-xs font-medium">Query executed successfully (0 rows returned)</span>
            </div>
          ) : (
            <div className="min-w-full inline-block align-middle">
              <table className="min-w-full divide-y divide-slate-800 text-xs">
                <thead className="bg-[#0D1526] sticky top-0 z-10">
                  <tr>
                    {result.columns.map((col) => (
                      <th
                        key={col}
                        onClick={() => handleHeaderClick(col)}
                        className="px-3 py-2 text-left text-[11px] font-semibold text-slate-300 uppercase tracking-wider cursor-pointer hover:bg-slate-800/80 transition-colors whitespace-nowrap"
                      >
                        <div className="flex items-center gap-1">
                          <span>{col}</span>
                          {sortCol === col && (
                            <span className="text-cyan-400">{sortAsc ? '▲' : '▼'}</span>
                          )}
                        </div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {sortedRows.map((row, rowIdx) => (
                    <tr
                      key={rowIdx}
                      className={rowIdx % 2 === 0 ? 'bg-[#080C14] hover:bg-slate-800/30' : 'bg-[#0A101D] hover:bg-slate-800/30'}
                    >
                      {result.columns.map((col) => {
                        const val = row[col];
                        const isNull = val === null || val === undefined;
                        const isNum = typeof val === 'number';
                        return (
                          <td
                            key={col}
                            className={`px-3 py-1.5 text-slate-300 whitespace-nowrap text-xs ${
                              isNum ? 'font-mono text-cyan-300' : ''
                            } ${isNull ? 'text-slate-600 italic' : ''}`}
                          >
                            {isNull ? 'NULL' : String(val)}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}
      </div>
    </div>
  );
};

import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import {
  Search,
  Zap,
  ArrowUpDown,
  Code,
  Copy,
  Check,
} from 'lucide-react';
import { AnalysisEvent, EventCategory } from '../../types/telemetry';

export interface TraceRow {
  id: string;
  relative_sec: number;
  timestamp?: number;
  pid?: number;
  exe?: string;
  category: EventCategory;
  action: string;
  syscall?: string;
  targetStr: string;
  severity: string;
  rawPayload?: any;
}

interface VirtualizedTraceTableProps {
  events?: AnalysisEvent[];
  selectedPid?: number | null;
  onSelectPid?: (pid: number | null) => void;
  onClearPidFilter?: () => void;
}

export const VirtualizedTraceTable: React.FC<VirtualizedTraceTableProps> = ({
  events = [],
  selectedPid,
  onSelectPid,
  onClearPidFilter,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState<number>(0);
  const [containerHeight, setContainerHeight] = useState<number>(500);

  // Filters & State
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [stressScale, setStressScale] = useState<boolean>(false);
  const [selectedRow, setSelectedRow] = useState<TraceRow | null>(null);
  const [sortField, setSortField] = useState<'time' | 'pid' | 'category' | 'severity'>('time');
  const [sortAsc, setSortAsc] = useState<boolean>(true);
  const [copiedPayload, setCopiedPayload] = useState<boolean>(false);

  // Measure container height
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setContainerHeight(entry.contentRect.height);
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Map events to unified TraceRow items
  const allRows: TraceRow[] = useMemo(() => {
    if (!stressScale) {
      if (events.length === 0) {
        return [];
      }

      return events.map((ev, i) => {
        const details = ((ev.target && typeof ev.target === 'object' ? ev.target.details : undefined) ||
          (ev as any).details ||
          {}) as Record<string, any>;
        const syscallName = typeof details.syscall === 'string' ? details.syscall : undefined;
        let tStr = '';
        if (details.old_path && details.new_path) {
          tStr = `${details.old_path} -> ${details.new_path}`;
        } else if (ev.action === 'execve' && ev.actor?.cmdline) {
          tStr = ev.actor.cmdline;
        } else if (typeof ev.target === 'object' && ev.target !== null) {
          tStr =
            ev.target.path ||
            ev.target.domain ||
            ev.target.addr ||
            ev.target.rule ||
            ev.target.description ||
            '';
        } else if (ev.target) {
          tStr = String(ev.target);
        }

        return {
          id: `ev_${ev.seq ?? 0}_${i}`,
          relative_sec: ev.relative_sec ?? 0,
          timestamp: ev.timestamp_ns ? ev.timestamp_ns / 1e9 : undefined,
          pid: ev.actor?.pid,
          exe: ev.actor?.exe || ev.actor?.cmdline || 'unknown',
          category: ev.category,
          action: ev.action || 'event',
          syscall: syscallName,
          targetStr: tStr,
          severity: ev.severity || 'clean',
          rawPayload: ev,
        };
      });
    }

    // 100,000 Row Virtualized Stress Corpus
    const categories: EventCategory[] = ['syscall', 'file', 'network', 'registry', 'process'];
    const actions = ['openat', 'execve', 'connect', 'sendto', 'write', 'RegSetValueEx', 'VirtualAllocEx'];
    const targets = [
      '/etc/shadow',
      '/tmp/.socket_lock',
      '185.220.101.5:8080',
      'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      'powershell -enc JABzAD0ATgBlAHcALQBP...',
      '0x7fff0010 (RWX unbacked)',
    ];

    return Array.from({ length: 100000 }, (_, i) => ({
      id: `ev_stress_${i}`,
      relative_sec: Number((i * 0.005).toFixed(3)),
      timestamp: 1731650000 + i * 0.01,
      pid: 1000 + (i % 12),
      exe: i % 3 === 0 ? 'stealer.exe' : i % 3 === 1 ? 'powershell.exe' : 'svchost.exe',
      category: categories[i % categories.length],
      action: actions[i % actions.length],
      targetStr: targets[i % targets.length],
      severity: i % 7 === 0 ? 'malicious' : i % 3 === 0 ? 'suspicious' : 'clean',
      rawPayload: { event_id: i, buffer_size: 1024, thread_id: 4000 + (i % 8) },
    }));
  }, [events, stressScale]);

  // Filtered & Sorted Rows
  const filteredRows = useMemo(() => {
    let result = allRows;

    if (selectedPid !== null && selectedPid !== undefined) {
      result = result.filter((r) => r.pid === selectedPid);
    }

    if (selectedCategory !== 'all') {
      if (selectedCategory === 'syscall') {
        result = result.filter(
          (r) =>
            r.category === 'syscall' ||
            r.rawPayload?.source === 'strace' ||
            (Array.isArray(r.rawPayload?.tags) && r.rawPayload.tags.includes('syscall:strace'))
        );
      } else {
        result = result.filter((r) => r.category === selectedCategory);
      }
    }

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      result = result.filter(
        (r) =>
          r.action.toLowerCase().includes(q) ||
          (r.syscall && r.syscall.toLowerCase().includes(q)) ||
          r.targetStr.toLowerCase().includes(q) ||
          (r.exe && r.exe.toLowerCase().includes(q)) ||
          (r.pid && String(r.pid).includes(q))
      );
    }

    return [...result].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'time') cmp = a.relative_sec - b.relative_sec;
      else if (sortField === 'pid') cmp = (a.pid || 0) - (b.pid || 0);
      else if (sortField === 'category') cmp = a.category.localeCompare(b.category);
      else if (sortField === 'severity') cmp = a.severity.localeCompare(b.severity);
      return sortAsc ? cmp : -cmp;
    });
  }, [allRows, selectedPid, selectedCategory, searchQuery, sortField, sortAsc]);

  // Virtualization Calculations (Row height: 28px, Overscan buffer: 15 rows)
  const ROW_HEIGHT = 28;
  const OVERSCAN = 15;
  const totalCount = filteredRows.length;
  const totalContentHeight = totalCount * ROW_HEIGHT;

  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIndex = Math.min(totalCount - 1, Math.ceil((scrollTop + containerHeight) / ROW_HEIGHT) + OVERSCAN);
  const visibleRows = filteredRows.slice(startIndex, endIndex + 1);
  const offsetY = startIndex * ROW_HEIGHT;

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  const handleSort = (field: 'time' | 'pid' | 'category' | 'severity') => {
    if (sortField === field) setSortAsc(!sortAsc);
    else {
      setSortField(field);
      setSortAsc(true);
    }
  };

  const copyDetails = (data: any) => {
    navigator.clipboard.writeText(JSON.stringify(data, null, 2));
    setCopiedPayload(true);
    setTimeout(() => setCopiedPayload(false), 2000);
  };

  return (
    <div className="flex flex-col h-full w-full bg-[#050C17] text-slate-200 overflow-hidden select-none font-sans">
      {/* Top Filter and Telemetry Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 p-2 bg-[#081424] border-b border-[#14304e] text-xs font-mono shrink-0">
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 px-2 py-1 rounded bg-[#0a1c30] border border-[#173a5e] text-cyan-400">
            <Zap className="h-3.5 w-3.5" />
            <span className="font-bold">VIRTUALIZED TELEMETRY TRACE</span>
          </div>

          <span className="text-[11px] text-slate-400">
            <strong className="text-cyan-300">{totalCount.toLocaleString()}</strong> rows indexed /{' '}
            <strong className="text-emerald-400">&lt;16ms</strong> windowed
          </span>

          {selectedPid !== null && selectedPid !== undefined && (
            <div className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 text-[10px]">
              <span>PID {selectedPid}</span>
              <button onClick={onClearPidFilter} className="hover:text-white font-bold ml-1">✕</button>
            </div>
          )}
        </div>

        {/* Filter Controls */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-2 top-2 h-3 w-3 text-slate-500" />
            <input
              type="text"
              placeholder="Search syscall/file/IP..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-[#050c17] border border-[#173a5e] rounded px-2 py-1 pl-7 text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-44"
            />
          </div>

          {/* Category Filter Pills */}
          <div className="flex items-center bg-[#050c17] border border-[#173a5e] rounded p-0.5">
            {['all', 'syscall', 'file', 'network', 'registry'].map((cat) => (
              <button
                key={cat}
                data-testid={`trace-cat-${cat}`}
                data-active={selectedCategory === cat ? 'true' : 'false'}
                onClick={() => setSelectedCategory(cat)}
                className={`px-2 py-0.5 rounded text-[10px] uppercase font-bold transition-all ${
                  selectedCategory === cat ? 'bg-cyan-600 text-white shadow' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          {/* 100k Row Stress Benchmark Toggle */}
          <button
            onClick={() => setStressScale(!stressScale)}
            className={`px-2 py-1 rounded text-[10px] font-bold uppercase transition-all ${
              stressScale
                ? 'bg-purple-600/30 text-purple-300 border border-purple-500/50'
                : 'bg-slate-800 text-slate-400 border border-slate-700 hover:text-white'
            }`}
            title="Toggle 100,000 Row Virtualized Table Stress Test"
          >
            {stressScale ? '100k Benchmark Active' : 'Test 100k Rows'}
          </button>
        </div>
      </div>

      {/* Main Table Layout */}
      <div className="flex-1 flex overflow-hidden">
        {/* Table Viewport */}
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Table Header Columns */}
          <div className="grid grid-cols-12 gap-2 px-3 py-1.5 bg-[#0a182c] border-b border-[#14304e] font-mono text-[11px] text-slate-400 font-bold shrink-0">
            <div onClick={() => handleSort('time')} className="col-span-2 flex items-center gap-1 cursor-pointer hover:text-white">
              <span>TIME (REL)</span>
              <ArrowUpDown className="h-2.5 w-2.5" />
            </div>
            <div onClick={() => handleSort('pid')} className="col-span-1 flex items-center gap-1 cursor-pointer hover:text-white">
              <span>PID</span>
              <ArrowUpDown className="h-2.5 w-2.5" />
            </div>
            <div className="col-span-2">PROCESS</div>
            <div onClick={() => handleSort('category')} className="col-span-1 flex items-center gap-1 cursor-pointer hover:text-white">
              <span>CAT</span>
              <ArrowUpDown className="h-2.5 w-2.5" />
            </div>
            <div className="col-span-2">ACTION</div>
            <div className="col-span-3">TARGET / ARGUMENTS</div>
            <div onClick={() => handleSort('severity')} className="col-span-1 flex items-center justify-end gap-1 cursor-pointer hover:text-white">
              <span>SEV</span>
              <ArrowUpDown className="h-2.5 w-2.5" />
            </div>
          </div>

          {/* Virtualized Scrollable Viewport Container */}
          <div
            ref={containerRef}
            onScroll={handleScroll}
            className="flex-1 overflow-y-auto overflow-x-hidden relative"
            style={{ willChange: 'transform' }}
          >
            {totalCount === 0 ? (
              <div
                data-testid="trace-empty-state"
                className="flex flex-col items-center justify-center h-full min-h-[220px] text-center px-6 text-slate-400 font-mono"
              >
                <span className="text-xs font-bold text-slate-300 mb-1">
                  No telemetry events recorded yet
                </span>
                <span className="text-[11px] text-slate-500 max-w-md">
                  Live kernel syscalls, process spawns, and file operations stream here as soon as guest activity occurs.
                </span>
              </div>
            ) : (
            <div style={{ height: `${totalContentHeight}px`, width: '100%', position: 'relative' }}>
              <div
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  transform: `translateY(${offsetY}px)`,
                }}
              >
                {visibleRows.map((row, index) => {
                  const actualIdx = startIndex + index;
                  const isSelected = selectedRow?.id === row.id;
                  const isMal = row.severity === 'malicious';
                  const isSusp = row.severity === 'suspicious';

                  return (
                    <div
                      key={row.id || actualIdx}
                      data-testid="trace-row"
                      onClick={() => setSelectedRow(row)}
                      style={{ height: `${ROW_HEIGHT}px` }}
                      className={`grid grid-cols-12 gap-2 px-3 items-center font-mono text-[11px] border-b border-slate-900/60 cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-[#00d2ff]/15 border-l-2 border-[#00d2ff] text-white'
                          : actualIdx % 2 === 0
                          ? 'bg-[#060e1a] hover:bg-[#0c1c2e]'
                          : 'bg-[#040a13] hover:bg-[#0c1c2e]'
                      }`}
                    >
                      <div className="col-span-2 text-slate-400 font-bold truncate tabular-nums">
                        +{row.relative_sec.toFixed(3)}s
                      </div>
                      <div
                        onClick={(e) => {
                          e.stopPropagation();
                          if (row.pid && onSelectPid) onSelectPid(row.pid);
                        }}
                        className="col-span-1 text-cyan-400 hover:underline cursor-pointer truncate font-bold tabular-nums"
                        title="Click to filter by PID"
                      >
                        {row.pid || '-'}
                      </div>
                      <div className="col-span-2 text-slate-200 truncate" title={row.exe}>
                        {row.exe || 'unknown'}
                      </div>
                      <div className="col-span-1 truncate">
                        <span
                          className={`px-1 rounded text-[9px] uppercase font-bold ${
                            row.category === 'network'
                              ? 'text-purple-300 bg-purple-950/40'
                              : row.category === 'file'
                              ? 'text-emerald-300 bg-emerald-950/40'
                              : row.category === 'registry'
                              ? 'text-amber-300 bg-amber-950/40'
                              : 'text-cyan-300 bg-cyan-950/40'
                          }`}
                        >
                          {row.category}
                        </span>
                      </div>
                      <div className="col-span-2 font-bold text-slate-300 truncate" title={row.syscall ? `${row.action} (${row.syscall})` : row.action}>
                        <span>{row.action || '-'}</span>
                        {row.syscall && row.syscall !== row.action && (
                          <span className="ml-1 text-[9px] font-normal text-cyan-400/80">({row.syscall})</span>
                        )}
                      </div>
                      <div className="col-span-3 text-slate-400 truncate flex items-center justify-between group" title={row.targetStr}>
                        <span className="truncate">{row.targetStr || '-'}</span>
                        {row.targetStr && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              navigator.clipboard.writeText(row.targetStr);
                            }}
                            className="opacity-0 group-hover:opacity-100 p-0.5 rounded text-slate-500 hover:text-cyan-300 hover:bg-slate-800 transition-opacity shrink-0 ml-1 cursor-pointer"
                            title="Copy target to clipboard"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                      <div className="col-span-1 flex justify-end truncate">
                        <span
                          className={`px-1.5 py-0.2 rounded text-[9px] uppercase font-bold ${
                            isMal
                              ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40'
                              : isSusp
                              ? 'bg-amber-500/20 text-amber-400 border border-amber-500/40'
                              : 'text-slate-500'
                          }`}
                        >
                          {row.severity}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
            )}
          </div>
        </div>

        {/* Selected Event JSON Inspector Drawer */}
        {selectedRow && (
          <div
            data-testid="trace-inspector-drawer"
            className="w-80 border-l border-[#14304e] bg-[#07111e] flex flex-col shrink-0 animate-in slide-in-from-right duration-200"
          >
            <div className="p-3 border-b border-[#14304e] flex items-center justify-between font-mono text-xs">
              <div className="flex items-center gap-1.5 font-bold text-white">
                <Code className="h-3.5 w-3.5 text-cyan-400" />
                <span>TELEMETRY INSPECTOR</span>
              </div>
              <button onClick={() => setSelectedRow(null)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <div className="flex-1 p-3 overflow-y-auto font-mono text-xs space-y-3">
              <div>
                <span className="text-[10px] text-slate-500 uppercase font-bold block mb-1">Action &amp; Target</span>
                <div className="p-2 rounded bg-black/60 border border-slate-800 break-all text-cyan-300">
                  {selectedRow.action} {selectedRow.targetStr}
                </div>
              </div>

              <div>
                <span className="text-[10px] text-slate-500 uppercase font-bold block mb-1">Process Context</span>
                <div className="p-2 rounded bg-black/60 border border-slate-800 space-y-1 text-[11px]">
                  <div>PID: <span className="text-cyan-400 font-bold">{selectedRow.pid}</span></div>
                  <div>Exe: <span className="text-slate-300">{selectedRow.exe}</span></div>
                  <div>Category: <span className="text-amber-400 uppercase">{selectedRow.category}</span></div>
                  {selectedRow.syscall && (
                    <div>Syscall: <span className="text-cyan-300 font-bold">{selectedRow.syscall}</span></div>
                  )}
                  <div>Severity: <span className="text-rose-400 uppercase">{selectedRow.severity}</span></div>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[10px] text-slate-500 uppercase font-bold">Raw Payload</span>
                  <button
                    onClick={() => copyDetails(selectedRow.rawPayload || selectedRow)}
                    className="flex items-center gap-1 text-[10px] text-slate-400 hover:text-white"
                  >
                    {copiedPayload ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    <span>{copiedPayload ? 'Copied' : 'Copy JSON'}</span>
                  </button>
                </div>
                <pre className="p-2 rounded bg-black/80 border border-slate-800 text-[10px] text-slate-300 overflow-x-auto max-h-56">
                  {JSON.stringify(selectedRow.rawPayload || selectedRow, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

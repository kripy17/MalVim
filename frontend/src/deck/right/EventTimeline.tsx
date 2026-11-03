import React, { useState, useRef, useEffect, useMemo } from 'react';
import {
  Terminal,
  Globe,
  FileText,
  ShieldAlert,
  Search,
  ArrowDownCircle,
  Copy,
  Check,
  X,
  Database,
  Cpu,
} from 'lucide-react';
import { AnalysisEvent, EventCategory, EventSeverity } from '../../types/telemetry';

interface EventTimelineProps {
  events: AnalysisEvent[];
  selectedCategory: EventCategory | 'all';
  onSelectCategory: (cat: EventCategory | 'all') => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  selectedPid: number | null;
  onClearPidFilter: () => void;
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  events,
  selectedCategory,
  onSelectCategory,
  searchQuery,
  onSearchChange,
  selectedPid,
  onClearPidFilter,
}) => {
  const [selectedEvent, setSelectedEvent] = useState<AnalysisEvent | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);
  const [copiedTargetSeq, setCopiedTargetSeq] = useState<number | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);
  const listEndRef = useRef<HTMLDivElement>(null);

  // Auto-scroll when new events stream in
  useEffect(() => {
    if (autoScroll && listEndRef.current) {
      listEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [events.length, autoScroll]);

  const handleCopyJson = (ev: AnalysisEvent) => {
    navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 1500);
  };

  const copyTarget = (text: string, seq: number, e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    setCopiedTargetSeq(seq);
    setTimeout(() => setCopiedTargetSeq(null), 1500);
  };

  const getCategoryIcon = (category: EventCategory) => {
    switch (category) {
      case 'process':
        return <Terminal className="h-3 w-3 text-cyan-400 shrink-0" />;
      case 'network':
        return <Globe className="h-3 w-3 text-cyan-300 shrink-0" />;
      case 'file':
        return <FileText className="h-3 w-3 text-amber-400 shrink-0" />;
      case 'security':
        return <ShieldAlert className="h-3 w-3 text-rose-400 shrink-0" />;
      default:
        return <Cpu className="h-3 w-3 text-slate-400 shrink-0" />;
    }
  };

  const getSeverityBadge = (sev: EventSeverity) => {
    switch (sev) {
      case 'malicious':
        return (
          <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-rose-500/15 text-rose-300 border border-rose-500/40 font-bold uppercase tracking-wider">
            MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-300 border border-amber-500/40 font-semibold uppercase tracking-wider">
            SUSPICIOUS
          </span>
        );
      case 'clean':
        return (
          <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/40 uppercase tracking-wider">
            CLEAN
          </span>
        );
      default:
        return (
          <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-slate-800 text-slate-400 border border-slate-700 uppercase tracking-wider">
            INFO
          </span>
        );
    }
  };

  const getTargetSummary = (ev: AnalysisEvent): string => {
    if (ev.target?.path) return ev.target.path;
    if (ev.target?.domain) {
      return ev.target.addr ? `${ev.target.domain} (${ev.target.addr})` : ev.target.domain;
    }
    if (ev.target?.addr) {
      return `${ev.target.addr}${ev.target.port ? `:${ev.target.port}` : ''}`;
    }
    if (ev.target?.rule) return `Rule: ${ev.target.rule}`;
    const details = (ev.target?.details as Record<string, unknown>) || {};
    if (details.key_path) return String(details.key_path);
    if (details.value) return String(details.value);
    if (details.description) return String(details.description);
    if (ev.actor?.cmdline) return ev.actor.cmdline;
    return ev.target?.type || '—';
  };

  // Category counts
  const categoryCounts = useMemo(() => {
    const counts = { all: events.length, process: 0, network: 0, file: 0, security: 0 };
    for (const ev of events) {
      if (ev.category in counts) {
        counts[ev.category as keyof typeof counts]++;
      }
    }
    return counts;
  }, [events]);

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#080C14] font-mono text-xs select-none">
      {/* Top Filter and Search Control Bar */}
      <div className="p-2 border-b border-slate-800 bg-[#0F172A]/90 flex flex-col gap-2 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {/* Category Tabs */}
          <div className="flex items-center gap-1 overflow-x-auto no-scrollbar">
            {(['all', 'process', 'network', 'file', 'security'] as const).map((cat) => (
              <button
                key={cat}
                onClick={() => onSelectCategory(cat)}
                className={`px-2 py-0.5 rounded text-[11px] font-mono capitalize transition-colors flex items-center gap-1 cursor-pointer ${
                  selectedCategory === cat
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <span>{cat}</span>
                <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
                  {categoryCounts[cat] ?? 0}
                </span>
              </button>
            ))}
          </div>

          {/* Auto-Scroll Toggle */}
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`px-2 py-0.5 rounded border text-[11px] font-mono flex items-center gap-1 transition-colors cursor-pointer shrink-0 ${
              autoScroll
                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Auto-scroll telemetry table to newest event"
          >
            <ArrowDownCircle className={`h-3 w-3 ${autoScroll ? 'text-cyan-400' : 'text-slate-500'}`} />
            <span>Auto-scroll</span>
          </button>
        </div>

        {/* Real-Time Search Bar */}
        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search telemetry by path, IP, domain, action, or MITRE tag..."
              className="w-full pl-8 pr-7 py-1 rounded bg-[#080C14] border border-slate-800 text-[11px] font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
            />
            {searchQuery && (
              <button
                onClick={() => onSearchChange('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {selectedPid !== null && (
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/40 border border-cyan-500/40 text-[10px] text-cyan-300 shrink-0">
              <span>PID {selectedPid}</span>
              <button
                onClick={onClearPidFilter}
                className="hover:text-white cursor-pointer ml-1"
                title="Clear PID Filter"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Monospace Tabular Header */}
      <div className="h-7 px-2.5 bg-[#0B101B] border-b border-slate-800 flex items-center text-[10px] font-semibold text-slate-400 uppercase tracking-wider shrink-0 select-none">
        <div className="w-14 shrink-0"># Index</div>
        <div className="w-20 shrink-0">Time</div>
        <div className="w-16 shrink-0">PID</div>
        <div className="w-32 shrink-0 truncate">Process</div>
        <div className="w-28 shrink-0 truncate">Event</div>
        <div className="flex-1 min-w-0 pr-2">Target / Details</div>
        <div className="w-24 shrink-0 text-right">Severity</div>
      </div>

      {/* High-Density Events Log Table (28px Row Height) */}
      <div className="flex-1 overflow-y-auto divide-y divide-slate-800/50 bg-[#080C14]">
        {events.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-48 text-slate-500 text-xs font-mono">
            <span>No telemetry events matching filter criteria</span>
          </div>
        ) : (
          events.map((ev) => {
            const isMalicious = ev.severity === 'malicious';
            const isSuspicious = ev.severity === 'suspicious';
            const isSelected = selectedEvent?.seq === ev.seq;
            const summary = getTargetSummary(ev);
            const processName = ev.actor.exe ? ev.actor.exe.split('/').pop() || ev.actor.exe : 'proc';

            return (
              <div
                key={ev.seq}
                onClick={() => setSelectedEvent(isSelected ? null : ev)}
                className={`h-7 max-h-7 py-0 px-2.5 flex items-center cursor-pointer transition-colors text-xs font-mono select-none ${
                  isSelected
                    ? 'bg-cyan-950/40 border-l-2 border-l-cyan-400 text-white'
                    : isMalicious
                    ? 'border-l-2 border-l-rose-500/80 bg-rose-950/15 hover:bg-rose-950/25 text-slate-200'
                    : isSuspicious
                    ? 'border-l-2 border-l-amber-500/80 bg-amber-950/15 hover:bg-amber-950/25 text-slate-200'
                    : 'even:bg-slate-900/25 hover:bg-slate-800/60 text-slate-300 border-l-2 border-l-transparent'
                }`}
              >
                {/* Column 1: Index */}
                <div className="w-14 shrink-0 text-[10px] text-slate-500 font-bold">
                  #{String(ev.seq).padStart(4, '0')}
                </div>

                {/* Column 2: Timestamp */}
                <div className="w-20 shrink-0 text-[11px] text-cyan-400 font-medium">
                  +{ev.relative_sec.toFixed(2)}s
                </div>

                {/* Column 3: PID */}
                <div className="w-16 shrink-0 text-[11px] text-slate-400 font-medium">
                  {ev.actor.pid}
                </div>

                {/* Column 4: Process */}
                <div
                  className="w-32 shrink-0 truncate text-slate-200 font-medium text-[11px] pr-2"
                  title={ev.actor.exe || ev.actor.cmdline}
                >
                  {processName}
                </div>

                {/* Column 5: Event Action */}
                <div className="w-28 shrink-0 flex items-center gap-1.5 truncate text-[11px] text-slate-300 pr-2">
                  {getCategoryIcon(ev.category)}
                  <span className="capitalize font-semibold truncate">{ev.action}</span>
                </div>

                {/* Column 6: Target / Details with 1-Click Copy */}
                <div className="flex-1 min-w-0 flex items-center justify-between gap-1.5 pr-2 group">
                  <span
                    className="truncate text-slate-300 text-[11px] select-all font-mono"
                    title={summary}
                  >
                    {summary}
                  </span>
                  {summary !== '—' && (
                    <button
                      onClick={(e) => copyTarget(summary, ev.seq, e)}
                      className="opacity-0 group-hover:opacity-100 p-0.5 rounded hover:bg-slate-700 text-slate-400 hover:text-white transition-opacity shrink-0 cursor-pointer"
                      title="Copy Target String"
                    >
                      {copiedTargetSeq === ev.seq ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3 text-cyan-400" />
                      )}
                    </button>
                  )}
                </div>

                {/* Column 7: Severity Pill */}
                <div className="w-24 shrink-0 text-right">
                  {getSeverityBadge(ev.severity)}
                </div>
              </div>
            );
          })
        )}
        <div ref={listEndRef} />
      </div>

      {/* Selected Event Detail Inspector Drawer */}
      {selectedEvent && (
        <div className="border-t border-slate-800 bg-[#0F172A] p-3 max-h-56 overflow-y-auto shadow-2xl flex flex-col font-mono text-xs animate-in slide-in-from-bottom-2 shrink-0">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-2">
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-100">
                Event Detail #{selectedEvent.seq} ({selectedEvent.action})
              </span>
              <span className="text-[10px] text-slate-400">
                Source: {selectedEvent.source}
              </span>
              {getSeverityBadge(selectedEvent.severity)}
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleCopyJson(selectedEvent)}
                className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-slate-300 transition-colors cursor-pointer"
                title="Copy raw JSON payload"
              >
                {copiedJson ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3 text-cyan-400" />
                    <span>Copy JSON</span>
                  </>
                )}
              </button>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
                title="Close Detail"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] mb-2">
            <div className="p-2 rounded bg-[#080C14] border border-slate-800">
              <div className="text-slate-500 text-[10px] uppercase font-bold mb-1">Actor (Process)</div>
              <div>PID: <span className="text-cyan-300">{selectedEvent.actor.pid}</span></div>
              <div>Executable: <span className="text-slate-200">{selectedEvent.actor.exe}</span></div>
              <div className="truncate">Cmd: <span className="text-slate-400">{selectedEvent.actor.cmdline}</span></div>
            </div>

            <div className="p-2 rounded bg-[#080C14] border border-slate-800">
              <div className="text-slate-500 text-[10px] uppercase font-bold mb-1">Target &amp; Details</div>
              <div>Type: <span className="text-cyan-300">{selectedEvent.target?.type || 'N/A'}</span></div>
              {selectedEvent.target?.path && <div>Path: <span className="text-slate-200">{selectedEvent.target.path}</span></div>}
              {selectedEvent.target?.domain && <div>Domain: <span className="text-cyan-300">{selectedEvent.target.domain}</span></div>}
              {selectedEvent.target?.addr && <div>Address: <span className="text-cyan-300">{selectedEvent.target.addr}:{selectedEvent.target.port}</span></div>}
            </div>
          </div>

          {selectedEvent.tags && selectedEvent.tags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1 mb-2">
              {selectedEvent.tags.map((tag) => (
                <span
                  key={tag}
                  className="text-[9px] px-1.5 py-0.2 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/20 font-bold"
                >
                  {tag}
                </span>
              ))}
            </div>
          )}

          <pre className="p-2 rounded bg-[#080C14] border border-slate-800 text-[10px] text-slate-300 overflow-x-auto max-h-28">
            {JSON.stringify(selectedEvent, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};

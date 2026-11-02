import React, { useState, useRef, useEffect } from 'react';
import {
  Terminal,
  Globe,
  FileText,
  ShieldAlert,
  Search,
  ArrowDownCircle,
  Copy,
  Check,
  ChevronRight,
  Filter,
  X,
  Tag,
  AlertTriangle,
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
  const [copied, setCopied] = useState(false);
  const listEndRef = useRef<HTMLDivElement>(null);

  // Auto-scroll when new events arrive
  useEffect(() => {
    if (autoScroll && listEndRef.current) {
      listEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [events, autoScroll]);

  const handleCopyJson = (ev: AnalysisEvent) => {
    navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getCategoryIcon = (category: EventCategory) => {
    switch (category) {
      case 'process':
        return <Terminal className="h-3.5 w-3.5 text-indigo-400" />;
      case 'network':
        return <Globe className="h-3.5 w-3.5 text-cyan-400" />;
      case 'file':
        return <FileText className="h-3.5 w-3.5 text-amber-400" />;
      case 'security':
        return <ShieldAlert className="h-3.5 w-3.5 text-red-400" />;
      default:
        return <Terminal className="h-3.5 w-3.5 text-slate-400" />;
    }
  };

  const getSeverityBadge = (sev: EventSeverity) => {
    switch (sev) {
      case 'malicious':
        return (
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-red-500/20 text-red-400 border border-red-500/30 font-semibold">
            MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
            SUSPICIOUS
          </span>
        );
      case 'clean':
        return (
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">
            CLEAN
          </span>
        );
      default:
        return (
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-slate-500/20 text-slate-400 border border-slate-500/30">
            INFO
          </span>
        );
    }
  };

  return (
    <div className="flex flex-col h-full overflow-hidden p-3 font-sans">
      {/* Filter and Search Bar */}
      <div className="flex flex-col gap-2 mb-3">
        {/* Category Pills */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
          {(['all', 'process', 'network', 'file', 'security'] as const).map((cat) => (
            <button
              key={cat}
              onClick={() => onSelectCategory(cat)}
              className={`px-2.5 py-1 rounded-lg capitalize transition-colors flex items-center gap-1.5 ${
                selectedCategory === cat
                  ? 'bg-indigo-600 text-white font-semibold shadow-sm shadow-indigo-600/30'
                  : 'bg-surface hover:bg-elevated text-muted hover:text-primary border border-subtle'
              }`}
            >
              <span>{cat}</span>
              <span className="text-[10px] opacity-75">
                ({cat === 'all' ? events.length : events.filter((e) => e.category === cat).length})
              </span>
            </button>
          ))}
        </div>

        {/* Search Input & Auto-scroll Toggle */}
        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-faint" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search events by path, domain, IP, syscall, or MITRE tag..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-inset border border-subtle text-xs font-mono text-primary placeholder-faint focus:outline-none focus:border-indigo-500 transition-colors"
            />
            {searchQuery && (
              <button
                onClick={() => onSearchChange('')}
                className="absolute right-2.5 top-2 text-faint hover:text-primary"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`px-2.5 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1 transition-colors ${
              autoScroll
                ? 'bg-indigo-500/15 border-indigo-500/40 text-indigo-300'
                : 'bg-surface border-subtle text-muted hover:text-primary'
            }`}
            title="Auto-scroll feed to newest event"
          >
            <ArrowDownCircle className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Auto-scroll</span>
          </button>
        </div>

        {/* PID Filter Chip if active */}
        {selectedPid !== null && (
          <div className="flex items-center justify-between px-2.5 py-1 rounded bg-indigo-950/30 border border-indigo-500/30 text-[11px] font-mono text-indigo-300">
            <span>Filtered to events spawned by PID {selectedPid}</span>
            <button
              onClick={onClearPidFilter}
              className="text-faint hover:text-primary flex items-center gap-0.5"
            >
              <X className="h-3 w-3" /> Clear
            </button>
          </div>
        )}
      </div>

      {/* Main Events List */}
      <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
        {events.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-48 text-faint text-xs font-mono">
            <span>No events matching criteria</span>
          </div>
        ) : (
          events.map((ev) => {
            const isMalicious = ev.severity === 'malicious';
            const isSuspicious = ev.severity === 'suspicious';
            const isSelected = selectedEvent?.seq === ev.seq;

            return (
              <div
                key={ev.seq}
                onClick={() => setSelectedEvent(isSelected ? null : ev)}
                className={`cursor-pointer rounded-lg p-2.5 border transition-all text-xs font-mono ${
                  isSelected
                    ? 'bg-indigo-950/40 border-indigo-500 ring-1 ring-indigo-500'
                    : isMalicious
                    ? 'bg-red-950/20 hover:bg-red-950/30 border-red-500/30'
                    : isSuspicious
                    ? 'bg-amber-950/20 hover:bg-amber-950/30 border-amber-500/30'
                    : 'bg-surface hover:bg-elevated border-subtle'
                }`}
              >
                {/* Event Row Header */}
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] text-faint font-bold">
                      #{String(ev.seq).padStart(4, '0')}
                    </span>
                    <span className="text-cyan-400 font-semibold">
                      [T+{ev.relative_sec.toFixed(2)}s]
                    </span>
                    <span className="flex items-center gap-1 text-slate-300 capitalize">
                      {getCategoryIcon(ev.category)}
                      <strong>{ev.action}</strong>
                    </span>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <span className="text-[10px] px-1 py-0.2 rounded bg-inset border border-subtle text-muted">
                      PID {ev.actor.pid}
                    </span>
                    {getSeverityBadge(ev.severity)}
                  </div>
                </div>

                {/* Event Details Preview */}
                <div className="text-muted text-[11px] truncate">
                  {ev.target?.path && (
                    <span>
                      Target:{' '}
                      <strong className="text-slate-200">{ev.target.path}</strong>
                    </span>
                  )}
                  {ev.target?.domain && (
                    <span>
                      Domain:{' '}
                      <strong className="text-cyan-300">{ev.target.domain}</strong>{' '}
                      {ev.target.addr && `→ ${ev.target.addr}`}
                    </span>
                  )}
                  {ev.target?.addr && !ev.target.domain && (
                    <span>
                      Connect:{' '}
                      <strong className="text-cyan-300">
                        {ev.target.addr}:{ev.target.port}
                      </strong>
                    </span>
                  )}
                  {ev.target?.rule && (
                    <span>
                      YARA:{' '}
                      <strong className="text-red-300">{ev.target.rule}</strong>
                    </span>
                  )}
                </div>

                {/* Tags Pill Row */}
                {ev.tags && ev.tags.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1 mt-1.5">
                    {ev.tags.map((tag) => (
                      <span
                        key={tag}
                        className="text-[9px] px-1 py-0.2 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/20"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
        <div ref={listEndRef} />
      </div>

      {/* Slide-over / Modal Detail Inspector if an event is selected */}
      {selectedEvent && (
        <div className="mt-3 p-3 rounded-xl bg-overlay border border-strong shadow-2xl animate-palette-in font-mono text-xs">
          <div className="flex items-center justify-between border-b border-subtle pb-2 mb-2">
            <div className="flex items-center gap-2">
              <span className="font-bold text-primary">
                Event Detail #{selectedEvent.seq} ({selectedEvent.action})
              </span>
              <span className="text-[10px] text-faint">
                Source: {selectedEvent.source}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleCopyJson(selectedEvent)}
                className="flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-elevated border border-subtle text-[10px] text-slate-300 transition-colors"
                title="Copy raw JSON payload to clipboard"
              >
                {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                <span>{copied ? 'Copied' : 'JSON'}</span>
              </button>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-faint hover:text-primary"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] mb-2">
            <div className="p-2 rounded bg-inset border border-subtle">
              <div className="text-faint text-[10px] uppercase font-bold mb-1">Actor (Process)</div>
              <div>PID: <span className="text-indigo-300">{selectedEvent.actor.pid}</span></div>
              <div>Executable: <span className="text-slate-200">{selectedEvent.actor.exe}</span></div>
              <div className="truncate">Cmd: <span className="text-muted">{selectedEvent.actor.cmdline}</span></div>
            </div>

            <div className="p-2 rounded bg-inset border border-subtle">
              <div className="text-faint text-[10px] uppercase font-bold mb-1">Target &amp; Details</div>
              <div>Type: <span className="text-cyan-300">{selectedEvent.target?.type || 'N/A'}</span></div>
              {selectedEvent.target?.path && <div>Path: <span className="text-slate-200">{selectedEvent.target.path}</span></div>}
              {selectedEvent.target?.domain && <div>Domain: <span className="text-cyan-300">{selectedEvent.target.domain}</span></div>}
              {selectedEvent.target?.addr && <div>Address: <span className="text-cyan-300">{selectedEvent.target.addr}:{selectedEvent.target.port}</span></div>}
            </div>
          </div>

          <pre className="p-2 rounded bg-inset border border-subtle text-[10px] text-slate-300 overflow-x-auto max-h-36">
            {JSON.stringify(selectedEvent, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};

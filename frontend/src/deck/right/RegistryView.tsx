import React, { useState, useMemo } from 'react';
import {
  Database,
  ShieldAlert,
  AlertTriangle,
  Search,
  Copy,
  Check,
  Download,
  Binary,
  X,
  FileCode,
  Terminal,
  Cpu,
} from 'lucide-react';
import { AnalysisEvent } from '../../types/telemetry';

interface RegistryViewProps {
  events: AnalysisEvent[];
  sessionId?: string;
}

type FilterMode = 'all' | 'persistence' | 'tampering' | 'carved';

export const RegistryView: React.FC<RegistryViewProps> = ({ events, sessionId }) => {
  const [filterMode, setFilterMode] = useState<FilterMode>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AnalysisEvent | null>(null);
  const [dumpBanner, setDumpBanner] = useState<string | null>(null);

  const handleCopy = (text: string, identifier: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(identifier);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Helper heuristics for Windows Registry classification
  const isPersistenceKey = (keyPath: string): boolean => {
    const k = keyPath.toLowerCase();
    return (
      k.includes('\\run') ||
      k.includes('\\runonce') ||
      k.includes('winlogon') ||
      k.includes('services') ||
      k.includes('startup') ||
      k.includes('policies\\explorer\\run') ||
      k.includes('image file execution options') ||
      k.includes('appcertdlls') ||
      k.includes('apppaths')
    );
  };

  const isTamperingKey = (keyPath: string): boolean => {
    const k = keyPath.toLowerCase();
    return (
      k.includes('windows defender') ||
      k.includes('policies\\system') ||
      k.includes('disableantispyware') ||
      k.includes('disablerealtimemonitoring') ||
      k.includes('uac') ||
      k.includes('firewall') ||
      k.includes('smartscreen') ||
      k.includes('wer')
    );
  };

  // Extract registry events
  const registryEvents = useMemo(() => {
    return events.filter(
      (e) =>
        e.category === 'registry' ||
        e.target?.type === 'registry' ||
        (e.type && e.type.startsWith('registry:'))
    );
  }, [events]);

  // Extract in-memory carved events (pe-sieve)
  const carvedEvents = useMemo(() => {
    return events.filter(
      (e) =>
        e.category === 'memory' ||
        (e.type && e.type.startsWith('memory:')) ||
        (e.action === 'carve' && e.target?.type === 'memory')
    );
  }, [events]);

  // Compute stat counts
  const stats = useMemo(() => {
    let persistCount = 0;
    let tamperCount = 0;
    registryEvents.forEach((e) => {
      const p = e.target?.path || '';
      if (isPersistenceKey(p) || e.tags.includes('T1547.001') || e.tags.includes('persistence')) {
        persistCount++;
      }
      if (isTamperingKey(p) || e.tags.includes('defense-evasion')) {
        tamperCount++;
      }
    });

    return {
      totalWrites: registryEvents.length,
      persistenceCount: persistCount,
      tamperingCount: tamperCount,
      carvedCount: carvedEvents.length,
    };
  }, [registryEvents, carvedEvents]);

  // Filter combined list
  const filteredEvents = useMemo(() => {
    if (filterMode === 'carved') {
      if (!searchQuery.trim()) return carvedEvents;
      const q = searchQuery.toLowerCase();
      return carvedEvents.filter((e) => {
        const p = e.target?.path || '';
        const proc = `${e.actor.pid} ${e.actor.exe}`.toLowerCase();
        const details = (e.target?.details as Record<string, unknown>) || {};
        const finding = String(details.finding || details.scanner || '').toLowerCase();
        return p.toLowerCase().includes(q) || proc.includes(q) || finding.includes(q);
      });
    }

    let list = registryEvents;
    if (filterMode === 'persistence') {
      list = list.filter(
        (e) =>
          isPersistenceKey(e.target?.path || '') ||
          e.tags.includes('T1547.001') ||
          e.tags.includes('persistence')
      );
    } else if (filterMode === 'tampering') {
      list = list.filter(
        (e) => isTamperingKey(e.target?.path || '') || e.tags.includes('defense-evasion')
      );
    }

    if (!searchQuery.trim()) return list;
    const q = searchQuery.toLowerCase();
    return list.filter((e) => {
      const keyPath = e.target?.path || '';
      const details = (e.target?.details as Record<string, unknown>) || {};
      const valStr = String(details.value || details.details || '');
      const proc = `${e.actor.pid} ${e.actor.exe}`.toLowerCase();
      return (
        keyPath.toLowerCase().includes(q) ||
        valStr.toLowerCase().includes(q) ||
        proc.includes(q) ||
        e.action.toLowerCase().includes(q)
      );
    });
  }, [registryEvents, carvedEvents, filterMode, searchQuery]);

  const handleDownloadPayload = (dumpPath: string, contentB64?: string) => {
    if (contentB64) {
      const blob = new Blob([Uint8Array.from(atob(contentB64), (c) => c.charCodeAt(0))], {
        type: 'application/octet-stream',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = dumpPath.split(/[\/\\]/).pop() || 'carved_payload.bin';
      a.click();
      URL.revokeObjectURL(url);
    } else {
      setDumpBanner(dumpPath);
    }
  };

  const getEventFlag = (e: AnalysisEvent) => {
    if (e.category === 'memory' || e.action === 'carve') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
          CARVED
        </span>
      );
    }
    const path = e.target?.path || '';
    if (isPersistenceKey(path) || e.tags.includes('T1547.001') || e.tags.includes('persistence')) {
      return (
        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30">
          PERSISTENCE
        </span>
      );
    }
    if (isTamperingKey(path) || e.tags.includes('defense-evasion')) {
      return (
        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-rose-500/15 text-rose-300 border border-rose-500/30">
          TAMPERING
        </span>
      );
    }
    return <span className="text-[10px] text-slate-500">NORMAL</span>;
  };

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#0a0f1d] font-mono text-xs select-none">
      {/* High-Density Top Toolbar */}
      <div className="h-9 px-2.5 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          {/* Search Input */}
          <div className="relative w-56 max-w-xs shrink-0">
            <Search className="absolute left-2 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search key, value, PID..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-7 pr-2 py-1 text-[11px] bg-slate-900 border border-slate-800 rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Filter Chips */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              onClick={() => setFilterMode('all')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors cursor-pointer ${
                filterMode === 'all'
                  ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({registryEvents.length})
            </button>
            <button
              onClick={() => setFilterMode('persistence')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                filterMode === 'persistence'
                  ? 'bg-amber-950/80 text-amber-300 font-semibold border border-amber-800/80'
                  : stats.persistenceCount > 0
                  ? 'text-amber-400 hover:text-amber-300 hover:bg-amber-950/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="h-3 w-3" />
              <span>Persistence ({stats.persistenceCount})</span>
            </button>
            <button
              onClick={() => setFilterMode('tampering')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                filterMode === 'tampering'
                  ? 'bg-rose-950/80 text-rose-300 font-semibold border border-rose-800/80'
                  : stats.tamperingCount > 0
                  ? 'text-rose-400 hover:text-rose-300 hover:bg-rose-950/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <AlertTriangle className="h-3 w-3" />
              <span>Tampering ({stats.tamperingCount})</span>
            </button>
            <button
              onClick={() => setFilterMode('carved')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                filterMode === 'carved'
                  ? 'bg-cyan-950/80 text-cyan-300 font-semibold border border-cyan-800/80'
                  : stats.carvedCount > 0
                  ? 'text-cyan-400 hover:text-cyan-300 hover:bg-cyan-950/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Binary className="h-3 w-3" />
              <span>Carved ({stats.carvedCount})</span>
            </button>
          </div>
        </div>

        {/* Live Sysmon / Pe-Sieve Telemetry Indicator */}
        <div className="hidden sm:flex items-center gap-1.5 text-[10px] text-slate-400">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          <span>SYSMON E12/E13</span>
        </div>
      </div>

      {/* Main Table Container */}
      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          {/* Table Header - 28px (h-7) */}
          <div className="h-7 bg-[#080C14] border-b border-slate-800 text-[10px] font-mono text-slate-400 uppercase tracking-wider font-semibold px-2 flex items-center shrink-0">
            <div className="w-16 shrink-0">Time</div>
            <div className="w-24 shrink-0">Operation</div>
            <div className="flex-1 min-w-0 pr-2">Hive &amp; Key Path / Memory Target</div>
            <div className="w-48 shrink-0 pr-2">Value / Data</div>
            <div className="w-14 shrink-0 text-center">PID</div>
            <div className="w-28 shrink-0 text-right pr-2">Flag</div>
            <div className="w-12 shrink-0 text-center">Inspect</div>
          </div>

          {/* Table Rows - 28px (h-7) */}
          <div className="flex-1 overflow-y-auto">
            {filteredEvents.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-48 text-center text-slate-500">
                <Database className="h-7 w-7 mb-2 text-amber-400/40" />
                <div className="font-semibold text-xs text-slate-300">
                  {filterMode === 'carved'
                    ? 'No in-memory carved payloads detected'
                    : 'No Windows registry operations recorded yet'}
                </div>
                <div className="text-[11px] mt-1 max-w-sm text-slate-500 font-sans">
                  Windows registry modifications, autoruns, and pe-sieve shellcode injections are captured automatically via Sysmon.
                </div>
              </div>
            ) : (
              <div>
                {filteredEvents.map((e, idx) => {
                  const keyPath = e.target?.path || '';
                  const details = (e.target?.details as Record<string, unknown>) || {};
                  const valStr = String(details.value || details.details || details.finding || '');
                  const isSelected =
                    selectedEvent !== null &&
                    selectedEvent.seq === e.seq &&
                    selectedEvent.timestamp_ns === e.timestamp_ns;

                  return (
                    <div
                      key={`${e.seq}-${e.timestamp_ns}-${idx}`}
                      onClick={() => setSelectedEvent(isSelected ? null : e)}
                      className={`h-7 px-2 border-b border-slate-800/40 flex items-center font-mono text-xs cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-slate-800/80 border-slate-700'
                          : isPersistenceKey(keyPath)
                          ? 'bg-amber-950/15 hover:bg-amber-950/30'
                          : isTamperingKey(keyPath)
                          ? 'bg-rose-950/15 hover:bg-rose-950/30'
                          : 'even:bg-slate-900/25 hover:bg-slate-800/50'
                      }`}
                    >
                      {/* Time */}
                      <div className="w-16 shrink-0 text-[10px] text-cyan-400 font-medium">
                        +{e.relative_sec.toFixed(2)}s
                      </div>

                      {/* Operation */}
                      <div className="w-24 shrink-0 font-semibold text-indigo-300 text-[11px] truncate">
                        {e.action}
                      </div>

                      {/* Hive & Key Path */}
                      <div className="flex-1 min-w-0 pr-2 flex items-center gap-1.5 overflow-hidden">
                        <span className="font-medium text-slate-200 truncate select-all" title={keyPath}>
                          {keyPath}
                        </span>
                        <button
                          onClick={(ev) => {
                            ev.stopPropagation();
                            handleCopy(keyPath, `reg-${idx}`);
                          }}
                          className="opacity-0 group-hover:opacity-100 hover:opacity-100 text-slate-500 hover:text-slate-300 p-0.5 transition-opacity"
                          title="Copy key path"
                        >
                          {copiedKey === `reg-${idx}` ? (
                            <Check className="h-2.5 w-2.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-2.5 w-2.5" />
                          )}
                        </button>
                      </div>

                      {/* Value / Data */}
                      <div
                        className="w-48 shrink-0 pr-2 truncate text-amber-200/90 font-mono text-[11px]"
                        title={valStr}
                      >
                        {valStr || '-'}
                      </div>

                      {/* PID */}
                      <div className="w-14 shrink-0 text-center text-slate-400 font-mono text-[10px]">
                        {e.actor.pid}
                      </div>

                      {/* Flag */}
                      <div className="w-28 shrink-0 text-right pr-2">{getEventFlag(e)}</div>

                      {/* Action */}
                      <div className="w-12 shrink-0 text-center">
                        <span className="text-[10px] text-cyan-400 hover:text-cyan-300 underline font-sans">
                          {isSelected ? 'Close' : 'View'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Slide-over Inspector Drawer for Selected Registry/Memory Event */}
        {selectedEvent && (
          <div className="w-96 border-l border-slate-800 bg-[#080C14] flex flex-col shrink-0 shadow-2xl z-20 overflow-hidden animate-in slide-in-from-right-4 duration-150">
            {/* Header */}
            <div className="h-9 px-3 border-b border-slate-800 flex items-center justify-between bg-slate-900/60 shrink-0">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
                <Database className="h-3.5 w-3.5 text-amber-400" />
                <span>
                  {selectedEvent.category === 'memory' ? 'Memory Payload Inspector' : 'Registry Key Inspector'}
                </span>
                <span className="text-[10px] font-mono text-cyan-400">
                  +{selectedEvent.relative_sec.toFixed(2)}s
                </span>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-slate-100 p-1 rounded hover:bg-slate-800 transition-colors"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Content */}
            <div className="flex-1 overflow-y-auto p-3 space-y-3 select-text">
              {/* Target Path */}
              <div className="space-y-1">
                <div className="text-[10px] uppercase font-bold text-slate-400">
                  {selectedEvent.category === 'memory' ? 'Carved Target Region:' : 'Full Registry Key Path:'}
                </div>
                <div className="p-2 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 font-mono break-all flex items-start justify-between gap-2">
                  <span>{selectedEvent.target?.path || 'N/A'}</span>
                  <button
                    onClick={() => handleCopy(selectedEvent.target?.path || '', 'drawer-path')}
                    className="shrink-0 p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
                  >
                    {copiedKey === 'drawer-path' ? (
                      <Check className="h-3 w-3 text-emerald-400" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                  </button>
                </div>
              </div>

              {/* Actor Process */}
              <div className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1 text-xs">
                <div className="text-[10px] uppercase font-bold text-slate-500">Originating Actor</div>
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-200 font-semibold">{selectedEvent.actor.exe}</span>
                  <span className="text-cyan-400">PID {selectedEvent.actor.pid}</span>
                </div>
                {selectedEvent.actor.cmdline && (
                  <div className="text-[10px] text-slate-400 font-mono break-all pt-1 border-t border-slate-800">
                    {selectedEvent.actor.cmdline}
                  </div>
                )}
              </div>

              {/* Data / Value Details */}
              {selectedEvent.target?.details && (
                <div className="space-y-1">
                  <div className="text-[10px] uppercase font-bold text-slate-400">Payload / Value Data:</div>
                  <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-amber-200/90 whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                    {JSON.stringify(selectedEvent.target.details, null, 2)}
                  </pre>
                </div>
              )}

              {/* In-Memory Carved Payload Actions */}
              {(selectedEvent.category === 'memory' || selectedEvent.action === 'carve') && (
                <div className="p-2.5 rounded bg-cyan-950/20 border border-cyan-500/30 space-y-2 text-xs">
                  <div className="flex items-center justify-between font-bold text-cyan-300">
                    <span className="flex items-center gap-1">
                      <Binary className="h-3.5 w-3.5 text-cyan-400" />
                      <span>In-Memory Injected Artifact</span>
                    </span>
                    <span className="text-[9px] px-1 py-0.2 rounded bg-cyan-500/20 text-cyan-200 uppercase font-bold">
                      pe-sieve
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-sans">
                    Carved unmapped executable memory segment (reflective DLL / shellcode hook).
                  </div>
                  <button
                    onClick={() => {
                      const details = (selectedEvent.target?.details as Record<string, unknown>) || {};
                      handleDownloadPayload(
                        selectedEvent.target?.path || 'payload.bin',
                        details.payload_b64 as string | undefined
                      );
                    }}
                    className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-semibold transition-colors cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>Download Carved Binary</span>
                  </button>
                  {dumpBanner && (
                    <div
                      id="registry-dump-path-toast"
                      className="mt-2 p-2 rounded-xl bg-[#030712] border border-cyan-500/40 text-[11px] font-mono text-slate-200 flex items-center justify-between gap-2 shadow-lg"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="text-[10px] text-cyan-400 font-bold uppercase">Captured Guest Workspace Dump Path</div>
                        <div className="truncate text-slate-300" title={dumpBanner}>{dumpBanner}</div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleCopy(dumpBanner, 'dump-path')}
                          className="px-2 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                        >
                          {copiedKey === 'dump-path' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          <span>{copiedKey === 'dump-path' ? 'Copied' : 'Copy'}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setDumpBanner(null)}
                          className="p-1 text-slate-400 hover:text-white cursor-pointer"
                          aria-label="Dismiss dump path notice"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* ATT&CK Tags */}
              {selectedEvent.tags && selectedEvent.tags.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[10px] uppercase font-bold text-slate-400">MITRE ATT&CK Attributions:</div>
                  <div className="flex flex-wrap gap-1">
                    {selectedEvent.tags.map((tag) => (
                      <span
                        key={tag}
                        className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-indigo-500/15 text-indigo-300 border border-indigo-500/30"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

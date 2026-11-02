import React, { useState, useMemo } from 'react';
import {
  Database,
  ShieldAlert,
  AlertTriangle,
  Cpu,
  Search,
  Copy,
  Check,
  Download,
  Filter,
  Binary,
  Layers,
  Terminal,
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

  // Filter registry entries based on active mode & search
  const filteredRegistry = useMemo(() => {
    return registryEvents.filter((e) => {
      const keyPath = e.target?.path || '';
      const details = (e.target?.details as Record<string, unknown>) || {};
      const valStr = String(details.value || details.details || '');
      const proc = `${e.actor.pid} ${e.actor.exe}`.toLowerCase();

      // Mode filter
      if (filterMode === 'persistence') {
        const isPersist =
          isPersistenceKey(keyPath) ||
          e.tags.includes('T1547.001') ||
          e.tags.includes('persistence');
        if (!isPersist) return false;
      } else if (filterMode === 'tampering') {
        const isTamper = isTamperingKey(keyPath) || e.tags.includes('defense-evasion');
        if (!isTamper) return false;
      }

      // Text query filter
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          keyPath.toLowerCase().includes(q) ||
          valStr.toLowerCase().includes(q) ||
          proc.includes(q) ||
          e.action.toLowerCase().includes(q)
        );
      }

      return true;
    });
  }, [registryEvents, filterMode, searchQuery]);

  // Filter carved payloads
  const filteredCarved = useMemo(() => {
    if (filterMode !== 'all' && filterMode !== 'carved') return [];
    if (!searchQuery.trim()) return carvedEvents;
    const q = searchQuery.toLowerCase();
    return carvedEvents.filter((e) => {
      const p = e.target?.path || '';
      const proc = `${e.actor.pid} ${e.actor.exe}`.toLowerCase();
      const details = (e.target?.details as Record<string, unknown>) || {};
      const finding = String(details.finding || details.scanner || '').toLowerCase();
      return p.toLowerCase().includes(q) || proc.includes(q) || finding.includes(q);
    });
  }, [carvedEvents, filterMode, searchQuery]);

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
      alert(`Dump path: ${dumpPath}\nCaptured in guest VM workspace.`);
    }
  };

  return (
    <div className="flex flex-col h-full bg-base/80 overflow-hidden font-sans">
      {/* 1. Stat Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 p-3 border-b border-subtle bg-surface/40">
        <div className="p-2.5 rounded-lg bg-inset border border-subtle flex items-center justify-between">
          <div>
            <div className="text-[10px] text-faint uppercase tracking-wider font-mono">Registry Writes</div>
            <div className="text-lg font-bold text-slate-100 font-mono mt-0.5">{stats.totalWrites}</div>
          </div>
          <div className="p-2 rounded bg-indigo-500/10 text-indigo-400">
            <Database className="h-4 w-4" />
          </div>
        </div>

        <div className="p-2.5 rounded-lg bg-inset border border-subtle flex items-center justify-between">
          <div>
            <div className="text-[10px] text-faint uppercase tracking-wider font-mono">Persistence Keys</div>
            <div className="text-lg font-bold text-red-400 font-mono mt-0.5">{stats.persistenceCount}</div>
          </div>
          <div className="p-2 rounded bg-red-500/10 text-red-400">
            <ShieldAlert className="h-4 w-4" />
          </div>
        </div>

        <div className="p-2.5 rounded-lg bg-inset border border-subtle flex items-center justify-between">
          <div>
            <div className="text-[10px] text-faint uppercase tracking-wider font-mono">Security Tampering</div>
            <div className="text-lg font-bold text-amber-400 font-mono mt-0.5">{stats.tamperingCount}</div>
          </div>
          <div className="p-2 rounded bg-amber-500/10 text-amber-400">
            <AlertTriangle className="h-4 w-4" />
          </div>
        </div>

        <div className="p-2.5 rounded-lg bg-inset border border-subtle flex items-center justify-between">
          <div>
            <div className="text-[10px] text-faint uppercase tracking-wider font-mono">Carved Payloads</div>
            <div className="text-lg font-bold text-cyan-400 font-mono mt-0.5">{stats.carvedCount}</div>
          </div>
          <div className="p-2 rounded bg-cyan-500/10 text-cyan-400">
            <Binary className="h-4 w-4" />
          </div>
        </div>
      </div>

      {/* 2. Filter Toolbar & Search Bar */}
      <div className="p-3 border-b border-subtle bg-surface/60 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-1.5 flex-wrap text-xs font-mono">
          <button
            onClick={() => setFilterMode('all')}
            className={`px-2.5 py-1 rounded transition-colors ${
              filterMode === 'all'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            All Keys ({registryEvents.length})
          </button>

          <button
            onClick={() => setFilterMode('persistence')}
            className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${
              filterMode === 'persistence'
                ? 'bg-red-600 text-white font-semibold shadow-sm'
                : 'text-red-400 hover:text-red-300 hover:bg-red-950/30'
            }`}
          >
            <span>🚨 Persistence</span>
            <span className="text-[10px] px-1 rounded bg-black/30">{stats.persistenceCount}</span>
          </button>

          <button
            onClick={() => setFilterMode('tampering')}
            className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${
              filterMode === 'tampering'
                ? 'bg-amber-600 text-white font-semibold shadow-sm'
                : 'text-amber-400 hover:text-amber-300 hover:bg-amber-950/30'
            }`}
          >
            <span>🛡️ Tampering</span>
            <span className="text-[10px] px-1 rounded bg-black/30">{stats.tamperingCount}</span>
          </button>

          <button
            onClick={() => setFilterMode('carved')}
            className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${
              filterMode === 'carved'
                ? 'bg-cyan-600 text-white font-semibold shadow-sm'
                : 'text-cyan-400 hover:text-cyan-300 hover:bg-cyan-950/30'
            }`}
          >
            <span>🧠 In-Memory Payloads</span>
            <span className="text-[10px] px-1 rounded bg-black/30">{stats.carvedCount}</span>
          </button>
        </div>

        <div className="relative min-w-[240px] max-w-sm flex-1">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-faint" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search key path, value data, PID..."
            className="w-full bg-elevated border border-subtle rounded-md pl-8 pr-3 py-1 text-xs text-slate-200 placeholder:text-faint focus:outline-none focus:border-indigo-500 font-mono"
          />
        </div>
      </div>

      {/* 3. Main Body */}
      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {/* Carved Payloads Section */}
        {filteredCarved.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold uppercase tracking-wider">
              <Binary className="h-4 w-4" />
              <span>In-Memory Carved Payloads & Shellcode (pe-sieve)</span>
              <span className="text-[10px] px-1.5 py-0.2 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800">
                {filteredCarved.length} Detected
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {filteredCarved.map((ev, idx) => {
                const details = (ev.target?.details as Record<string, unknown>) || {};
                const dumpPath = ev.target?.path || `carved_payload_${idx}.bin`;
                const finding = String(details.finding || 'injected_pe');
                const sizeBytes = Number(details.size || 0);
                const sha256 = String(details.sha256 || '');
                const contentB64 = details.content_b64 as string | undefined;

                return (
                  <div
                    key={`carve-${idx}`}
                    className="p-3 rounded-lg bg-surface/90 border border-cyan-800/60 shadow-sm flex flex-col justify-between space-y-2"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-mono font-bold text-cyan-400 uppercase tracking-wide">
                          {finding.replace('_', ' ')}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-950 text-red-300 border border-red-800 font-mono">
                          INJECTION T1055
                        </span>
                      </div>

                      <div className="text-xs font-mono text-slate-300 truncate mt-1" title={dumpPath}>
                        {dumpPath}
                      </div>

                      <div className="mt-2 grid grid-cols-2 gap-1 text-[11px] font-mono text-faint">
                        <div>Size: <span className="text-slate-200">{sizeBytes > 0 ? `${sizeBytes} bytes` : 'Extracted'}</span></div>
                        <div>Target PID: <span className="text-slate-200">{ev.actor.pid || 'Injected'}</span></div>
                      </div>

                      {sha256 && (
                        <div className="mt-1 flex items-center justify-between text-[10px] font-mono text-faint bg-inset p-1 rounded">
                          <span className="truncate max-w-[200px]" title={sha256}>SHA256: {sha256}</span>
                          <button
                            onClick={() => handleCopy(sha256, `sha-${idx}`)}
                            className="text-faint hover:text-primary ml-1"
                          >
                            {copiedKey === `sha-${idx}` ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="pt-2 border-t border-subtle flex items-center justify-end">
                      <button
                        onClick={() => handleDownloadPayload(dumpPath, contentB64)}
                        className="px-2.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-medium flex items-center gap-1.5 transition-colors shadow-sm"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Download Carved PE</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Registry Table Section (hidden if mode is strictly 'carved') */}
        {filterMode !== 'carved' && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs font-mono text-slate-300 font-semibold uppercase tracking-wider">
              <Database className="h-4 w-4 text-indigo-400" />
              <span>Registry Modifications &amp; Policies ({filteredRegistry.length})</span>
            </div>

            {filteredRegistry.length === 0 ? (
              <div className="p-8 rounded-lg border border-subtle bg-surface/30 text-center">
                <Database className="h-8 w-8 text-faint mx-auto mb-2 opacity-50" />
                <div className="text-sm font-medium text-slate-300">No Registry Events Recorded</div>
                <div className="text-xs text-faint font-mono mt-1">
                  Sysmon Event 12/13 kernel monitoring active. Detonate a Windows payload or inspect another filter.
                </div>
              </div>
            ) : (
              <div className="rounded-lg border border-subtle overflow-hidden bg-surface/60">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-inset border-b border-subtle text-[11px] text-faint uppercase tracking-wider">
                    <tr>
                      <th className="py-2 px-3 w-20">Time</th>
                      <th className="py-2 px-3 w-32">Process</th>
                      <th className="py-2 px-3 w-24">Action</th>
                      <th className="py-2 px-3">Target Key Path</th>
                      <th className="py-2 px-3 w-48">Value Data</th>
                      <th className="py-2 px-3 w-28 text-right">Classification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-subtle">
                    {filteredRegistry.map((ev, idx) => {
                      const keyPath = ev.target?.path || '';
                      const details = (ev.target?.details as Record<string, unknown>) || {};
                      const valData = String(details.value || details.details || '');
                      const actionStr = String(details.event_type || ev.action || 'SetValue');
                      const isPersist = isPersistenceKey(keyPath) || ev.tags.includes('T1547.001');
                      const isTamper = isTamperingKey(keyPath) || ev.tags.includes('defense-evasion');

                      return (
                        <tr key={`reg-${ev.seq || idx}`} className="hover:bg-elevated/40 transition-colors">
                          <td className="py-2 px-3 text-faint whitespace-nowrap">
                            +{ev.relative_sec.toFixed(2)}s
                          </td>
                          <td className="py-2 px-3">
                            <span className="text-indigo-400 font-bold">{ev.actor.pid}</span>
                            <span className="text-muted ml-1.5 truncate max-w-[90px] inline-block align-bottom" title={ev.actor.exe}>
                              {ev.actor.exe ? ev.actor.exe.split(/[\/\\]/).pop() : 'system'}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-slate-300">
                            <span className="px-1.5 py-0.5 rounded bg-black/30 border border-subtle text-[10px]">
                              {actionStr}
                            </span>
                          </td>
                          <td className="py-2 px-3">
                            <div className="flex items-center gap-1 group">
                              <span className="text-slate-200 truncate max-w-md" title={keyPath}>
                                {keyPath}
                              </span>
                              <button
                                onClick={() => handleCopy(keyPath, `k-${idx}`)}
                                className="opacity-0 group-hover:opacity-100 text-faint hover:text-primary transition-opacity"
                                title="Copy Key Path"
                              >
                                {copiedKey === `k-${idx}` ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                              </button>
                            </div>
                          </td>
                          <td className="py-2 px-3">
                            {valData ? (
                              <div className="flex items-center gap-1 group">
                                <span className="text-amber-200/90 truncate max-w-[180px]" title={valData}>
                                  {valData}
                                </span>
                                <button
                                  onClick={() => handleCopy(valData, `v-${idx}`)}
                                  className="opacity-0 group-hover:opacity-100 text-faint hover:text-primary transition-opacity"
                                  title="Copy Value"
                                >
                                  {copiedKey === `v-${idx}` ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                                </button>
                              </div>
                            ) : (
                              <span className="text-faint italic">-</span>
                            )}
                          </td>
                          <td className="py-2 px-3 text-right whitespace-nowrap">
                            {isPersist ? (
                              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-950/80 text-red-300 border border-red-800">
                                PERSISTENCE
                              </span>
                            ) : isTamper ? (
                              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950/80 text-amber-300 border border-amber-800">
                                TAMPERING
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded text-[10px] text-faint bg-black/20 border border-subtle">
                                INFO
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

import React, { useState, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import { AnalysisEvent, NetworkSinkEntry, ProcessNode, TargetSample } from '../../types/telemetry';

export interface DroppedArtifactItem {
  path?: string;
  sha256?: string;
  size_bytes?: number;
  size?: number;
  threat?: string;
  yara_rules?: string[];
  pid?: number;
}

export interface AdvancedProcessModalProps {
  isOpen: boolean;
  onClose: () => void;
  node?: ProcessNode | null;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  droppedArtifacts?: DroppedArtifactItem[];
  sample?: TargetSample;
  osProfile?: string;
  pid?: string;
  exe?: string;
  score?: string;
  verdict?: string;
}

interface TimelineRow {
  time: string;
  type: string;
  text: string;
  sev: 'red' | 'amber' | 'slate';
}

export const AdvancedProcessModal: React.FC<AdvancedProcessModalProps> = ({
  isOpen,
  onClose,
  node,
  events = [],
  networkSinks = [],
  droppedArtifacts = [],
  sample,
  osProfile,
  pid: pidProp,
  exe: exeProp,
  score: scoreProp,
  verdict: verdictProp,
}) => {
  const [activeTab, setActiveTab] = useState<
    'events' | 'files' | 'registry' | 'network' | 'dropped' | 'debug' | 'memory' | 'static'
  >('events');
  const [sevFilter, setSevFilter] = useState<'all' | 'danger' | 'warning' | 'other'>('all');

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  useEffect(() => {
    if (isOpen) {
      setActiveTab('events');
      setSevFilter('all');
    }
  }, [isOpen, node?.pid]);

  const pidDisplay = node ? String(node.pid) : pidProp || 'N/A';
  const ppidDisplay =
    node && node.ppid !== null && node.ppid !== undefined ? String(node.ppid) : 'Root';
  const exeDisplay = node?.name || node?.exe?.split(/[\\/]/).pop() || exeProp || 'Process';
  const imagePath = node?.exe || 'Not captured';
  const cmdlineDisplay = node?.cmdline || 'Not captured';
  const numericScore =
    scoreProp !== undefined
      ? Number(scoreProp)
      : node?.risk === 'malicious'
      ? 85
      : node?.risk === 'suspicious'
      ? 50
      : 0;
  const verdictDisplay =
    verdictProp ||
    (node?.risk === 'malicious'
      ? 'Malicious activity'
      : node?.risk === 'suspicious'
      ? 'Suspicious activity'
      : 'Clean / Low Risk');

  const pidNum = node ? node.pid : pidProp ? Number(pidProp) : null;

  const procEvents = useMemo(() => {
    if (pidNum === null || Number.isNaN(pidNum)) return events;
    return events.filter((e) => e.actor?.pid === pidNum);
  }, [events, pidNum]);

  const procNetworkSinks = useMemo(() => {
    if (pidNum === null || Number.isNaN(pidNum)) return networkSinks;
    return networkSinks.filter((s) => s.pid === pidNum);
  }, [networkSinks, pidNum]);

  const fileEvents = useMemo(
    () => procEvents.filter((e) => e.category === 'file' || e.target?.type === 'file'),
    [procEvents]
  );
  const regEvents = useMemo(
    () =>
      procEvents.filter(
        (e) =>
          e.category === 'registry' ||
          e.target?.type === 'registry' ||
          (e.type && e.type.startsWith('registry:'))
      ),
    [procEvents]
  );
  const netEvents = useMemo(
    () =>
      procEvents.filter(
        (e) => e.category === 'network' || e.target?.type === 'socket' || e.target?.type === 'dns'
      ),
    [procEvents]
  );
  const memEvents = useMemo(
    () =>
      procEvents.filter(
        (e) =>
          e.category === 'memory' ||
          e.action === 'inject' ||
          (e.tags || []).some((t) => t === 'rwx' || t === 'injection')
      ),
    [procEvents]
  );
  const procDropped = useMemo(() => {
    const baseName = exeDisplay.toLowerCase();
    return droppedArtifacts.filter((art) => {
      if (art.pid !== undefined && pidNum !== null && art.pid === pidNum) return true;
      const artPath = (art.path || '').toLowerCase();
      return Boolean(baseName && artPath && (artPath.endsWith(`/${baseName}`) || artPath.endsWith(`\\${baseName}`)));
    });
  }, [droppedArtifacts, exeDisplay, pidNum]);

  const matchedSha256 = useMemo(() => {
    const fromDrop = procDropped.find((a) => a.sha256)?.sha256;
    if (fromDrop) return fromDrop;
    if (sample?.sha256 && sample.name) {
      const sName = sample.name.toLowerCase();
      const targetStr = `${node?.exe || ''} ${node?.cmdline || ''} ${node?.name || ''}`.toLowerCase();
      if (targetStr.includes(sName)) return sample.sha256;
    }
    return 'Not captured';
  }, [procDropped, sample, node]);

  const networkCount =
    procNetworkSinks.length > 0 && netEvents.length > 0
      ? Math.max(procNetworkSinks.length, netEvents.length)
      : procNetworkSinks.length + netEvents.length;

  const mapEventToRow = (ev: AnalysisEvent): TimelineRow => {
    const targetDesc =
      ev.target?.path ||
      ev.target?.domain ||
      (ev.target?.addr ? `${ev.target.addr}${ev.target.port ? `:${ev.target.port}` : ''}` : '') ||
      ev.target?.rule ||
      ev.target?.description ||
      ev.actor?.cmdline ||
      ev.actor?.exe ||
      '';
    const sev: TimelineRow['sev'] =
      ev.severity === 'malicious'
        ? 'red'
        : ev.severity === 'suspicious'
        ? 'amber'
        : 'slate';
    return {
      time: `+${(ev.relative_sec ?? 0).toFixed(2)}s`,
      type: `${ev.category.toUpperCase()}_${ev.action.toUpperCase()}`,
      text: targetDesc ? `${ev.action} → ${targetDesc}` : `${ev.category} action '${ev.action}'`,
      sev,
    };
  };

  const activeRows: TimelineRow[] = useMemo(() => {
    if (activeTab === 'files') return fileEvents.map(mapEventToRow);
    if (activeTab === 'registry') return regEvents.map(mapEventToRow);
    if (activeTab === 'memory') return memEvents.map(mapEventToRow);
    if (activeTab === 'network') {
      const sinkRows: TimelineRow[] = procNetworkSinks.map((s) => {
        const hasCrit = (s.ids_alerts || []).some((a) => a.severity === 'critical' || a.severity === 'high');
        const sev: TimelineRow['sev'] = hasCrit
          ? 'red'
          : (s.ids_alerts || []).length > 0 || s.status === 'intercepted'
          ? 'amber'
          : 'slate';
        return {
          time: `+${(s.relative_sec ?? 0).toFixed(2)}s`,
          type: `${s.type.toUpperCase()}_${s.status.toUpperCase()}`,
          text: `${s.request} → ${s.response} (${s.bytes} B)`,
          sev,
        };
      });
      const existingText = new Set(sinkRows.map((r) => r.text));
      const evRows = netEvents
        .map(mapEventToRow)
        .filter((r) => !existingText.has(r.text));
      return [...sinkRows, ...evRows];
    }
    if (activeTab === 'dropped') {
      return procDropped.map((art) => ({
        time: 'Artifact',
        type: (art.threat || 'DROPPED_FILE').toUpperCase(),
        text: `${art.path || 'unknown'} (${art.size_bytes ?? art.size ?? 0} B${art.sha256 ? ` · sha256:${art.sha256.slice(0, 16)}...` : ''})`,
        sev:
          (art.threat || '').toLowerCase() === 'malicious'
            ? 'red'
            : (art.threat || '').toLowerCase() === 'suspicious'
            ? 'amber'
            : 'slate',
      }));
    }
    if (activeTab === 'events' || activeTab === 'debug') {
      return procEvents.map(mapEventToRow);
    }
    return [];
  }, [activeTab, fileEvents, regEvents, memEvents, netEvents, procNetworkSinks, procDropped, procEvents]);

  const dangerCount = activeRows.filter((r) => r.sev === 'red').length;
  const warningCount = activeRows.filter((r) => r.sev === 'amber').length;
  const otherCount = activeRows.filter((r) => r.sev === 'slate').length;

  const visibleRows = useMemo(() => {
    if (sevFilter === 'danger') return activeRows.filter((r) => r.sev === 'red');
    if (sevFilter === 'warning') return activeRows.filter((r) => r.sev === 'amber');
    if (sevFilter === 'other') return activeRows.filter((r) => r.sev === 'slate');
    return activeRows;
  }, [activeRows, sevFilter]);

  if (!isOpen) return null;

  const ringColor =
    numericScore >= 70 ? '#e74c3c' : numericScore >= 30 ? '#f39c12' : '#2ecc71';

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="adv-proc-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[1180px] h-[720px] max-h-[92vh] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 text-[13.5px] font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-[#00b4d8]">🔍</span>
            <span id="adv-proc-modal-title">Process Detailed View</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2 truncate">
              PID: {pidDisplay} · {exeDisplay}
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        <div className="flex-1 grid grid-cols-[180px_340px_1fr] overflow-hidden min-h-0">
          {/* Sub-rail */}
          <div className="bg-[#06121f] border-r border-[#143554] p-3 flex flex-col gap-1 text-xs overflow-y-auto">
            {(
              [
                { id: 'events', label: 'Events', count: procEvents.length },
                { id: 'files', label: 'Modified files', count: fileEvents.length },
                { id: 'registry', label: 'Registry changes', count: regEvents.length },
                { id: 'network', label: 'Network activity', count: networkCount },
                { id: 'dropped', label: 'Dropped files', count: procDropped.length },
                { id: 'debug', label: 'Debug / API logs', count: procEvents.length },
                { id: 'memory', label: 'Memory dumps', count: memEvents.length },
                { id: 'static', label: 'Static info' },
              ] as const
            ).map((tab) => (
              <div
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-2 rounded cursor-pointer flex justify-between items-center transition-colors ${
                  activeTab === tab.id
                    ? 'bg-[#143554] text-[#00b4d8] font-bold'
                    : 'text-[#799ab8] hover:bg-[#0c2035] hover:text-white'
                }`}
              >
                <span>{tab.label}</span>
                {'count' in tab && tab.count !== undefined && (
                  <span className="font-mono text-[10px] bg-[#091724] px-1.5 py-0.5 rounded text-[#799ab8]">
                    {tab.count}
                  </span>
                )}
              </div>
            ))}
          </div>

          {/* Center Info Gauge */}
          <div className="bg-[#091a2b] border-r border-[#143554] p-5 flex flex-col gap-4 overflow-y-auto text-xs">
            <div className="flex items-center gap-3">
              <div
                className="w-14 h-14 rounded-full border-4 flex flex-col items-center justify-center font-bold text-white shrink-0"
                style={{ borderColor: ringColor }}
              >
                <span className="text-sm leading-none">{numericScore}</span>
                <span className="text-[8px] text-[#799ab8] uppercase">/100</span>
              </div>
              <div className="min-w-0">
                <div className="text-base font-bold text-white flex items-center gap-2 truncate">
                  <span>⚙️</span>
                  <span className="truncate">{exeDisplay}</span>
                </div>
                <div
                  className="font-bold text-[11px] uppercase tracking-wide"
                  style={{ color: ringColor }}
                >
                  {verdictDisplay}
                </div>
                <div className="text-[#799ab8] font-mono text-[10px]">
                  PID: {pidDisplay} · PPID: {ppidDisplay}
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-2.5 pt-2 border-t border-[#143554]/60">
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">Image Path</span>
                <div className="font-mono text-[11px] text-white break-all mt-0.5">
                  {imagePath}
                </div>
              </div>
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">Command Line</span>
                <div className="bg-[#06121f] p-2 rounded border border-[#143554] font-mono text-[10.5px] text-[#00b4d8] break-all select-all mt-0.5">
                  {cmdlineDisplay}
                </div>
              </div>
              <div>
                <span className="text-[#799ab8] text-[10px] uppercase font-bold">SHA256 Hash</span>
                <div className="font-mono text-[10px] text-slate-300 break-all select-all mt-0.5">
                  {matchedSha256}
                </div>
              </div>
            </div>
          </div>

          {/* Right Timeline / Static Details */}
          <div className="bg-[#0b1d30] flex flex-col overflow-hidden text-xs">
            <div className="h-10 bg-[#071524] border-b border-[#143554] px-4 flex items-center justify-between flex-shrink-0">
              <span className="font-bold text-white text-[11px] tracking-wide">
                {activeTab === 'static' ? 'PROCESS STATIC METADATA' : 'PROCESS EXECUTION TIMELINE'}
              </span>
              {activeTab !== 'static' && (
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setSevFilter((prev) => (prev === 'danger' ? 'all' : 'danger'))}
                    className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold cursor-pointer transition-opacity ${
                      sevFilter === 'danger'
                        ? 'bg-[#e74c3c]/30 border-[#e74c3c] text-white'
                        : 'bg-[#e74c3c]/20 border-[#e74c3c]/40 text-[#e74c3c]'
                    }`}
                  >
                    Danger ({dangerCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setSevFilter((prev) => (prev === 'warning' ? 'all' : 'warning'))}
                    className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold cursor-pointer transition-opacity ${
                      sevFilter === 'warning'
                        ? 'bg-[#f39c12]/30 border-[#f39c12] text-white'
                        : 'bg-[#f39c12]/20 border-[#f39c12]/40 text-[#f39c12]'
                    }`}
                  >
                    Warning ({warningCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setSevFilter((prev) => (prev === 'other' ? 'all' : 'other'))}
                    className={`px-2 py-0.5 rounded font-mono text-[10px] cursor-pointer transition-opacity ${
                      sevFilter === 'other'
                        ? 'bg-[#00b4d8]/25 border border-[#00b4d8] text-white'
                        : 'bg-[#143554] text-slate-300'
                    }`}
                  >
                    Other ({otherCount})
                  </button>
                </div>
              )}
            </div>

            <div className="flex-1 p-4 overflow-y-auto flex flex-col gap-2.5">
              {activeTab === 'static' ? (
                <div className="grid grid-cols-2 gap-3 text-[11px]">
                  <div className="p-3 rounded bg-[#0d2238] border border-[#163e63]">
                    <div className="text-[10px] text-[#799ab8] uppercase mb-1">Guest Environment</div>
                    <div className="text-white font-semibold">{osProfile || sample?.architecture || 'Unknown'}</div>
                  </div>
                  <div className="p-3 rounded bg-[#0d2238] border border-[#163e63]">
                    <div className="text-[10px] text-[#799ab8] uppercase mb-1">Execution Status</div>
                    <div className="text-white font-semibold capitalize">{node?.status || 'Unknown'}</div>
                  </div>
                  <div className="p-3 rounded bg-[#0d2238] border border-[#163e63]">
                    <div className="text-[10px] text-[#799ab8] uppercase mb-1">Spawn Offset</div>
                    <div className="text-white font-semibold">
                      {node ? `+${node.startTimeSec.toFixed(2)}s` : 'Not captured'}
                    </div>
                  </div>
                  <div className="p-3 rounded bg-[#0d2238] border border-[#163e63]">
                    <div className="text-[10px] text-[#799ab8] uppercase mb-1">Recorded Tags</div>
                    <div className="text-[#00b4d8] font-mono">
                      {node?.tags && node.tags.length > 0 ? node.tags.join(', ') : 'None'}
                    </div>
                  </div>
                </div>
              ) : visibleRows.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-12 text-[#799ab8]">
                  <div className="text-xs font-semibold text-slate-300 mb-1 font-sans">
                    No recorded events or artifacts in this category
                  </div>
                  <div className="text-[11px] text-[#799ab8] font-sans">
                    PID {pidDisplay} ({exeDisplay}) emitted 0 matching telemetry records.
                  </div>
                </div>
              ) : (
                visibleRows.map((ev, i) => (
                  <div key={i} className="p-2.5 rounded bg-[#0d2238] border border-[#163e63] flex flex-col gap-1">
                    <div className="flex justify-between items-center font-mono text-[10px]">
                      <span className="text-[#00b4d8] font-bold">{ev.time}</span>
                      <span
                        className={`px-1.5 py-0.2 rounded font-bold uppercase ${
                          ev.sev === 'red'
                            ? 'bg-[#e74c3c]/20 text-[#e74c3c]'
                            : ev.sev === 'amber'
                            ? 'bg-[#f39c12]/20 text-[#f39c12]'
                            : 'bg-slate-700/60 text-slate-300'
                        }`}
                      >
                        {ev.type}
                      </span>
                    </div>
                    <div className="text-white text-[11px] leading-snug font-sans break-all">{ev.text}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};

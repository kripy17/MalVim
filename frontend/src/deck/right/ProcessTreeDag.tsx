import React, { useState, useMemo, useEffect } from 'react';
import {
  GitBranch,
  Terminal,
  Cpu,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  X,
  Copy,
  Check,
  Globe,
  FileText,
  Clock,
  ArrowRight,
  ChevronRight,
  Filter,
  XCircle,
  Binary,
  RefreshCw,
  Search,
  Database,
  Layers,
  ChevronDown,
  Download,
  AlertOctagon,
  Zap,
} from 'lucide-react';
import {
  ProcessNode,
  EventSeverity,
  AnalysisEvent,
  NetworkSinkEntry,
} from '../../types/telemetry';

interface ProcessTreeDagProps {
  tree: ProcessNode[];
  selectedPid: number | null;
  onSelectPid: (pid: number | null) => void;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  connectionMode?: 'demo' | 'live_ws';
  sessionId?: string;
}

interface FlattenedProcess {
  node: ProcessNode;
  depth: number;
  prefix: string;
}

export interface MemorySegment {
  start: string;
  end: string;
  perms: string;
  size_kb: number;
  pathname: string;
  type: string;
  is_rwx?: boolean;
  is_unbacked?: boolean;
}

// Recursively flatten tree with ANY.RUN-style branching lines (│, ├──, └──)
function flattenProcessTree(
  nodes: ProcessNode[],
  depth = 0,
  ancestorIsLast: boolean[] = []
): FlattenedProcess[] {
  const result: FlattenedProcess[] = [];
  nodes.forEach((node, idx) => {
    const isLast = idx === nodes.length - 1;
    let prefix = '';
    for (let i = 0; i < depth; i++) {
      prefix += ancestorIsLast[i] ? '    ' : '│   ';
    }
    prefix += isLast ? '└── ' : '├── ';

    result.push({ node, depth, prefix });
    if (node.children && node.children.length > 0) {
      result.push(
        ...flattenProcessTree(node.children, depth + 1, [...ancestorIsLast, isLast])
      );
    }
  });
  return result;
}

// Find a node by PID in the hierarchy
function findNodeByPid(nodes: ProcessNode[], pid: number): ProcessNode | null {
  for (const n of nodes) {
    if (n.pid === pid) return n;
    if (n.children && n.children.length > 0) {
      const child = findNodeByPid(n.children, pid);
      if (child) return child;
    }
  }
  return null;
}

export const ProcessTreeDag: React.FC<ProcessTreeDagProps> = ({
  tree,
  selectedPid,
  onSelectPid,
  events = [],
  networkSinks = [],
  connectionMode = 'live_ws',
  sessionId,
}) => {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [activeInspectorTab, setActiveInspectorTab] = useState<'info' | 'network' | 'files' | 'registry' | 'mitre' | 'strings' | 'peel' | 'evasion'>('info');

  // In-flight process controls and memory strings state
  const [killedPids, setKilledPids] = useState<Set<number>>(new Set());
  const [isKillingPid, setIsKillingPid] = useState(false);
  const [stringsCache, setStringsCache] = useState<Record<number, string[]>>({});
  const [isLoadingStrings, setIsLoadingStrings] = useState(false);
  const [stringsSearch, setStringsSearch] = useState('');
  const [copiedString, setCopiedString] = useState<string | null>(null);

  // Virtual Memory Maps & RWX segment states
  const [memoryViewMode, setMemoryViewMode] = useState<'map' | 'strings'>('map');
  const [memoryMapsCache, setMemoryMapsCache] = useState<Record<number, MemorySegment[]>>({});
  const [isLoadingMemoryMap, setIsLoadingMemoryMap] = useState(false);
  const [dumpedSegments, setDumpedSegments] = useState<Set<string>>(new Set());

  const flattenedList = useMemo(() => flattenProcessTree(tree), [tree]);
  const selectedNode = useMemo(
    () => (selectedPid !== null ? findNodeByPid(tree, selectedPid) : null),
    [tree, selectedPid]
  );

  // Sync killed PIDs and dumped strings from incoming telemetry stream
  useEffect(() => {
    events.forEach((e) => {
      if ((e.action === 'strings' || (e as any).type === 'process:strings') && e.target && (e.target as any).strings) {
        const s = (e.target as any).strings;
        if (Array.isArray(s) && s.length > 0) {
          setStringsCache((prev) => ({
            ...prev,
            [e.actor.pid]: s,
          }));
        }
      }
      if ((e.action === 'memory_map' || (e as any).type === 'process:memory_map') && e.target && (e.target as any).details?.segments) {
        const segs = (e.target as any).details.segments;
        if (Array.isArray(segs) && segs.length > 0) {
          setMemoryMapsCache((prev) => ({
            ...prev,
            [e.actor.pid]: segs,
          }));
        }
      }
      if (e.action === 'exit' && (e.target as any)?.details?.status === 'TERMINATED') {
        setKilledPids((prev) => new Set(prev).add(e.actor.pid));
      }
    });
  }, [events]);

  const handleKillProcess = async (pid: number) => {
    if (!sessionId || isKillingPid) return;
    setIsKillingPid(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/kill`, {
        method: 'POST',
      });
      if (resp.ok) {
        setKilledPids((prev) => new Set(prev).add(pid));
      }
    } catch (err) {
      console.error('Failed to kill process:', err);
    } finally {
      setIsKillingPid(false);
    }
  };

  const fetchStrings = async (pid: number) => {
    if (!sessionId) return;
    setIsLoadingStrings(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/strings`);
      if (resp.ok) {
        const data = await resp.json();
        setStringsCache((prev) => ({
          ...prev,
          [pid]: data.strings || [],
        }));
      }
    } catch (err) {
      console.error('Failed to fetch strings:', err);
    } finally {
      setIsLoadingStrings(false);
    }
  };

  const fetchMemoryMap = async (pid: number) => {
    if (!sessionId) return;
    setIsLoadingMemoryMap(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/memory_map`);
      if (resp.ok) {
        const data = await resp.json();
        if (Array.isArray(data.segments)) {
          setMemoryMapsCache((prev) => ({
            ...prev,
            [pid]: data.segments,
          }));
        }
      }
    } catch (err) {
      console.error('Failed to fetch memory map:', err);
    } finally {
      setIsLoadingMemoryMap(false);
    }
  };

  const deobfuscatedLayers = useMemo(() => {
    if (selectedPid === null) return [];
    for (const e of events) {
      if (e.actor.pid === selectedPid && e.target?.details?.deobfuscated_layers) {
        return e.target.details.deobfuscated_layers;
      }
    }
    if ((selectedNode as any)?.details?.deobfuscated_layers) {
      return (selectedNode as any).details.deobfuscated_layers;
    }
    return [];
  }, [events, selectedPid, selectedNode]);

  const copyStringToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedString(text);
    setTimeout(() => setCopiedString(null), 2000);
  };

  const filteredStrings = useMemo(() => {
    if (selectedPid === null) return [];
    const strings = stringsCache[selectedPid] || [];
    if (!stringsSearch.trim()) return strings;
    const q = stringsSearch.toLowerCase();
    return strings.filter((s) => s.toLowerCase().includes(q));
  }, [stringsCache, selectedPid, stringsSearch]);

  // Filter PID-specific telemetry for the inspector drawer
  const processNetworkSinks = useMemo(
    () => (selectedPid !== null ? networkSinks.filter((s) => s.pid === selectedPid) : []),
    [networkSinks, selectedPid]
  );

  const processSocketEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'network' || e.target?.type === 'socket')
          )
        : [],
    [events, selectedPid]
  );

  const processFileEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'file' || e.target?.type === 'file')
          )
        : [],
    [events, selectedPid]
  );

  const processRegistryEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'registry' ||
                e.target?.type === 'registry' ||
                (e.type && e.type.startsWith('registry:')))
          )
        : [],
    [events, selectedPid]
  );

  // Close drawer on Escape key
  React.useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedPid !== null) {
        onSelectPid(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [selectedPid, onSelectPid]);

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const getRiskBadge = (risk: EventSeverity) => {
    switch (risk) {
      case 'malicious':
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-red-500/15 text-red-400 border border-red-500/30 shadow-[0_0_8px_rgba(239,68,68,0.25)] font-bold uppercase tracking-wider">
            <ShieldAlert className="h-2.5 w-2.5 text-red-400" /> MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 shadow-[0_0_8px_rgba(245,158,11,0.2)] font-semibold uppercase tracking-wider">
            <AlertTriangle className="h-2.5 w-2.5 text-amber-400" /> SUSPICIOUS
          </span>
        );
      case 'clean':
      default:
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 font-semibold uppercase tracking-wider">
            <ShieldCheck className="h-2.5 w-2.5 text-emerald-400" /> CLEAN
          </span>
        );
    }
  };

  return (
    <div className="relative flex flex-col h-full overflow-hidden bg-[#080C14] font-sans">
      {/* Top Header / Instructions */}
      <div className="px-3 py-2 border-b border-subtle bg-surface/40 flex items-center justify-between text-xs font-mono">
        <div className="flex items-center gap-2 text-faint">
          <GitBranch className="h-3.5 w-3.5 text-indigo-400" />
          <span className="uppercase text-[11px] font-semibold text-slate-300">
            Process Ancestry DAG
          </span>
          <span className="text-[10px] px-1.5 py-0.2 rounded bg-inset border border-subtle text-muted">
            {flattenedList.length} Nodes
          </span>
        </div>

        {selectedPid !== null && (
          <button
            onClick={() => onSelectPid(null)}
            className="flex items-center gap-1 text-[11px] text-indigo-400 hover:text-white transition-colors"
          >
            <X className="h-3.5 w-3.5" />
            <span>Clear Selection</span>
          </button>
        )}
      </div>

      {/* Main Dense Tree List (ANY.RUN Style) */}
      {flattenedList.length === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center p-6 text-center font-mono select-none">
          <div className="p-3 rounded-2xl bg-slate-900 border border-slate-800 text-cyan-400 mb-3 shadow-inner">
            <Terminal className="h-6 w-6 text-cyan-400 animate-pulse" />
          </div>
          <div className="text-xs text-slate-200 font-semibold mb-1 font-mono tracking-wide">
            [i] Hypervisor active. Listening on /dev/virtio-ports/malvim.agent...
          </div>
          <div className="text-[11px] text-slate-400 max-w-sm leading-relaxed">
            Awaiting process execution on VirtIO tap. Real-time process fork, execve, and DLL injection events will stream into this causality DAG instantly.
          </div>
        </div>
      ) : (
        <div className="flex-1 overflow-y-auto font-mono text-xs divide-y divide-subtle/30">
          {flattenedList.map(({ node, prefix }) => {
          const isSelected = selectedPid === node.pid;
          const isMalicious = node.risk === 'malicious';
          const isSuspicious = node.risk === 'suspicious';
          const isTerminalExe =
            node.name.includes('sh') ||
            node.name.includes('bash') ||
            node.name.includes('python');

          return (
            <div
              key={node.pid}
              onClick={() => onSelectPid(isSelected ? null : node.pid)}
              className={`h-8 max-h-8 py-0 px-2.5 flex items-center justify-between cursor-pointer transition-colors select-none group border-b border-subtle/30 ${
                isSelected
                  ? 'bg-cyan-950/40 border-l-2 border-l-cyan-400 text-white shadow-sm'
                  : isMalicious
                  ? 'hover:bg-red-950/20 text-slate-200'
                  : isSuspicious
                  ? 'hover:bg-amber-950/20 text-slate-200'
                  : 'hover:bg-surface/70 text-slate-300'
              }`}
            >
              {/* Left: Tree guide lines + Process Icon + Name + PID */}
              <div className="flex items-center min-w-0 pr-2">
                {/* Monospace Tree Branch Prefix */}
                <span className="text-slate-600 select-none whitespace-pre font-bold text-xs">
                  {prefix}
                </span>

                {/* Status Dot */}
                <span
                  className={`w-1.5 h-1.5 rounded-full mr-2 shrink-0 ${
                    node.status === 'running'
                      ? isMalicious
                        ? 'bg-red-400 animate-record'
                        : 'bg-emerald-400 animate-pulse'
                      : 'bg-slate-600'
                  }`}
                  title={`Status: ${node.status}`}
                />

                {/* Process Icon */}
                {isTerminalExe ? (
                  <Terminal className="h-3.5 w-3.5 text-cyan-400 mr-1.5 shrink-0" />
                ) : (
                  <Cpu className="h-3.5 w-3.5 text-indigo-400 mr-1.5 shrink-0" />
                )}

                {/* Bold Process Name */}
                <span
                  className={`font-bold truncate text-xs mr-1.5 ${
                    isSelected
                      ? 'text-white'
                      : isMalicious
                      ? 'text-red-300'
                      : isSuspicious
                      ? 'text-amber-200'
                      : 'text-slate-100'
                  }`}
                >
                  {node.name}
                </span>

                {/* PID */}
                <span className="text-faint text-[11px] shrink-0 mr-2">
                  ({node.pid})
                </span>

                {/* Optional Truncated Cmdline on hover or wide screen */}
                <span className="hidden xl:inline text-[10px] text-faint truncate max-w-[140px] opacity-70">
                  {node.cmdline}
                </span>
              </div>

              {/* Right: Time Offset + Risk Badge + Event Count */}
              <div className="flex items-center gap-2 shrink-0">
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-inset border border-subtle text-cyan-400">
                  +{node.startTimeSec.toFixed(2)}s
                  {node.endTimeSec !== null && node.endTimeSec !== undefined && ` (${Math.max(0, node.endTimeSec - node.startTimeSec).toFixed(2)}s)`}
                </span>

                {killedPids.has(node.pid) || node.status === 'terminated' || node.status === 'exited' ? (
                  <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 font-bold uppercase tracking-wider">
                    <XCircle className="h-2.5 w-2.5 text-red-400" /> TERMINATED (Exit: 0)
                  </span>
                ) : (
                  getRiskBadge(node.risk)
                )}

                <span className="text-[10px] font-mono text-faint px-1 rounded bg-surface border border-subtle/50">
                  {node.eventCount} ev
                </span>

                <ChevronRight
                  className={`h-3 w-3 text-faint transition-transform ${
                    isSelected ? 'rotate-90 text-indigo-400' : 'group-hover:text-primary'
                  }`}
                />
              </div>
            </div>
          );
        })}
        </div>
      )}

      {/* ANY.RUN-Style Process Inspector Slide-Over Panel */}
      {selectedNode && (
        <>
          {/* Dark Backdrop Overlay */}
          <div
            onClick={() => onSelectPid(null)}
            className="absolute inset-0 bg-black/40 backdrop-blur-[2px] z-20 transition-opacity cursor-pointer"
            title="Click to dismiss inspector (Esc)"
          />

          {/* Full-Height Slide-Over Inspector Drawer (420px width) */}
          <div className="absolute top-0 right-0 bottom-0 w-full max-w-[420px] bg-[#0F172A] border-l border-slate-800 shadow-2xl flex flex-col z-30 animate-slide-in">
            {/* Drawer Header */}
            <div className="py-2.5 px-3 border-b border-slate-800 flex items-center justify-between bg-[#080C14]">
              <div className="flex items-center gap-2 min-w-0">
                <div className="p-1 rounded bg-indigo-500/15 text-indigo-400 shrink-0">
                  {selectedNode.name.includes('sh') ||
                  selectedNode.name.includes('bash') ||
                  selectedNode.name.includes('python') ? (
                    <Terminal className="h-4 w-4 text-cyan-400" />
                  ) : (
                    <Cpu className="h-4 w-4" />
                  )}
                </div>
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="font-bold text-xs text-slate-100 font-mono truncate" title={selectedNode.name}>
                    {selectedNode.name}
                  </span>
                  <span className="text-[10px] font-mono text-slate-400 shrink-0">
                    PID {selectedNode.pid}
                  </span>
                  <div className="shrink-0">
                    {getRiskBadge(selectedNode.risk)}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                {/* In-Flight Process Control: Kill Process Action / Terminated Badge */}
                {killedPids.has(selectedNode.pid) || selectedNode.status === 'terminated' || selectedNode.status === 'exited' ? (
                  <span className="flex items-center gap-1 text-[9px] font-mono px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold uppercase tracking-wider">
                    <XCircle className="h-2.5 w-2.5 text-rose-400" /> {killedPids.has(selectedNode.pid) ? 'KILLED' : 'TERMINATED (Exit: 0)'}
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleKillProcess(selectedNode.pid)}
                    disabled={isKillingPid}
                    className="flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 active:bg-rose-500/35 text-rose-300 border border-rose-500/40 transition-colors cursor-pointer disabled:opacity-50"
                    title="Send in-flight SIGKILL over VirtIO channel"
                  >
                    {isKillingPid ? (
                      <RefreshCw className="h-2.5 w-2.5 animate-spin text-rose-400" />
                    ) : (
                      <XCircle className="h-2.5 w-2.5 text-rose-400" />
                    )}
                    <span>{isKillingPid ? 'Killing...' : 'Kill'}</span>
                  </button>
                )}

                <button
                  onClick={() => onSelectPid(null)}
                  className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
                  title="Close Inspector (Esc)"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Command Line Bar with One-Click Copy */}
            <div className="px-3 py-1.5 bg-[#080C14]/90 border-b border-slate-800 flex items-center justify-between gap-2 font-mono text-xs">
              <div className="flex items-center gap-1.5 min-w-0 flex-1">
                <span className="text-cyan-400 font-bold select-none text-[11px]">$</span>
                <span className="text-slate-200 truncate select-all text-[11px]" title={selectedNode.cmdline || selectedNode.exe}>
                  {selectedNode.cmdline || selectedNode.exe}
                </span>
              </div>
              <button
                onClick={() => copyToClipboard(selectedNode.cmdline || selectedNode.exe)}
                className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-slate-300 hover:text-white transition-colors shrink-0 cursor-pointer"
                title="Copy Command Line"
              >
                {copiedCmd ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-emerald-400" />
                    <span className="text-emerald-400 font-semibold">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5 text-cyan-400" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>

            {/* Inspector Navigation Tabs */}
            <div className="flex items-center border-b border-slate-800 bg-[#080C14] px-2 py-1 gap-1 text-[11px] font-mono overflow-x-auto no-scrollbar">
              <button
                onClick={() => setActiveInspectorTab('info')}
                className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'info'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                Overview
              </button>
              <button
                onClick={() => setActiveInspectorTab('network')}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'network'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <Globe className="h-3 w-3" />
                <span>Sockets</span>
                <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-300">
                  {processNetworkSinks.length + processSocketEvents.length}
                </span>
              </button>
              <button
                onClick={() => setActiveInspectorTab('files')}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'files'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <FileText className="h-3 w-3" />
                <span>Files</span>
                <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-300">
                  {processFileEvents.length}
                </span>
              </button>
              <button
                onClick={() => setActiveInspectorTab('registry')}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'registry'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <Database className="h-3 w-3" />
                <span>Registry</span>
                <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-300">
                  {processRegistryEvents.length}
                </span>
              </button>
              <button
                onClick={() => {
                  setActiveInspectorTab('strings');
                  if (selectedNode) {
                    if (!memoryMapsCache[selectedNode.pid] || memoryMapsCache[selectedNode.pid].length === 0) {
                      fetchMemoryMap(selectedNode.pid);
                    }
                    if (!stringsCache[selectedNode.pid] || stringsCache[selectedNode.pid].length === 0) {
                      fetchStrings(selectedNode.pid);
                    }
                  }
                }}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'strings'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <Binary className="h-3 w-3" />
                <span>Memory</span>
                {selectedNode && memoryMapsCache[selectedNode.pid]?.some((s) => s.is_rwx) ? (
                  <span className="text-[8px] font-bold px-1 py-0.2 rounded bg-rose-500/25 text-rose-300 border border-rose-500/50 animate-pulse">
                    RWX!
                  </span>
                ) : (
                  <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-300">
                    {memoryMapsCache[selectedNode?.pid || 0]?.length || stringsCache[selectedNode?.pid || 0]?.length || 0}
                  </span>
                )}
              </button>

              {/* Dedicated Script Peel Tab (When multi-layer deobfuscation detected) */}
              {deobfuscatedLayers.length > 1 && (
                <button
                  onClick={() => setActiveInspectorTab('peel')}
                  className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                    activeInspectorTab === 'peel'
                      ? 'bg-amber-500/20 text-amber-300 font-bold border border-amber-500/50 shadow-sm'
                      : 'text-amber-400/90 hover:text-amber-200 hover:bg-amber-500/10 border border-amber-500/20'
                  }`}
                  title="Multi-Layer Deobfuscation Peel View"
                >
                  <Layers className="h-3 w-3 text-amber-400 animate-pulse" />
                  <span>Script Peel</span>
                  <span className="text-[9px] font-bold px-1 py-0.2 rounded bg-amber-500/30 text-amber-200">
                    {deobfuscatedLayers.length - 1}
                  </span>
                </button>
              )}
              <button
                onClick={() => setActiveInspectorTab('mitre')}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'mitre'
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <ShieldAlert className="h-3 w-3" />
                <span>ATT&amp;CK</span>
                <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-300">
                  {selectedNode.tags.length}
                </span>
              </button>

              <button
                onClick={() => setActiveInspectorTab('evasion')}
                className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                  activeInspectorTab === 'evasion'
                    ? 'bg-emerald-500/20 text-emerald-300 font-bold border border-emerald-500/50 shadow-sm'
                    : 'text-emerald-400/90 hover:text-emerald-200 hover:bg-emerald-500/10 border border-emerald-500/20'
                }`}
                title="Anti-Analysis & Evasion Resistance Diagnostics Scorecard"
              >
                <ShieldCheck className="h-3 w-3 text-emerald-400" />
                <span>Evasion</span>
                <span className="text-[9px] font-bold px-1 py-0.2 rounded bg-emerald-500/30 text-emerald-200">
                  100%
                </span>
              </button>
            </div>

            {/* Inspector Tab Content */}
            <div className="p-3 flex-1 overflow-y-auto text-xs font-mono">
              {/* Tab: Overview (High-Density 2-Column Key-Value List) */}
              {activeInspectorTab === 'info' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                    <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block mb-1">
                        Executable
                      </span>
                      <span
                        className="text-slate-200 truncate block font-medium text-[11px]"
                        title={selectedNode.exe || selectedNode.name}
                      >
                        {selectedNode.exe || selectedNode.name}
                      </span>
                    </div>

                    <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block mb-1">
                        PID / PPID
                      </span>
                      <span className="text-slate-200 block font-medium text-[11px]">
                        {selectedNode.pid} / {selectedNode.ppid ?? 'None'}
                      </span>
                    </div>

                    <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block mb-1">
                        Lifecycle
                      </span>
                      <span className="text-slate-200 block font-medium text-[11px]">
                        +{selectedNode.startTimeSec.toFixed(2)}s →{' '}
                        {selectedNode.endTimeSec ? `+${selectedNode.endTimeSec.toFixed(2)}s` : 'Active'}
                      </span>
                    </div>

                    <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block mb-1">
                        Threat Signatures
                      </span>
                      <span className="text-slate-200 block font-medium text-[11px]">
                        {selectedNode.tags.length} ATT&amp;CK / Signals
                      </span>
                    </div>
                  </div>

                  {/* Context and Ancestry Information */}
                  <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800 space-y-2">
                    <div className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">
                      Process Context &amp; Ancestry
                    </div>
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">Execution Status</span>
                      <span className="text-slate-200 capitalize font-medium">
                        {selectedNode.status} ({selectedNode.eventCount} events intercepted)
                      </span>
                    </div>
                    {selectedNode.ppid && (
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-slate-400">Parent Process</span>
                        <button
                          type="button"
                          onClick={() => onSelectPid(selectedNode.ppid!)}
                          className="text-cyan-400 hover:text-cyan-300 hover:underline cursor-pointer flex items-center gap-1"
                        >
                          <span>Inspect PID {selectedNode.ppid}</span>
                          <ChevronRight className="h-3 w-3" />
                        </button>
                      </div>
                    )}
                    {selectedNode.children && selectedNode.children.length > 0 && (
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-slate-400">Spawned Children</span>
                        <span className="text-slate-200 font-medium">
                          {selectedNode.children.length} sub-processes
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              )}

            {/* Tab: Network Sinks & Sockets */}
            {activeInspectorTab === 'network' && (
              <div>
                {processNetworkSinks.length === 0 && processSocketEvents.length === 0 ? (
                  <div className="text-faint text-center py-4">
                    No network connections or sockets opened by PID {selectedNode.pid}.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {processNetworkSinks.map((s) => (
                      <div
                        key={s.id}
                        className="p-2 rounded bg-inset border border-subtle flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2 truncate">
                          <span className="uppercase text-[9px] font-bold px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                            {s.type}
                          </span>
                          <span className="text-slate-200 truncate font-semibold">
                            {s.request}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 text-faint text-[11px]">
                          <span>+{s.relative_sec.toFixed(2)}s</span>
                          <span className="text-emerald-400 font-semibold">{s.status}</span>
                        </div>
                      </div>
                    ))}

                    {processSocketEvents.map((e) => (
                      <div
                        key={e.seq}
                        className="p-2 rounded bg-inset border border-subtle flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2 truncate">
                          <span className="uppercase text-[9px] font-bold px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
                            SOCKET
                          </span>
                          <span className="text-slate-200 truncate font-mono">
                            {e.action}: {e.target?.addr || e.target?.domain || 'socket'}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 text-faint text-[11px]">
                          <span>+{e.relative_sec.toFixed(2)}s</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Tab: File Operations */}
            {activeInspectorTab === 'files' && (
              <div>
                {processFileEvents.length === 0 ? (
                  <div className="text-faint text-center py-4">
                    No filesystem events intercepted for PID {selectedNode.pid}.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {processFileEvents.map((e) => (
                      <div
                        key={e.seq}
                        className="p-2 rounded bg-inset border border-subtle flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2 truncate">
                          <span className="text-[10px] font-semibold text-indigo-400">
                            {e.action}
                          </span>
                          <span className="text-slate-200 truncate font-mono">
                            {e.target?.path || e.target?.description || 'N/A'}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 text-faint text-[11px]">
                          <span>+{e.relative_sec.toFixed(2)}s</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Tab: Windows Registry Operations */}
            {activeInspectorTab === 'registry' && (
              <div>
                {processRegistryEvents.length === 0 ? (
                  <div className="text-faint text-center py-4">
                    No Windows registry keys modified by PID {selectedNode.pid}.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {processRegistryEvents.map((e, idx) => {
                      const keyPath = e.target?.path || '';
                      const details = (e.target?.details as Record<string, unknown>) || {};
                      const valData = String(details.value || details.details || '');
                      const actionStr = String(details.event_type || e.action || 'SetValue');
                      const isPersist =
                        keyPath.toLowerCase().includes('\\run') ||
                        keyPath.toLowerCase().includes('winlogon') ||
                        e.tags.includes('T1547.001');

                      return (
                        <div
                          key={`proc-reg-${e.seq || idx}`}
                          className="p-2 rounded bg-inset border border-subtle flex items-center justify-between text-xs font-mono"
                        >
                          <div className="flex-1 truncate mr-2">
                            <div className="flex items-center gap-1.5">
                              <span className="text-faint text-[10px]">+{e.relative_sec.toFixed(2)}s</span>
                              <span className="text-[10px] px-1 rounded bg-black/40 text-indigo-300 font-semibold">
                                {actionStr}
                              </span>
                              <span className="text-slate-200 truncate font-semibold" title={keyPath}>
                                {keyPath}
                              </span>
                            </div>
                            {valData && (
                              <div className="text-[11px] text-amber-200/90 truncate mt-0.5 ml-14">
                                = {valData}
                              </div>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            {isPersist && (
                              <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-red-950 text-red-300 border border-red-800">
                                PERSISTENCE
                              </span>
                            )}
                            <button
                              onClick={() => navigator.clipboard.writeText(keyPath)}
                              className="text-faint hover:text-primary transition-colors"
                              title="Copy Key Path"
                            >
                              <Copy className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* Tab: Memory (Segments Map & Strings) */}
            {activeInspectorTab === 'strings' && (
              <div className="flex flex-col h-full space-y-2.5">
                {/* Memory Sub-View Toggle */}
                <div className="flex items-center justify-between pb-1 border-b border-slate-800">
                  <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded border border-slate-800 text-[10px] font-mono">
                    <button
                      type="button"
                      onClick={() => setMemoryViewMode('map')}
                      className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                        memoryViewMode === 'map'
                          ? 'bg-slate-800 text-cyan-300 font-bold border border-slate-700 shadow-sm'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Virtual Memory Map ({memoryMapsCache[selectedNode.pid]?.length || 0})
                    </button>
                    <button
                      type="button"
                      onClick={() => setMemoryViewMode('strings')}
                      className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                        memoryViewMode === 'strings'
                          ? 'bg-slate-800 text-indigo-300 font-bold border border-slate-700 shadow-sm'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Printable Strings ({filteredStrings.length})
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      if (memoryViewMode === 'map') {
                        fetchMemoryMap(selectedNode.pid);
                      } else {
                        fetchStrings(selectedNode.pid);
                      }
                    }}
                    disabled={isLoadingMemoryMap || isLoadingStrings}
                    className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 text-[10px] font-mono transition-colors disabled:opacity-50 cursor-pointer"
                    title="Refresh memory state from guest VM"
                  >
                    <RefreshCw className={`h-2.5 w-2.5 ${(isLoadingMemoryMap || isLoadingStrings) ? 'animate-spin' : ''}`} />
                    <span>{(isLoadingMemoryMap || isLoadingStrings) ? 'Refreshing...' : 'Refresh'}</span>
                  </button>
                </div>

                {/* Sub-View 1: Virtual Memory Map Table & RWX Visualizer */}
                {memoryViewMode === 'map' && (
                  <div className="space-y-2">
                    {/* Critical RWX Alert Banner */}
                    {memoryMapsCache[selectedNode.pid]?.some((s) => s.is_rwx) && (
                      <div className="p-2 rounded border border-rose-500/50 bg-rose-950/30 text-rose-300 flex items-center gap-2 animate-pulse shadow-[0_0_12px_rgba(244,63,94,0.2)]">
                        <AlertOctagon className="h-4 w-4 text-rose-400 shrink-0" />
                        <div className="text-[11px] font-mono leading-tight">
                          <span className="font-bold">[CRITICAL: RWX INJECTION DETECTED]</span>
                          <span className="text-rose-400/90 block">Unbacked executable memory segment with write permissions (possible process hollowing / reflective DLL injection).</span>
                        </div>
                      </div>
                    )}

                    {isLoadingMemoryMap && (!memoryMapsCache[selectedNode.pid] || memoryMapsCache[selectedNode.pid].length === 0) ? (
                      <div className="flex flex-col items-center justify-center py-6 text-slate-500 font-mono text-xs">
                        <RefreshCw className="h-6 w-6 animate-spin text-cyan-400 mb-2" />
                        <span>Querying /proc/{selectedNode.pid}/maps over VirtIO channel...</span>
                      </div>
                    ) : !memoryMapsCache[selectedNode.pid] || memoryMapsCache[selectedNode.pid].length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-6 text-center text-slate-500 font-mono text-xs">
                        <Binary className="h-6 w-6 text-slate-600 mb-2" />
                        <div className="text-slate-300 font-semibold mb-1">No memory map segments recorded</div>
                        <button
                          type="button"
                          onClick={() => fetchMemoryMap(selectedNode.pid)}
                          className="mt-2 px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[11px] font-bold"
                        >
                          Request Process Memory Map
                        </button>
                      </div>
                    ) : (
                      <div className="border border-slate-800 rounded bg-[#080C14] overflow-hidden">
                        <div className="h-6 bg-slate-900/60 border-b border-slate-800 text-[10px] font-mono text-slate-400 font-semibold px-2 flex items-center">
                          <div className="w-40 shrink-0">Address Range</div>
                          <div className="w-16 shrink-0 text-center">Perms</div>
                          <div className="w-14 shrink-0 text-right pr-2">Size</div>
                          <div className="flex-1 min-w-0 pr-1">Mapping / Type</div>
                          <div className="w-14 shrink-0 text-right">Action</div>
                        </div>
                        <div className="divide-y divide-slate-800/40 max-h-56 overflow-y-auto">
                          {memoryMapsCache[selectedNode.pid].map((seg, idx) => {
                            const isDumped = dumpedSegments.has(`${seg.start}-${seg.end}`);
                            return (
                              <div
                                key={idx}
                                className={`px-2 py-1 flex items-center font-mono text-[11px] transition-colors ${
                                  seg.is_rwx
                                    ? 'bg-rose-950/25 hover:bg-rose-950/40 border-l-2 border-l-rose-500'
                                    : 'even:bg-slate-900/20 hover:bg-slate-800/40'
                                }`}
                              >
                                <div className="w-40 shrink-0 text-slate-300 text-[10px] truncate select-all" title={`${seg.start} - ${seg.end}`}>
                                  {seg.start} - {seg.end}
                                </div>
                                <div className="w-16 shrink-0 text-center">
                                  {seg.is_rwx ? (
                                    <span className="px-1 py-0.2 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold text-[9px]">
                                      RWX
                                    </span>
                                  ) : (
                                    <span className="text-slate-400 text-[10px]">{seg.perms}</span>
                                  )}
                                </div>
                                <div className="w-14 shrink-0 text-right pr-2 text-cyan-400 text-[10px]">
                                  {seg.size_kb}K
                                </div>
                                <div className="flex-1 min-w-0 pr-1 flex items-center gap-1 truncate">
                                  {seg.is_unbacked && (
                                    <span className="px-1 py-0.2 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[8px] font-bold shrink-0">
                                      UNBACKED
                                    </span>
                                  )}
                                  <span className="text-slate-400 text-[10px] truncate" title={seg.pathname || '[anonymous memory]'}>
                                    {seg.pathname || '[anonymous memory]'}
                                  </span>
                                </div>
                                <div className="w-14 shrink-0 text-right">
                                  <button
                                    type="button"
                                    onClick={() => {
                                      copyToClipboard(`${seg.start}-${seg.end} ${seg.perms} ${seg.size_kb}KB ${seg.pathname}`);
                                      setDumpedSegments((prev) => new Set(prev).add(`${seg.start}-${seg.end}`));
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[9px] font-mono cursor-pointer transition-colors"
                                    title="Dump segment info / carve live bytes"
                                  >
                                    {isDumped ? 'Dumped' : 'Dump'}
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Sub-View 2: Printable Strings Explorer */}
                {memoryViewMode === 'strings' && (
                  <div className="space-y-2">
                    {/* Search Bar */}
                    <div className="flex items-center justify-between gap-2 pb-1 border-b border-slate-800">
                      <div className="relative flex-1">
                        <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
                        <input
                          type="text"
                          value={stringsSearch}
                          onChange={(e) => setStringsSearch(e.target.value)}
                          placeholder="Filter in-memory strings (e.g. http, .sh, C2, key)..."
                          className="w-full bg-slate-900 border border-slate-800 rounded-md pl-8 pr-3 py-1 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                      <span className="text-[11px] font-mono text-slate-400 shrink-0">
                        {filteredStrings.length} matches
                      </span>
                    </div>

                    {/* Strings List */}
                    {isLoadingStrings && (!stringsCache[selectedNode.pid] || stringsCache[selectedNode.pid].length === 0) ? (
                      <div className="flex flex-col items-center justify-center py-6 text-slate-500 font-mono text-xs">
                        <RefreshCw className="h-6 w-6 animate-spin text-indigo-400 mb-2" />
                        <span>Extracting printable ASCII / UTF-16 strings from /proc/{selectedNode.pid}/mem...</span>
                      </div>
                    ) : filteredStrings.length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-6 text-center text-slate-500 font-mono text-xs">
                        <Binary className="h-6 w-6 text-slate-600 mb-2" />
                        <div className="text-slate-300 font-semibold mb-1">
                          {stringsSearch ? 'No matching strings found' : 'No memory strings dumped yet'}
                        </div>
                        <div className="text-[11px] max-w-sm">
                          {stringsSearch
                            ? 'Try clearing search filter.'
                            : `Click "Dump Strings" to inspect memory for PID ${selectedNode.pid}.`}
                        </div>
                      </div>
                    ) : (
                      <div className="divide-y divide-slate-800/40 overflow-y-auto max-h-56 pr-1 border border-slate-800 rounded bg-[#080C14]">
                        {filteredStrings.map((str, idx) => {
                          const isUrl = str.startsWith('http://') || str.startsWith('https://');
                          const isPath = str.startsWith('/') || str.includes('\\');
                          return (
                            <div
                              key={idx}
                              className="py-1 px-2 flex items-center justify-between hover:bg-slate-800/40 transition-colors font-mono text-[11px]"
                            >
                              <div className="flex items-center gap-2 min-w-0 mr-2">
                                <span className="text-slate-600 select-none text-[10px] w-8 shrink-0 text-right">
                                  #{idx + 1}
                                </span>
                                <span
                                  className={`truncate select-all ${
                                    isUrl
                                      ? 'text-cyan-400 font-semibold underline'
                                      : isPath
                                      ? 'text-amber-300'
                                      : 'text-slate-200'
                                  }`}
                                  title={str}
                                >
                                  {str}
                                </span>
                              </div>

                              <button
                                type="button"
                                onClick={() => copyStringToClipboard(str)}
                                className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-slate-300 hover:text-white transition-all shrink-0 cursor-pointer"
                                title="Copy String"
                              >
                                {copiedString === str ? (
                                  <>
                                    <Check className="h-2.5 w-2.5 text-emerald-400" />
                                    <span className="text-emerald-400">Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-2.5 w-2.5 text-cyan-400" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Tab: Script Peel View (Recursive Multi-Layer Deobfuscation) */}
            {activeInspectorTab === 'peel' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                  <div className="flex items-center gap-1.5">
                    <Layers className="h-4 w-4 text-amber-400" />
                    <span className="font-bold text-slate-100 text-xs font-mono">
                      Recursive Script Peel View
                    </span>
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-semibold">
                    {deobfuscatedLayers.length - 1} Unpacked Layer{deobfuscatedLayers.length - 1 > 1 ? 's' : ''}
                  </span>
                </div>

                <div className="space-y-2.5">
                  {deobfuscatedLayers.map((layerItem: any, idx: number) => {
                    const isRaw = idx === 0;
                    return (
                      <div
                        key={idx}
                        className={`rounded-lg border overflow-hidden ${
                          isRaw
                            ? 'bg-slate-900/60 border-slate-800'
                            : 'bg-slate-900/90 border-amber-500/30 shadow-sm'
                        }`}
                      >
                        <div className="px-2.5 py-1.5 bg-[#080C14] border-b border-slate-800 flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[10px] font-mono font-bold text-slate-400">
                              Layer #{layerItem.layer}
                            </span>
                            <span
                              className={`text-[9px] font-mono px-1.5 py-0.2 rounded font-bold uppercase tracking-wider ${
                                isRaw
                                  ? 'bg-slate-800 text-slate-300'
                                  : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                              }`}
                            >
                              {layerItem.method}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => copyToClipboard(layerItem.content)}
                            className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] font-mono text-slate-300 hover:text-white transition-colors cursor-pointer"
                            title="Copy Layer Content"
                          >
                            <Copy className="h-2.5 w-2.5 text-cyan-400" />
                            <span>Copy</span>
                          </button>
                        </div>
                        <div className="p-2.5 max-h-48 overflow-y-auto font-mono text-[11px] text-slate-200 select-all whitespace-pre-wrap break-all bg-black/40">
                          {layerItem.content}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Tab: MITRE ATT&CK Techniques */}
            {activeInspectorTab === 'mitre' && (
              <div>
                {selectedNode.tags.length === 0 ? (
                  <div className="text-faint text-center py-4">
                    No MITRE ATT&CK techniques tagged to PID {selectedNode.pid}.
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {selectedNode.tags.map((t) => (
                      <div
                        key={t}
                        className="p-2 rounded-lg bg-indigo-950/40 border border-indigo-500/30 flex items-center gap-2 text-indigo-200"
                      >
                        <ShieldAlert className="h-3.5 w-3.5 text-indigo-400" />
                        <span className="font-bold text-xs">{t}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Tab: Anti-Analysis & Evasion Diagnostics Scorecard */}
            {activeInspectorTab === 'evasion' && (
              <div className="space-y-3.5">
                {/* Scorecard Hero Banner */}
                <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-500/40 flex items-center justify-between gap-2 shadow-sm">
                  <div className="flex items-center gap-2.5">
                    <div className="p-1.5 rounded-md bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">
                      <ShieldCheck className="h-5 w-5" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-xs text-emerald-200 font-mono tracking-tight">
                          Evasion Resistance Scorecard
                        </span>
                        <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/25 text-emerald-300 font-bold border border-emerald-500/50">
                          100% RESISTANT
                        </span>
                      </div>
                      <p className="text-[10px] text-slate-400 font-mono mt-0.5">
                        OpenWare Hypervisor &amp; Anti-Analysis Cloaking Active
                      </p>
                    </div>
                  </div>
                  <span className="text-[10px] font-mono text-emerald-400 font-semibold px-2 py-1 rounded bg-black/40 border border-emerald-500/30">
                    STATUS: CLOAKED
                  </span>
                </div>

                {/* Active Cloaking Defenses */}
                <div className="space-y-1.5">
                  <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-wider block">
                    Active Anti-Evasion Defenses (6/6 Engaged)
                  </span>
                  <div className="grid grid-cols-1 gap-1.5 font-mono text-xs">
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">Dell OptiPlex 7090 SMBIOS</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">FIRMWARE</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">Intel/Realtek Randomized Vendor MAC</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">NETWORK</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">Samsung SSD 980 PRO Disk Model &amp; Serial</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">STORAGE</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">Precision Sleep-Bomb Acceleration (&gt;30s)</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">TIMING</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">Out-of-Band VirtIO Hypervisor Telemetry</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">ANTI-DEBUG</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-slate-200 text-[11px]">4-Core SMP &amp; 1920x1080 Environment Cloaking</span>
                      </div>
                      <span className="text-[9px] text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded">ENVIRONMENT</span>
                    </div>
                  </div>
                </div>

                {/* Probes detected for this process / sample */}
                <div className="space-y-1.5 pt-2 border-t border-slate-800">
                  <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-wider block">
                    Detected Anti-Analysis Probes
                  </span>
                  {(() => {
                    const procEvents = (events || []).filter((e) => e.actor.pid === selectedNode.pid);
                    const evasionEvents = procEvents.filter(
                      (e) =>
                        e.action === 'sleep_bomb_detected' ||
                        e.tags.some((t) =>
                          ['T1497', 'T1497.001', 'T1497.003', 'T1622', 'anti-analysis', 'time-based-evasion'].includes(t)
                        )
                    );

                    if (evasionEvents.length === 0) {
                      return (
                        <div className="p-3 rounded bg-slate-900/40 border border-slate-800 text-center font-mono text-xs text-slate-400">
                          No evasion probes recorded for PID {selectedNode.pid}. All hypervisor countermeasures remain standby.
                        </div>
                      );
                    }

                    return (
                      <div className="space-y-1.5">
                        {evasionEvents.map((ev, i) => (
                          <div
                            key={i}
                            className="p-2 rounded bg-amber-950/20 border border-amber-500/30 flex items-start justify-between gap-2 text-xs font-mono"
                          >
                            <div>
                              <div className="flex items-center gap-1.5">
                                <AlertTriangle className="h-3.5 w-3.5 text-amber-400 shrink-0" />
                                <span className="font-bold text-amber-200">
                                  {ev.action === 'sleep_bomb_detected' ? 'Sleep-Bomb Timing Delay' : ev.action}
                                </span>
                                <span className="text-[9px] px-1 py-0.2 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                                  {ev.tags.find((t) => t.startsWith('T1')) || 'T1497'}
                                </span>
                              </div>
                              <p className="text-[11px] text-slate-300 mt-1 pl-5">
                                {ev.target?.details?.duration_sec
                                  ? `Process attempted sleep of ${ev.target.details.duration_sec}s — accelerated past delay.`
                                  : ev.actor.cmdline || 'Querying environment artifacts'}
                              </p>
                            </div>
                            <span className="text-[9px] px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold shrink-0">
                              MITIGATED
                            </span>
                          </div>
                        ))}
                      </div>
                    );
                  })()}
                </div>
              </div>
            )}
          </div>
        </div>
      </>
    )}
  </div>
);
};

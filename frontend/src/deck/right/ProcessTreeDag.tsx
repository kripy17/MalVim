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
  ZoomIn,
  ZoomOut,
  Maximize2,
} from 'lucide-react';
import {
  ProcessNode,
  EventSeverity,
  AnalysisEvent,
  NetworkSinkEntry,
} from '../../types/telemetry';
import { ProcessDetailsDrawer } from './ProcessDetailsDrawer';

export const DEMO_PROCESS_TREE: ProcessNode[] = [];

interface ProcessTreeDagProps {
  tree: ProcessNode[];
  selectedPid: number | null;
  onSelectPid: (pid: number | null) => void;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  connectionMode?: 'demo' | 'live_ws';
  sessionId?: string;
  searchQuery?: string;
  osProfile?: string;
  selectedProcessName?: string | null;
}

interface FlattenedProcess {
  node: ProcessNode;
  depth: number;
  prefix: string;
  isLast: boolean;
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

const getArtifactCounts = (
  node: ProcessNode,
  events: AnalysisEvent[] = [],
  networkSinks: NetworkSinkEntry[] = []
) => {
  if ((node as any).counters) {
    return (node as any).counters;
  }
  const nodeEvents = events.filter((e) => e.actor.pid === node.pid);
  const fileEvs = nodeEvents.filter(
    (e) => e.category === 'file' || e.target?.type === 'file'
  ).length;
  const regEvs = nodeEvents.filter(
    (e) =>
      e.category === 'registry' ||
      e.target?.type === 'registry' ||
      (e.type && e.type.startsWith('registry:'))
  ).length;
  const sinkEvs = networkSinks.filter((s) => s.pid === node.pid).length;
  const netEvs = nodeEvents.filter(
    (e) =>
      e.category === 'network' ||
      e.target?.type === 'socket' ||
      e.target?.type === 'dns'
  ).length;

  return {
    files: fileEvs,
    reg: regEvs,
    net:
      sinkEvs > 0 && netEvs > 0
        ? Math.max(sinkEvs, netEvs)
        : sinkEvs + netEvs,
  };
};

function getBinaryTypeBadge(
  node: ProcessNode,
  osProfile?: string
): { label: 'PE' | 'SH' | 'ELF'; className: string } {
  const exeLower = (node.exe || '').toLowerCase();
  const cmdLower = (node.cmdline || '').toLowerCase();
  const nameLower = (node.name || '').toLowerCase();
  const isWinOs = (osProfile || '').toLowerCase().startsWith('windows');
  const isWinBinary =
    /\.(exe|dll|sys|com|bat|ps1)(\s|$)/.test(exeLower) ||
    /\.(exe|dll|sys|com|bat|ps1)(\s|$)/.test(nameLower) ||
    /^[a-z]:\\/.test(exeLower);

  if (isWinOs || isWinBinary) {
    return {
      label: 'PE',
      className: 'bg-[#194b75] text-white',
    };
  }

  const isShellScript =
    exeLower.endsWith('/sh') ||
    exeLower.endsWith('/ash') ||
    exeLower.endsWith('/bash') ||
    exeLower.endsWith('.sh') ||
    nameLower.endsWith('.sh') ||
    nameLower === 'sh' ||
    nameLower === 'ash' ||
    nameLower === 'bash' ||
    cmdLower.includes('.sh');

  if (isShellScript) {
    return {
      label: 'SH',
      className: 'bg-[#2a3f5f] text-[#7ad7f0] border border-[#3a5d85]/60',
    };
  }

  return {
    label: 'ELF',
    className: 'bg-[#1c3b4f] text-[#5ce1e6] border border-[#2c5e7d]/60',
  };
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

    result.push({ node, depth, prefix, isLast });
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

// Check if a process node or any of its descendants belongs to the malware execution branch
function isMalwareLineage(node: ProcessNode): boolean {
  if (
    node.risk === 'malicious' ||
    node.risk === 'suspicious' ||
    (node.exe && node.exe.includes('/tmp')) ||
    (node.cmdline && node.cmdline.includes('/tmp')) ||
    (node.tags &&
      node.tags.some(
        (t) =>
          t === 'sample_root' ||
          t === 'execution:entry' ||
          t === 'payload:dropped' ||
          t === 'time-based-evasion' ||
          t === 'ransomware' ||
          t === 'injection'
      ))
  ) {
    return true;
  }
  if (node.children && node.children.length > 0) {
    return node.children.some(isMalwareLineage);
  }
  return false;
}

export const ProcessTreeDag: React.FC<ProcessTreeDagProps> = ({
  tree,
  selectedPid,
  onSelectPid,
  events = [],
  networkSinks = [],
  connectionMode = 'live_ws',
  sessionId,
  searchQuery = '',
  osProfile,
  selectedProcessName,
}) => {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [activeInspectorTab, setActiveInspectorTab] = useState<'info' | 'network' | 'files' | 'registry' | 'mitre' | 'strings' | 'peel' | 'evasion'>('info');

  // Malware Tree vs All Processes triage mode
  const [treeMode, setTreeMode] = useState<'malware' | 'all'>('malware');
  const [showSystemDaemons, setShowSystemDaemons] = useState(false);

  // In-flight process controls and memory strings state
  const [zoomLevel, setZoomLevel] = useState<number>(1.0);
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

  const effectiveTree = useMemo(() => {
    if (tree && tree.length > 0) return tree;
    return [];
  }, [tree]);

  const effectivePid = selectedPid;

  // Classify roots into Malware Tree vs Background System Daemons
  const { malwareRoots, systemRoots, sampleRootNode } = useMemo(() => {
    const mRoots: ProcessNode[] = [];
    const sRoots: ProcessNode[] = [];

    for (const root of effectiveTree) {
      if (isMalwareLineage(root)) {
        mRoots.push(root);
      } else {
        sRoots.push(root);
      }
    }

    // Fallback: If no root flagged as malware (e.g. initial start or clean sample), treat the first root as sample root
    if (mRoots.length === 0 && effectiveTree.length > 0) {
      mRoots.push(effectiveTree[0]);
      sRoots.splice(0, 1);
    }

    const sampleRoot = mRoots.length > 0 ? mRoots[0] : null;

    return {
      malwareRoots: mRoots,
      systemRoots: sRoots,
      sampleRootNode: sampleRoot,
    };
  }, [effectiveTree]);

  // Flattened lists
  const flattenedMalwareList = useMemo(() => {
    return flattenProcessTree(malwareRoots);
  }, [malwareRoots]);

  const flattenedSystemList = useMemo(() => {
    return flattenProcessTree(systemRoots);
  }, [systemRoots]);

  const displayedList = useMemo(() => {
    const baseList = treeMode === 'malware' ? flattenedMalwareList : flattenProcessTree(effectiveTree);
    if (!searchQuery || !searchQuery.trim()) return baseList;
    const q = searchQuery.toLowerCase().trim();
    return baseList.filter(
      ({ node }) =>
        node.name.toLowerCase().includes(q) ||
        String(node.pid).includes(q) ||
        (node.cmdline && node.cmdline.toLowerCase().includes(q))
    );
  }, [treeMode, flattenedMalwareList, effectiveTree, searchQuery]);

  const selectedNode = useMemo(
    () => (effectivePid !== null ? findNodeByPid(effectiveTree, effectivePid) : null),
    [effectiveTree, effectivePid]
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
      {/* Main Dense Tree List (ANY.RUN Style) */}
      {displayedList.length === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center select-none bg-[#080C14]">
          <div className="w-12 h-12 rounded-full border border-[#00b4d8]/30 bg-[#00b4d8]/10 flex items-center justify-center mb-3">
            <Terminal className="h-6 w-6 text-[#00b4d8]" />
          </div>
          <div className="text-sm font-semibold text-slate-200 mb-1.5 font-sans tracking-wide">
            Awaiting Sample Detonation
          </div>
          <div className="text-xs text-slate-400 max-w-sm leading-relaxed font-sans">
            Launch a sample or select a session from Threat Vault to observe process causality.
          </div>
        </div>
      ) : (
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Triage & Zoom Controls Strip */}
          <div className="h-8 bg-[#0b1726] border-b border-[#1a3654] flex items-center justify-between px-2 text-[11px] font-mono text-slate-400 shrink-0 gap-2 overflow-x-auto">
            {/* Left: Triage View Segments + Compact Filter Active Pill */}
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                id="btn-tree-malware-only"
                onClick={() => setTreeMode('malware')}
                className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wide transition-colors cursor-pointer border ${
                  treeMode === 'malware'
                    ? 'bg-red-500/20 text-red-300 border-red-500/50 shadow-[0_0_8px_rgba(239,68,68,0.3)]'
                    : 'bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-slate-200 hover:bg-slate-800'
                }`}
                title="Filter strictly to sample root process and its recursive descendants"
              >
                <span>🎯 Malware Tree Only</span>
                <span className="px-1 py-0.1 rounded bg-black/40 text-[9px] font-mono">
                  {flattenedMalwareList.length}
                </span>
              </button>
              <button
                type="button"
                id="btn-tree-all-procs"
                onClick={() => setTreeMode('all')}
                className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wide transition-colors cursor-pointer border ${
                  treeMode === 'all'
                    ? 'bg-[#00b4d8]/20 text-cyan-300 border-[#00b4d8]/50 shadow-[0_0_8px_rgba(0,180,216,0.3)]'
                    : 'bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-slate-200 hover:bg-slate-800'
                }`}
                title="Show all tracked processes including background daemons"
              >
                <span>🌐 All Processes</span>
                <span className="px-1 py-0.1 rounded bg-black/40 text-[9px] font-mono">
                  {flattenProcessTree(effectiveTree).length}
                </span>
              </button>
              {selectedPid !== null && (
                <div
                  id="pill-filter-active"
                  className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 text-[10px] font-mono font-bold shrink-0 animate-in fade-in"
                  title="Click ✕ to clear process filter"
                >
                  <span>🔍 PID: {selectedPid}</span>
                  {selectedProcessName && <span className="opacity-75 font-sans">({selectedProcessName})</span>}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectPid(null);
                    }}
                    className="hover:text-white hover:bg-emerald-500/30 rounded px-1 cursor-pointer transition-colors"
                  >
                    ✕
                  </button>
                </div>
              )}
            </div>

            {/* Right: Zoom controls */}
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => setZoomLevel((z) => Math.max(0.6, parseFloat((z - 0.15).toFixed(2))))}
                className="p-1 rounded hover:bg-slate-800 text-slate-300 hover:text-white transition-colors cursor-pointer"
                title="Zoom Out (-)"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="px-1.5 py-0.5 rounded bg-black/40 text-[10px] text-cyan-300 font-bold min-w-[38px] text-center tabular-nums">
                {Math.round(zoomLevel * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoomLevel((z) => Math.min(2.0, parseFloat((z + 0.15).toFixed(2))))}
                className="p-1 rounded hover:bg-slate-800 text-slate-300 hover:text-white transition-colors cursor-pointer"
                title="Zoom In (+)"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoomLevel(1.0)}
                className="flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-slate-800 text-slate-300 hover:text-white text-[10px] transition-colors cursor-pointer ml-1 border border-slate-700/60"
                title="Fit to View (Reset 100%)"
              >
                <Maximize2 className="w-3 h-3 text-[#00b4d8]" />
                <span>Fit</span>
              </button>
            </div>
          </div>

          <div
            className="proc-tree-viewport flex-1 overflow-auto p-2 flex flex-col gap-1 font-mono text-xs select-none custom-scrollbar"
            id="proc-tree-list"
            style={{
              transform: `scale(${zoomLevel})`,
              transformOrigin: 'top left',
              width: `${100 / zoomLevel}%`,
            }}
          >
          {displayedList.map(({ node, depth, isLast }) => {
            const isSelected = effectivePid === node.pid;
            const isMalicious = node.risk === 'malicious';
            const isSuspicious = node.risk === 'suspicious';
            const counts = getArtifactCounts(node, events, networkSinks);
            const binBadge = getBinaryTypeBadge(node, osProfile);
            const isSampleRoot = sampleRootNode && sampleRootNode.pid === node.pid;

            return (
              <div
                key={node.pid}
                data-pid={node.pid}
                onClick={() => onSelectPid(isSelected ? null : node.pid)}
                style={{ paddingLeft: `${Math.max(6, depth * 14)}px` }}
                className={`tree-row h-[26px] min-h-[26px] max-h-[26px] px-2 flex items-center justify-between cursor-pointer select-none transition-colors ${
                  isSelected ? 'selected' : ''
                } ${isMalicious ? 'malicious' : isSuspicious ? 'suspicious' : ''}`}
              >
                {/* Left: Branch symbol + Sample Root Badge + PID Badge + Process Name + Type Badge + Cmdline */}
                <div className="flex items-center gap-1.5 min-w-0 flex-1 overflow-hidden mr-2">
                  {depth > 0 && (
                    <span className="tree-branch-symbol text-[#3b74a6] select-none text-[11px] shrink-0 mr-0.5">
                      {isLast ? '└──' : '├──'}
                    </span>
                  )}
                  {isSampleRoot && (
                    <>
                      <span className="px-1.5 py-0.2 rounded bg-gradient-to-r from-red-600 to-rose-600 text-white font-black text-[9px] tracking-wider uppercase border border-rose-400 shrink-0 mr-1 shadow-[0_0_8px_rgba(244,63,94,0.6)]">
                        🚀 SAMPLE ROOT
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-red-500/25 text-red-300 border border-red-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                        {node.risk === 'malicious' ? 'MALICIOUS 100' : 'SUSPICIOUS 60'}
                      </span>
                    </>
                  )}
                  <span className="tree-pid-badge bg-slate-800 text-slate-300 font-mono px-1 py-0.5 rounded text-[10px] shrink-0 mr-1">
                    {node.pid}
                  </span>
                  <span className="tree-proc-name font-bold text-white text-[11px] shrink-0 mr-1.5">
                    {node.name}
                  </span>
                  <span className={`tree-badge-pe ${binBadge.className} text-[9px] font-bold px-1 py-0.2 rounded shrink-0 mr-1.5`}>
                    {binBadge.label}
                  </span>
                  {node.tags && node.tags.includes('generic') && (
                    <span
                      className="sub-tag text-[9.5px] px-1.5 py-0.2 rounded bg-[#00b4d8]/15 text-[#00b4d8] border border-[#00b4d8]/30 font-mono shrink-0 mr-1.5 cursor-pointer"
                      title="Click to filter by generic"
                    >
                      generic
                    </span>
                  )}
                  <span
                    className="tree-cmd-preview font-mono text-slate-400 text-[10.5px] truncate flex-1 opacity-80"
                    title={node.cmdline || node.exe}
                  >
                    {node.cmdline || node.exe}
                  </span>
                </div>

                {/* Right: Artifact counters */}
                <div className="tree-counters flex items-center gap-2 font-mono text-[10px] shrink-0 ml-2">
                  <span className="text-cyan-400" title="File Artifacts">📁 {counts.files}</span>
                  <span className="text-amber-400" title="Registry Artifacts">🔑 {counts.reg}</span>
                  <span className="text-rose-400" title="Network/API Sinks">⚙️ {counts.net}</span>
                </div>
              </div>
            );
          })}

          {/* Collapsible Background System Daemons in Malware Tree Mode */}
          {treeMode === 'malware' && flattenedSystemList.length > 0 && !searchQuery && (
            <div className="mt-2 pt-2 border-t border-slate-800/80">
              <button
                type="button"
                id="btn-toggle-system-daemons"
                onClick={() => setShowSystemDaemons(!showSystemDaemons)}
                className="flex items-center gap-1.5 px-2 py-1 text-[10px] font-mono font-semibold text-slate-400 hover:text-slate-200 bg-slate-900/60 hover:bg-slate-800/80 border border-slate-800 rounded transition-colors w-full cursor-pointer"
              >
                <ChevronRight className={`w-3 h-3 transition-transform ${showSystemDaemons ? 'rotate-90 text-cyan-400' : 'text-slate-500'}`} />
                <span>⚙️ Background System Daemons ({flattenedSystemList.length})</span>
              </button>
              {showSystemDaemons && (
                <div className="mt-1 flex flex-col gap-1 pl-2 opacity-80">
                  {flattenedSystemList.map(({ node, depth, isLast }) => {
                    const isSelected = effectivePid === node.pid;
                    const isMalicious = node.risk === 'malicious';
                    const isSuspicious = node.risk === 'suspicious';
                    const counts = getArtifactCounts(node, events, networkSinks);
                    const binBadge = getBinaryTypeBadge(node, osProfile);

                    return (
                      <div
                        key={`sys-${node.pid}`}
                        data-pid={node.pid}
                        onClick={() => onSelectPid(isSelected ? null : node.pid)}
                        style={{ paddingLeft: `${Math.max(6, depth * 14)}px` }}
                        className={`tree-row h-[26px] min-h-[26px] max-h-[26px] px-2 flex items-center justify-between cursor-pointer select-none transition-colors ${
                          isSelected ? 'selected' : ''
                        } ${isMalicious ? 'malicious' : isSuspicious ? 'suspicious' : ''}`}
                      >
                        <div className="flex items-center gap-1.5 min-w-0 flex-1 overflow-hidden mr-2">
                          {depth > 0 && (
                            <span className="tree-branch-symbol text-slate-600 select-none text-[11px] shrink-0 mr-0.5">
                              {isLast ? '└──' : '├──'}
                            </span>
                          )}
                          <span className="tree-pid-badge bg-slate-800 text-slate-400 font-mono px-1 py-0.5 rounded text-[10px] shrink-0 mr-1">
                            {node.pid}
                          </span>
                          <span className="tree-proc-name font-bold text-slate-300 text-[11px] shrink-0 mr-1.5">
                            {node.name}
                          </span>
                          <span className={`tree-badge-pe ${binBadge.className} text-[9px] font-bold px-1 py-0.2 rounded shrink-0 mr-1.5`}>
                            {binBadge.label}
                          </span>
                          <span
                            className="tree-cmd-preview font-mono text-slate-500 text-[10.5px] truncate flex-1 opacity-70"
                            title={node.cmdline || node.exe}
                          >
                            {node.cmdline || node.exe}
                          </span>
                        </div>
                        <div className="tree-counters flex items-center gap-2 font-mono text-[10px] shrink-0 ml-2">
                          <span className="text-cyan-400/70" title="File Artifacts">📁 {counts.files}</span>
                          <span className="text-amber-400/70" title="Registry Artifacts">🔑 {counts.reg}</span>
                          <span className="text-rose-400/70" title="Network/API Sinks">⚙️ {counts.net}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
          </div>
        </div>
      )}

      {/* Rich Process Details Drawer Overlay */}
      {selectedNode && (
        <ProcessDetailsDrawer
          node={selectedNode}
          tree={effectiveTree}
          events={events}
          networkSinks={networkSinks}
          onClose={() => onSelectPid(null)}
          onSelectPid={(pid) => onSelectPid(pid)}
          onKillPid={handleKillProcess}
          isKilled={killedPids.has(selectedNode.pid)}
        />
      )}
    </div>
  );
};

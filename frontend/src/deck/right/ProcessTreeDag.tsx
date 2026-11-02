import React, { useState, useMemo } from 'react';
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
}

interface FlattenedProcess {
  node: ProcessNode;
  depth: number;
  prefix: string;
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
  connectionMode = 'demo',
}) => {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [activeInspectorTab, setActiveInspectorTab] = useState<'info' | 'network' | 'files' | 'mitre'>('info');

  const flattenedList = useMemo(() => flattenProcessTree(tree), [tree]);
  const selectedNode = useMemo(
    () => (selectedPid !== null ? findNodeByPid(tree, selectedPid) : null),
    [tree, selectedPid]
  );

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
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 font-bold uppercase tracking-wider">
            <ShieldAlert className="h-2.5 w-2.5 text-red-400" /> MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 font-semibold uppercase tracking-wider">
            <AlertTriangle className="h-2.5 w-2.5 text-amber-400" /> SUSPICIOUS
          </span>
        );
      case 'clean':
      default:
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 uppercase tracking-wider">
            <ShieldCheck className="h-2.5 w-2.5 text-emerald-400" /> CLEAN
          </span>
        );
    }
  };

  return (
    <div className="flex flex-col h-full overflow-hidden bg-base/95 font-sans">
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
          <div className="inline-block animate-spin rounded-full h-8 w-8 border-t-2 border-b-2 border-cyan-400 mb-3" />
          <div className="text-xs text-slate-200 font-semibold mb-1">
            Awaiting guest execution...
          </div>
          <div className="text-[11px] text-faint max-w-xs leading-relaxed">
            VirtIO serial tap is listening for process lifecycle events. Spawned processes will appear in the causality DAG in real time.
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
              className={`min-h-[34px] py-1 px-3 flex items-center justify-between cursor-pointer transition-colors select-none group ${
                isSelected
                  ? 'bg-indigo-950/70 border-l-2 border-l-indigo-400 shadow-sm'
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
                </span>

                {getRiskBadge(node.risk)}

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

      {/* ANY.RUN-Style Process Inspector Drawer (Bottom Panel) */}
      {selectedNode && (
        <div className="border-t border-subtle bg-surface/95 flex flex-col max-h-[46%] min-h-[220px] shadow-2xl animate-fade-up">
          {/* Drawer Header */}
          <div className="py-2 px-3 border-b border-subtle flex items-center justify-between bg-base/80">
            <div className="flex items-center gap-2">
              <div className="p-1 rounded bg-indigo-500/15 text-indigo-400">
                <Cpu className="h-4 w-4" />
              </div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-xs text-primary font-mono">
                  {selectedNode.name}
                </span>
                <span className="text-[11px] font-mono text-faint">
                  PID {selectedNode.pid} {selectedNode.ppid ? `(PPID ${selectedNode.ppid})` : ''}
                </span>
                {getRiskBadge(selectedNode.risk)}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => onSelectPid(null)}
                className="p-1 rounded hover:bg-elevated text-faint hover:text-white transition-colors"
                title="Close Process Inspector"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Command Line Bar with One-Click Copy */}
          <div className="px-3 py-1.5 bg-inset/70 border-b border-subtle flex items-center justify-between gap-2 font-mono text-xs">
            <div className="flex items-center gap-1.5 min-w-0 flex-1">
              <span className="text-indigo-400 font-bold select-none">$</span>
              <span className="text-slate-200 truncate select-all">
                {selectedNode.cmdline || selectedNode.exe}
              </span>
            </div>
            <button
              onClick={() => copyToClipboard(selectedNode.cmdline || selectedNode.exe)}
              className="flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-elevated border border-subtle text-[11px] text-muted hover:text-white transition-colors shrink-0"
              title="Copy Command Line"
            >
              {copiedCmd ? (
                <>
                  <Check className="h-3 w-3 text-emerald-400" />
                  <span className="text-emerald-400">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3 text-indigo-400" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          {/* Inspector Navigation Tabs */}
          <div className="flex items-center border-b border-subtle bg-surface/50 px-3 py-1 gap-1 text-[11px] font-mono">
            <button
              onClick={() => setActiveInspectorTab('info')}
              className={`px-2.5 py-1 rounded transition-colors ${
                activeInspectorTab === 'info'
                  ? 'bg-indigo-600 text-white font-semibold'
                  : 'text-muted hover:text-primary hover:bg-elevated'
              }`}
            >
              Overview
            </button>
            <button
              onClick={() => setActiveInspectorTab('network')}
              className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors ${
                activeInspectorTab === 'network'
                  ? 'bg-indigo-600 text-white font-semibold'
                  : 'text-muted hover:text-primary hover:bg-elevated'
              }`}
            >
              <Globe className="h-3 w-3" />
              <span>Sockets &amp; Sinks</span>
              <span className="text-[9px] px-1 rounded bg-black/30">
                {processNetworkSinks.length + processSocketEvents.length}
              </span>
            </button>
            <button
              onClick={() => setActiveInspectorTab('files')}
              className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors ${
                activeInspectorTab === 'files'
                  ? 'bg-indigo-600 text-white font-semibold'
                  : 'text-muted hover:text-primary hover:bg-elevated'
              }`}
            >
              <FileText className="h-3 w-3" />
              <span>Files</span>
              <span className="text-[9px] px-1 rounded bg-black/30">
                {processFileEvents.length}
              </span>
            </button>
            <button
              onClick={() => setActiveInspectorTab('mitre')}
              className={`flex items-center gap-1 px-2.5 py-1 rounded transition-colors ${
                activeInspectorTab === 'mitre'
                  ? 'bg-indigo-600 text-white font-semibold'
                  : 'text-muted hover:text-primary hover:bg-elevated'
              }`}
            >
              <ShieldAlert className="h-3 w-3" />
              <span>ATT&CK</span>
              <span className="text-[9px] px-1 rounded bg-black/30">
                {selectedNode.tags.length}
              </span>
            </button>
          </div>

          {/* Inspector Tab Content */}
          <div className="p-3 flex-1 overflow-y-auto text-xs font-mono">
            {/* Tab: Overview */}
            {activeInspectorTab === 'info' && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                <div className="p-2 rounded bg-inset border border-subtle">
                  <div className="text-[10px] text-faint uppercase mb-0.5">Executable</div>
                  <div className="text-slate-200 truncate" title={selectedNode.exe}>
                    {selectedNode.exe || selectedNode.name}
                  </div>
                </div>

                <div className="p-2 rounded bg-inset border border-subtle">
                  <div className="text-[10px] text-faint uppercase mb-0.5">Process Lifecycle</div>
                  <div className="text-slate-200">
                    +{selectedNode.startTimeSec.toFixed(2)}s →{' '}
                    {selectedNode.endTimeSec ? `+${selectedNode.endTimeSec.toFixed(2)}s` : 'Active'}
                  </div>
                </div>

                <div className="p-2 rounded bg-inset border border-subtle">
                  <div className="text-[10px] text-faint uppercase mb-0.5">Status</div>
                  <div className="text-slate-200 capitalize">
                    {selectedNode.status} ({selectedNode.eventCount} total events)
                  </div>
                </div>

                <div className="p-2 rounded bg-inset border border-subtle">
                  <div className="text-[10px] text-faint uppercase mb-0.5">Parent PID</div>
                  <div className="text-slate-200">
                    {selectedNode.ppid ? selectedNode.ppid : 'None (Root Node)'}
                  </div>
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
          </div>
        </div>
      )}
    </div>
  );
};

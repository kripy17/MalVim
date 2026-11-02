import React from 'react';
import {
  GitBranch,
  Terminal,
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  X,
  ChevronRight,
  ExternalLink,
  Cpu,
} from 'lucide-react';
import { ProcessNode, EventSeverity } from '../../types/telemetry';

interface ProcessTreeDagProps {
  tree: ProcessNode[];
  selectedPid: number | null;
  onSelectPid: (pid: number | null) => void;
}

export const ProcessTreeDag: React.FC<ProcessTreeDagProps> = ({
  tree,
  selectedPid,
  onSelectPid,
}) => {
  const getRiskBadge = (risk: EventSeverity) => {
    switch (risk) {
      case 'malicious':
        return (
          <span className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-red-500/15 text-red-400 border border-red-500/30 font-semibold shadow-sm shadow-red-500/10">
            <ShieldAlert className="h-3 w-3" /> MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
            <AlertTriangle className="h-3 w-3" /> SUSPICIOUS
          </span>
        );
      case 'clean':
      default:
        return (
          <span className="flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
            <ShieldCheck className="h-3 w-3" /> CLEAN
          </span>
        );
    }
  };

  const renderProcessNode = (node: ProcessNode, depth = 0) => {
    const isSelected = selectedPid === node.pid;
    const isMalicious = node.risk === 'malicious';
    const isSuspicious = node.risk === 'suspicious';

    return (
      <div key={node.pid} className="relative flex flex-col">
        {/* Process Card */}
        <div
          onClick={() => onSelectPid(isSelected ? null : node.pid)}
          className={`cursor-pointer transition-all duration-200 rounded-xl p-3 border mb-2.5 select-none ${
            isSelected
              ? 'bg-indigo-950/40 border-indigo-500 shadow-lg shadow-indigo-500/20 ring-1 ring-indigo-500'
              : isMalicious
              ? 'bg-red-950/20 hover:bg-red-950/30 border-red-500/40 hover:border-red-500/60'
              : isSuspicious
              ? 'bg-amber-950/20 hover:bg-amber-950/30 border-amber-500/40 hover:border-amber-500/60'
              : 'bg-surface hover:bg-elevated border-subtle hover:border-strong'
          }`}
          style={{ marginLeft: `${depth * 28}px` }}
        >
          {/* Card Top: Executable Name & Risk Pill */}
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <div className="flex items-center gap-2">
              {/* Running indicator dot */}
              <span
                className={`w-2 h-2 rounded-full ${
                  node.status === 'running'
                    ? isMalicious
                      ? 'bg-red-400 animate-record'
                      : 'bg-emerald-400 animate-pulse'
                    : 'bg-slate-600'
                }`}
                title={`Process Status: ${node.status}`}
              />

              <div className="flex items-center gap-1.5 font-mono">
                <span className="font-bold text-sm text-primary">{node.name}</span>
                <span className="text-xs text-faint">PID {node.pid}</span>
                {node.ppid && (
                  <span className="text-[10px] text-faint">
                    (PPID {node.ppid})
                  </span>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2">
              {getRiskBadge(node.risk)}
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-inset border border-subtle text-muted">
                {node.eventCount} events
              </span>
            </div>
          </div>

          {/* Card Middle: Command Line */}
          <div className="font-mono text-xs text-muted truncate bg-inset/70 px-2 py-1 rounded border border-subtle/50 mb-2">
            <span className="text-indigo-400 select-none mr-1">$</span>
            {node.cmdline}
          </div>

          {/* Card Bottom: MITRE tags & timestamps */}
          <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] font-mono text-faint">
            <div className="flex flex-wrap items-center gap-1">
              {node.tags.map((t) => (
                <span
                  key={t}
                  className="px-1.5 py-0.2 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/20 text-[10px]"
                >
                  {t}
                </span>
              ))}
            </div>

            <div>
              <span>T+{node.startTimeSec.toFixed(2)}s</span>
              {node.endTimeSec && <span> → T+{node.endTimeSec.toFixed(2)}s</span>}
            </div>
          </div>
        </div>

        {/* Render Children Recursively */}
        {node.children && node.children.length > 0 && (
          <div className="relative">
            {node.children.map((child) => renderProcessNode(child, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="flex flex-col h-full overflow-hidden p-3 font-sans">
      {/* Active Filter Bar if selected */}
      {selectedPid !== null && (
        <div className="mb-3 px-3 py-1.5 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-between text-xs font-mono text-indigo-300 animate-fade-up">
          <div className="flex items-center gap-2">
            <Activity className="h-3.5 w-3.5 text-indigo-400" />
            <span>
              Filtering causality to <strong>PID {selectedPid}</strong>
            </span>
          </div>
          <button
            onClick={() => onSelectPid(null)}
            className="flex items-center gap-1 text-[11px] hover:text-white transition-colors"
          >
            <X className="h-3.5 w-3.5" />
            <span>Clear Filter</span>
          </button>
        </div>
      )}

      {/* Process Tree List */}
      <div className="flex-1 overflow-y-auto pr-1">
        <div className="text-[11px] font-mono text-faint uppercase tracking-wider mb-2 flex items-center justify-between">
          <span className="flex items-center gap-1.5">
            <GitBranch className="h-3.5 w-3.5 text-indigo-400" />
            Process Ancestry &amp; Causality DAG
          </span>
          <span>Click node to isolate events</span>
        </div>

        {tree.map((rootNode) => renderProcessNode(rootNode, 0))}
      </div>
    </div>
  );
};

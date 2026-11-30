import React, { useState, useMemo } from 'react';
import {
  GitBranch,
  ListFilter,
  Globe,
  ShieldAlert,
  Radio,
  Flame,
  Fingerprint,
  Database,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Info,
  Clock,
} from 'lucide-react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  ProcessNode,
  VerdictSummary,
  EventCategory,
} from '../../types/telemetry';
import { ProcessTreeDag, DEMO_PROCESS_TREE, findNodeByPid } from './ProcessTreeDag';
import { ProcessDetailsDrawer } from './ProcessDetailsDrawer';
import { EventTimeline } from './EventTimeline';
import { NetworkSinksView } from './NetworkSinksView';
import { AttackMatrixView } from './AttackMatrixView';
import { IocView } from './IocView';
import { RegistryView } from './RegistryView';
import { C2SinksView } from './C2SinksView';
import { SqlHuntView } from './SqlHuntView';
import { MemoryForensicsView } from './MemoryForensicsView';
import { BotnetDeckView } from './BotnetDeckView';
import { BehaviorGraphView } from './BehaviorGraphView';
import { VirtualizedTraceTable } from './VirtualizedTraceTable';
import { PanelErrorBoundary } from '../../components/common/PanelErrorBoundary';

export type CausalityTabType = 'dag' | 'events' | 'network' | 'registry' | 'iocs' | 'attack' | 'c2' | 'sql' | 'memory' | 'botnet' | 'graph' | 'trace';

interface CausalityDeckProps {
  tree: ProcessNode[];
  events: AnalysisEvent[];
  networkSinks: NetworkSinkEntry[];
  verdict: VerdictSummary;
  selectedPid: number | null;
  onSelectPid: (pid: number | null) => void;
  selectedCategory: EventCategory | 'all';
  onSelectCategory: (cat: EventCategory | 'all') => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  connectionMode?: 'demo' | 'live_ws';
  sessionId?: string;
  osProfile?: string;
  activeTab?: CausalityTabType;
  onTabChange?: (tab: CausalityTabType) => void;
  onDetonateChild?: (childData: any) => void;
  selectedProcessName?: string | null;
  sampleName?: string;
}

export const CausalityDeck: React.FC<CausalityDeckProps> = ({
  tree,
  events,
  networkSinks,
  verdict,
  selectedPid,
  onSelectPid,
  selectedCategory,
  onSelectCategory,
  searchQuery,
  onSearchChange,
  connectionMode = 'live_ws',
  sessionId,
  osProfile,
  activeTab,
  onTabChange,
  onDetonateChild,
  selectedProcessName,
  sampleName,
}) => {
  const [internalTab, setInternalTab] = useState<CausalityTabType>('dag');
  const currentTab = activeTab !== undefined ? activeTab : internalTab;
  const handleSelectTab = (t: CausalityTabType) => {
    if (onTabChange) onTabChange(t);
    else setInternalTab(t);
  };

  // Hoist process inspector to cover entire right deck when a process is selected
  const selectedNode = useMemo(() => {
    if (selectedPid === null) return null;
    return findNodeByPid(tree, selectedPid);
  }, [tree, selectedPid]);

  const [killedPids, setKilledPids] = useState<Set<number>>(new Set());
  const [isKillingPid, setIsKillingPid] = useState(false);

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

  const totalDagNodes = useMemo(() => {
    let count = 0;
    const walk = (nodes: ProcessNode[]) => {
      nodes.forEach((n) => {
        count++;
        if (n.children && n.children.length > 0) walk(n.children);
      });
    };
    if (tree && tree.length > 0) {
      walk(tree);
    }
    return count;
  }, [tree]);

  const registryCount = useMemo(() => {
    return (events || []).filter((e) => e.category === 'registry').length;
  }, [events]);

  const iocCount = useMemo(() => {
    const netCount = networkSinks?.length || 0;
    const fileCount = (events || []).filter(
      (e) => e.category === 'file' && (e.action === 'write' || e.action === 'create')
    ).length;
    return netCount + fileCount;
  }, [networkSinks, events]);

  const attackCount = useMemo(() => {
    return verdict?.mitreTechniques?.length || 0;
  }, [verdict]);

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#080C14] relative">
      {/* Process Tab Bar + Separated Search/Filter Bar - Zero Clipping Across All Tabs */}
      <div className="proc-tab-bar shrink-0 select-none flex flex-col bg-[#0a1b2d] border-b border-[var(--ar-border)]">
        {/* Row 1: All Causality & Forensic Tabs (100% visible, clean wrap) */}
        <div className="proc-tabs-left flex flex-wrap items-center gap-1 px-2.5 pt-1.5 pb-1 w-full min-w-0">
          <div
            id="tab-causality-processes"
            onClick={() => handleSelectTab('dag')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'dag' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Interactive Process Hierarchy Tree & Causality DAG"
          >
            <span className="whitespace-nowrap">Processes</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>{totalDagNodes}</span>
          </div>

          <div
            id="tab-causality-events"
            onClick={() => handleSelectTab('events')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'events' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Real-Time Guest Telemetry Event Timeline"
          >
            <span className="whitespace-nowrap">Events</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {events.length}
            </span>
          </div>

          <div
            id="tab-causality-network"
            onClick={() => handleSelectTab('network')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'network' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Network Sinks & Intercepted Connections"
          >
            <span className="whitespace-nowrap">Network</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {networkSinks.length}
            </span>
          </div>

          <div
            id="tab-causality-registry"
            onClick={() => handleSelectTab('registry')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'registry' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Windows Registry Keys, Persistence & Modifications"
          >
            <span className="whitespace-nowrap">Registry</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {registryCount}
            </span>
          </div>

          <div
            id="tab-causality-iocs"
            onClick={() => handleSelectTab('iocs')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'iocs' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Extracted Indicators of Compromise"
          >
            <span className="whitespace-nowrap">IOCs</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {iocCount}
            </span>
          </div>

          <div
            id="tab-causality-attack"
            onClick={() => handleSelectTab('attack')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'attack' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Observed MITRE ATT&CK Matrix Tactics & Techniques"
          >
            <span className="whitespace-nowrap">ATT&CK</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {attackCount}
            </span>
          </div>

          <div
            id="tab-causality-c2"
            onClick={() => handleSelectTab('c2')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'c2' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Interactive C2 Protocol Emulators & Sinks"
          >
            <span className="whitespace-nowrap">C2 Sinks</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              SIM
            </span>
          </div>

          <div
            id="tab-causality-sql"
            onClick={() => handleSelectTab('sql')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'sql' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="In-Process Columnar DuckDB Telemetry Hunting"
          >
            <span className="whitespace-nowrap">SQL Hunt</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              DuckDB
            </span>
          </div>

          <div
            id="tab-causality-memory"
            onClick={() => handleSelectTab('memory')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'memory' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="Volatility 3 Physical Memory Forensics & Introspection"
          >
            <span className="whitespace-nowrap">Memory</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              Vol3
            </span>
          </div>

          <div
            id="tab-causality-botnet"
            onClick={() => handleSelectTab('botnet')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'botnet' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="IoT Hardware & Botnet Simulation Harness (Mirai/Telnet/Gafgyt)"
          >
            <span className="whitespace-nowrap">IoT / Botnet</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              Mirai
            </span>
          </div>

          <div
            id="tab-causality-graph"
            onClick={() => handleSelectTab('graph')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'graph' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="WebGL / 2D Canvas Force-Directed Behavioral Causality Graph (Hotkey 0)"
          >
            <span className="whitespace-nowrap">Graph</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              60 FPS
            </span>
          </div>

          <div
            id="tab-causality-trace"
            onClick={() => handleSelectTab('trace')}
            className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors ${currentTab === 'trace' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
            title="100k+ Row Windowed Virtualized Telemetry Trace Table"
          >
            <span className="whitespace-nowrap">Trace</span>
            <span className="text-[9.5px] font-mono opacity-80" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              100k
            </span>
          </div>
        </div>

        {/* Row 2: Dedicated Search & Filter Strip */}
        <div className="proc-filter-right flex items-center justify-between gap-2 px-2.5 py-1 bg-[#071524] border-t border-[#143554]/60 w-full">
          <div className="flex items-center gap-2 flex-1 min-w-0">
            <input
              id="input-causality-filter"
              type="text"
              placeholder="Filter by PID or name..."
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              className="w-full max-w-[260px]"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => onSearchChange('')}
                className="text-[10px] font-mono text-slate-400 hover:text-white px-1.5 py-0.5 rounded bg-slate-800/80 cursor-pointer"
                title="Clear search filter"
              >
                Clear
              </button>
            )}
          </div>
          <label className="flex items-center gap-1.5 text-slate-400 cursor-pointer whitespace-nowrap shrink-0 text-[11px]">
            <input
              type="checkbox"
              defaultChecked
              style={{ accentColor: 'var(--ar-cyan, #00d2ff)' }}
            />
            <span>Only important</span>
          </label>
        </div>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-hidden">
        {currentTab === 'dag' && (
          <PanelErrorBoundary name="Process Tree DAG">
            <ProcessTreeDag
              tree={tree}
              selectedPid={selectedPid}
              onSelectPid={onSelectPid}
              selectedProcessName={selectedProcessName}
              events={events}
              networkSinks={networkSinks}
              connectionMode={connectionMode}
              sessionId={sessionId}
              osProfile={osProfile}
              searchQuery={searchQuery}
              sampleName={sampleName}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'events' && (
          <PanelErrorBoundary name="Events Timeline">
            <EventTimeline
              events={events}
              selectedCategory={selectedCategory}
              onSelectCategory={onSelectCategory}
              searchQuery={searchQuery}
              onSearchChange={onSearchChange}
              selectedPid={selectedPid}
              onClearPidFilter={() => onSelectPid(null)}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'network' && (
          <PanelErrorBoundary name="Network Sinks">
            <NetworkSinksView
              sinks={networkSinks}
              sessionId={sessionId}
              selectedPid={selectedPid}
              onClearPidFilter={() => onSelectPid(null)}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'registry' && (
          <PanelErrorBoundary name="Registry Activity">
            <RegistryView events={events} sessionId={sessionId} />
          </PanelErrorBoundary>
        )}
        {currentTab === 'iocs' && (
          <PanelErrorBoundary name="Forensic IOCs">
            <IocView
              sessionId={sessionId}
              events={events}
              networkSinks={networkSinks}
              onDetonateChild={onDetonateChild}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'attack' && (
          <PanelErrorBoundary name="ATT&CK Matrix">
            <AttackMatrixView verdict={verdict} events={events} />
          </PanelErrorBoundary>
        )}
        {currentTab === 'c2' && (
          <PanelErrorBoundary name="C2 Sinks">
            <C2SinksView
              sessionId={sessionId}
              networkSinks={networkSinks}
              events={events}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'sql' && (
          <PanelErrorBoundary name="SQL Hunt">
            <SqlHuntView sessionId={sessionId} selectedPid={selectedPid} />
          </PanelErrorBoundary>
        )}
        {currentTab === 'memory' && (
          <PanelErrorBoundary name="Memory Forensics">
            <MemoryForensicsView
              sessionId={sessionId}
              isReadOnly={connectionMode !== 'live_ws'}
              isLiveSession={connectionMode === 'live_ws'}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'botnet' && (
          <PanelErrorBoundary name="IoT Botnet">
            <BotnetDeckView sessionId={sessionId} osProfile={osProfile} />
          </PanelErrorBoundary>
        )}
        {currentTab === 'graph' && (
          <PanelErrorBoundary name="Behavioral Graph">
            <BehaviorGraphView
              tree={tree}
              events={events}
              networkSinks={networkSinks}
              selectedPid={selectedPid}
              onSelectPid={onSelectPid}
              sessionId={sessionId}
            />
          </PanelErrorBoundary>
        )}
        {currentTab === 'trace' && (
          <PanelErrorBoundary name="Virtualized Trace">
            <VirtualizedTraceTable
              events={events}
              selectedPid={selectedPid}
              onSelectPid={onSelectPid}
              onClearPidFilter={() => onSelectPid(null)}
            />
          </PanelErrorBoundary>
        )}
      </div>

      {/* Full-Height Slide-Over Process Details Drawer (Overlays entire CausalityDeck including outer proc-tab-bar) */}
      {selectedNode && (
        <ProcessDetailsDrawer
          node={selectedNode}
          tree={tree}
          events={events}
          networkSinks={networkSinks}
          onClose={() => onSelectPid(null)}
          onSelectPid={onSelectPid}
          onKillPid={handleKillProcess}
          isKilled={killedPids.has(selectedNode.pid)}
        />
      )}
    </div>
  );
};

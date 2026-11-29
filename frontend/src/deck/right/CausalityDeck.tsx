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
      {/* Process Tab Bar - Authentic ANY.RUN L4530 */}
      <div className="proc-tab-bar shrink-0 select-none overflow-x-auto min-w-0">
        <div className="proc-tabs-left overflow-x-auto min-w-0 flex-1">
          <div
            id="tab-causality-processes"
            onClick={() => handleSelectTab('dag')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'dag' ? 'active' : ''}`}
            title="Interactive Process Hierarchy Tree & Causality DAG"
          >
            <span className="whitespace-nowrap">Processes</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>{totalDagNodes}</span>
          </div>

          <div
            onClick={() => handleSelectTab('events')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'events' ? 'active' : ''}`}
            title="Real-Time Guest Telemetry Event Timeline"
          >
            <span className="whitespace-nowrap">Events</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {events.length}
            </span>
          </div>

          <div
            id="tab-causality-network"
            onClick={() => handleSelectTab('network')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'network' ? 'active' : ''}`}
            title="Network Sinks & Intercepted Connections"
          >
            <span className="whitespace-nowrap">Network</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {networkSinks.length}
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('registry')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'registry' ? 'active' : ''}`}
            title="Windows Registry Keys, Persistence & Modifications"
          >
            <span className="whitespace-nowrap">Registry</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {registryCount}
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('iocs')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'iocs' ? 'active' : ''}`}
            title="Extracted Indicators of Compromise"
          >
            <span className="whitespace-nowrap">IOCs</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {iocCount}
            </span>
          </div>

          <div
            id="tab-causality-attack"
            onClick={() => handleSelectTab('attack')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'attack' ? 'active' : ''}`}
            title="Observed MITRE ATT&CK Matrix Tactics & Techniques"
          >
            <span className="whitespace-nowrap">ATT&CK</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {attackCount}
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('c2')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'c2' ? 'active' : ''}`}
            title="Interactive C2 Protocol Emulators & Sinks"
          >
            <span className="whitespace-nowrap">C2 Sinks</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              SIM
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('sql')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'sql' ? 'active' : ''}`}
            title="In-Process Columnar DuckDB Telemetry Hunting"
          >
            <span className="whitespace-nowrap">SQL Hunt</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              DuckDB
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('memory')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'memory' ? 'active' : ''}`}
            title="Volatility 3 Physical Memory Forensics & Introspection"
          >
            <span className="whitespace-nowrap">Memory</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              Vol3
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('botnet')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'botnet' ? 'active' : ''}`}
            title="IoT Hardware & Botnet Simulation Harness (Mirai/Telnet/Gafgyt)"
          >
            <span className="whitespace-nowrap">IoT / Botnet</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              Mirai
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('graph')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'graph' ? 'active' : ''}`}
            title="WebGL / 2D Canvas Force-Directed Behavioral Causality Graph (Hotkey 0)"
          >
            <span className="whitespace-nowrap">Graph</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              60 FPS
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('trace')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'trace' ? 'active' : ''}`}
            title="100k+ Row Windowed Virtualized Telemetry Trace Table"
          >
            <span className="whitespace-nowrap">Trace</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              100k
            </span>
          </div>
        </div>

        <div className="proc-filter-right shrink-0 justify-end">
          <input
            type="text"
            placeholder="Filter by PID or name"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
          />
          <label className="flex items-center gap-1.5 text-slate-400 cursor-pointer whitespace-nowrap shrink-0">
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
            <MemoryForensicsView sessionId={sessionId} />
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

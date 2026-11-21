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
import { ProcessTreeDag, DEMO_PROCESS_TREE } from './ProcessTreeDag';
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
}) => {
  const [internalTab, setInternalTab] = useState<CausalityTabType>('dag');
  const currentTab = activeTab !== undefined ? activeTab : internalTab;
  const handleSelectTab = (t: CausalityTabType) => {
    if (onTabChange) onTabChange(t);
    else setInternalTab(t);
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

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#080C14]">
      {/* Process Tab Bar - Authentic ANY.RUN L4530 */}
      <div className="proc-tab-bar shrink-0 select-none">
        <div className="proc-tabs-left overflow-x-auto min-w-0 flex-1">
          <div
            onClick={() => handleSelectTab('dag')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'dag' ? 'active' : ''}`}
          >
            <span className="whitespace-nowrap">Processes</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>{totalDagNodes}</span>
          </div>

          <div
            onClick={() => handleSelectTab('events')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'events' ? 'active' : ''}`}
          >
            <span className="whitespace-nowrap">Browser Data</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {events.length}
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('network')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'network' ? 'active' : ''}`}
          >
            <span className="whitespace-nowrap">Actions</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              {networkSinks.length}
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('c2')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'c2' ? 'active' : ''}`}
          >
            <span className="whitespace-nowrap">C2 Sinks</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
              SIM
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('sql')}
            className={`ptab whitespace-nowrap shrink-0 ${currentTab === 'sql' ? 'active' : ''}`}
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
              events={events}
              networkSinks={networkSinks}
              connectionMode={connectionMode}
              sessionId={sessionId}
              osProfile={osProfile}
              searchQuery={searchQuery}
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
    </div>
  );
};

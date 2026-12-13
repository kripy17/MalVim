import React, { useState, useMemo, useRef, useEffect } from 'react';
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

  const [showForensicsMenu, setShowForensicsMenu] = useState(false);
  const forensicsMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onOutside = (e: MouseEvent) => {
      if (forensicsMenuRef.current && !forensicsMenuRef.current.contains(e.target as Node)) {
        setShowForensicsMenu(false);
      }
    };
    document.addEventListener('mousedown', onOutside);
    return () => document.removeEventListener('mousedown', onOutside);
  }, []);

  const isWindowsOs = useMemo(() => String(osProfile || '').toLowerCase().includes('win'), [osProfile]);
  const showRegistryTab = isWindowsOs || registryCount > 0;
  const secondaryTabs: Array<{ id: CausalityTabType; label: string; title: string }> = [
    { id: 'memory', label: 'Memory Vol3', title: 'Volatility 3 Memory Forensics & Introspection' },
    { id: 'sql', label: 'SQL Hunt', title: 'In-Process Columnar DuckDB Telemetry Hunting' },
    { id: 'c2', label: 'C2 Sinks', title: 'Interactive C2 Protocol Emulators & Sinks' },
    { id: 'graph', label: 'Graph', title: 'Force-Directed Behavioral Causality Graph' },
    { id: 'trace', label: 'Trace', title: 'Virtualized Telemetry Trace Table' },
    { id: 'botnet', label: 'IoT / Botnet', title: 'IoT Hardware & Botnet Simulation Harness' },
  ];
  const activeSecondary = secondaryTabs.find((t) => t.id === currentTab);

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#080C14] relative">
      {/* Process Tab Bar (Single Row) + Slim Search Strip */}
      <div className="proc-tab-bar shrink-0 select-none flex flex-col bg-[#0a1b2d] border-b border-[var(--ar-border)]">
        {/* Row 1: Single-Row Primary Forensic Tabs + Deep Forensics Dropdown */}
        <div className="proc-tabs-left flex flex-nowrap items-center justify-between gap-1 px-2 pt-1.5 pb-1 w-full min-w-0">
          <div className="flex flex-nowrap items-center gap-1 overflow-x-auto no-scrollbar min-w-0">
            <button
              type="button"
              id="tab-causality-processes"
              onClick={() => handleSelectTab('dag')}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'dag' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
              title="Interactive Process Hierarchy Tree & Causality DAG"
            >
              <span>Processes</span>
              <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>{totalDagNodes}</span>
            </button>

            <button
              type="button"
              id="tab-causality-events"
              onClick={() => handleSelectTab('events')}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'events' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
              title="Real-Time Guest Telemetry Event Timeline"
            >
              <span>Events</span>
              <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
                {events.length}
              </span>
            </button>

            <button
              type="button"
              id="tab-causality-network"
              onClick={() => handleSelectTab('network')}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'network' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
              title="Network Sinks & Intercepted Connections"
            >
              <span>Network</span>
              <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
                {networkSinks.length}
              </span>
            </button>

            {showRegistryTab && (
              <button
                type="button"
                id="tab-causality-registry"
                onClick={() => handleSelectTab('registry')}
                className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'registry' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
                title="Windows Registry Keys, Persistence & Modifications"
              >
                <span>Registry</span>
                <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
                  {registryCount}
                </span>
              </button>
            )}

            <button
              type="button"
              id="tab-causality-iocs"
              onClick={() => handleSelectTab('iocs')}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'iocs' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
              title="Extracted Indicators of Compromise"
            >
              <span>IOCs</span>
              <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
                {iocCount}
              </span>
            </button>

            <button
              type="button"
              id="tab-causality-attack"
              onClick={() => handleSelectTab('attack')}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer ${currentTab === 'attack' ? 'active bg-[#00d2ff]/12' : 'hover:bg-white/5'}`}
              title="Observed MITRE ATT&CK Matrix Tactics & Techniques"
            >
              <span>ATT&amp;CK</span>
              <span className="text-[10px] font-mono" style={{ color: 'var(--ar-cyan, #00d2ff)' }}>
                {attackCount}
              </span>
            </button>
          </div>

          <div className="relative shrink-0" ref={forensicsMenuRef}>
            <button
              type="button"
              id="btn-causality-forensics-menu"
              onClick={() => setShowForensicsMenu((v) => !v)}
              className={`ptab whitespace-nowrap shrink-0 px-2 py-0.5 rounded-t transition-colors cursor-pointer flex items-center gap-1 ${
                activeSecondary ? 'active bg-[#00d2ff]/12 text-cyan-300' : 'hover:bg-white/5'
              }`}
              title="Open Memory Vol3, SQL Hunt, C2 Sinks, Graph, Trace, or IoT / Botnet view"
            >
              <span>{activeSecondary ? activeSecondary.label : 'Forensics'}</span>
              <ChevronDown className={`w-3 h-3 transition-transform ${showForensicsMenu ? 'rotate-180' : ''}`} />
            </button>
            {showForensicsMenu && (
              <div
                id="menu-causality-forensics"
                className="absolute right-0 top-full mt-1 w-44 bg-[#030712] border border-cyan-500/40 rounded-xl shadow-2xl py-1 z-50 flex flex-col font-mono text-[11px]"
              >
                {secondaryTabs.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    id={`tab-causality-${t.id}`}
                    onClick={() => {
                      handleSelectTab(t.id);
                      setShowForensicsMenu(false);
                    }}
                    className={`px-3 py-1.5 text-left flex items-center justify-between cursor-pointer hover:bg-[#0c1f33] ${
                      currentTab === t.id ? 'text-cyan-300 font-bold bg-[#0c1f33]/60' : 'text-slate-200'
                    }`}
                    title={t.title}
                  >
                    <span>{t.label}</span>
                  </button>
                ))}
              </div>
            )}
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

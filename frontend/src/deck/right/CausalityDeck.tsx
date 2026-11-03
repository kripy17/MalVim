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
} from 'lucide-react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  ProcessNode,
  VerdictSummary,
  EventCategory,
} from '../../types/telemetry';
import { ProcessTreeDag } from './ProcessTreeDag';
import { EventTimeline } from './EventTimeline';
import { NetworkSinksView } from './NetworkSinksView';
import { AttackMatrixView } from './AttackMatrixView';
import { IocView } from './IocView';
import { RegistryView } from './RegistryView';

export type CausalityTabType = 'dag' | 'events' | 'network' | 'registry' | 'iocs' | 'attack';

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
  activeTab?: CausalityTabType;
  onTabChange?: (tab: CausalityTabType) => void;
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
  activeTab,
  onTabChange,
}) => {
  const [internalTab, setInternalTab] = useState<CausalityTabType>('dag');
  const currentTab = activeTab !== undefined ? activeTab : internalTab;
  const handleSelectTab = (t: CausalityTabType) => {
    if (onTabChange) onTabChange(t);
    else setInternalTab(t);
  };

  const iocCount = useMemo(() => {
    const netCount = networkSinks.length;
    const fileCount = events.filter(
      (e) => e.category === 'file' && (e.action === 'write' || e.action === 'create')
    ).length;
    return netCount + fileCount > 0 ? netCount + fileCount : 1;
  }, [networkSinks, events]);

  const registryCount = useMemo(() => {
    return events.filter(
      (e) =>
        e.category === 'registry' ||
        e.category === 'memory' ||
        e.target?.type === 'registry' ||
        e.target?.type === 'memory' ||
        (e.type && (e.type.startsWith('registry:') || e.type.startsWith('memory:')))
    ).length;
  }, [events]);

  return (
    <div className="panel flex flex-col h-full overflow-hidden bg-base/90 border border-subtle">
      {/* Tabs Header */}
      <div className="py-1.5 px-2.5 border-b border-subtle bg-surface/60 flex items-center justify-between gap-1 overflow-x-auto no-scrollbar">
        <div className="flex items-center gap-1 font-mono text-xs whitespace-nowrap">
          <button
            onClick={() => handleSelectTab('dag')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'dag'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>Process DAG</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">1</kbd>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/40 text-faint">
              {tree.length > 0 ? (tree[0].children ? tree[0].children.length + 2 : 1) : 0}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('events')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'events'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <ListFilter className="h-3.5 w-3.5" />
            <span>Telemetry</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">2</kbd>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/40 text-faint">
              {events.length}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('network')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'network'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            <span>Network</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">3</kbd>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/40 text-faint">
              {networkSinks.length}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('registry')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'registry'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Database className="h-3.5 w-3.5 text-indigo-400" />
            <span>Registry</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">4</kbd>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/40 text-faint">
              {registryCount}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('iocs')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'iocs'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Fingerprint className="h-3.5 w-3.5 text-cyan-400" />
            <span>IOCs</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">5</kbd>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/40 text-faint">
              {iocCount}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('attack')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-all text-xs ${
              currentTab === 'attack'
                ? 'bg-red-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>MITRE</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/30 opacity-70">6</kbd>
            <span
              className={`text-[10px] px-1 py-0.2 rounded font-bold ${
                verdict.verdict === 'MALICIOUS'
                  ? 'bg-red-950 text-red-200'
                  : 'bg-amber-950 text-amber-200'
              }`}
            >
              {verdict.score}
            </span>
          </button>
        </div>

        {/* Live Event Stream Indicator */}
        <div className="hidden xl:flex items-center gap-1.5 text-[11px] font-mono text-faint">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          <span className="text-cyan-400 font-medium">VirtIO Tap</span>
        </div>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-hidden">
        {currentTab === 'dag' && (
          <ProcessTreeDag
            tree={tree}
            selectedPid={selectedPid}
            onSelectPid={onSelectPid}
            events={events}
            networkSinks={networkSinks}
            connectionMode={connectionMode}
            sessionId={sessionId}
          />
        )}
        {currentTab === 'events' && (
          <EventTimeline
            events={events}
            selectedCategory={selectedCategory}
            onSelectCategory={onSelectCategory}
            searchQuery={searchQuery}
            onSearchChange={onSearchChange}
            selectedPid={selectedPid}
            onClearPidFilter={() => onSelectPid(null)}
          />
        )}
        {currentTab === 'network' && (
          <NetworkSinksView sinks={networkSinks} sessionId={sessionId} />
        )}
        {currentTab === 'registry' && (
          <RegistryView events={events} sessionId={sessionId} />
        )}
        {currentTab === 'iocs' && (
          <IocView
            sessionId={sessionId}
            events={events}
            networkSinks={networkSinks}
          />
        )}
        {currentTab === 'attack' && <AttackMatrixView verdict={verdict} events={events} />}
      </div>
    </div>
  );
};

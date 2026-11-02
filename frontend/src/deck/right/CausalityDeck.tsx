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
}

type TabType = 'dag' | 'events' | 'network' | 'registry' | 'iocs' | 'attack';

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
  connectionMode = 'demo',
  sessionId,
}) => {
  const [activeTab, setActiveTab] = useState<TabType>('dag');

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
      <div className="py-2 px-3 border-b border-subtle bg-surface/60 flex items-center justify-between gap-2 overflow-x-auto">
        <div className="flex items-center gap-1 font-mono text-xs">
          <button
            onClick={() => setActiveTab('dag')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'dag'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>Process DAG</span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/30 opacity-80">
              {tree.length > 0 ? (tree[0].children ? tree[0].children.length + 2 : 1) : 0}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('events')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'events'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <ListFilter className="h-3.5 w-3.5" />
            <span>Telemetry Feed</span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/30 opacity-80">
              {events.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('network')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'network'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            <span>Network Sinks</span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/30 opacity-80">
              {networkSinks.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('registry')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'registry'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Database className="h-3.5 w-3.5 text-indigo-400" />
            <span>Registry</span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/30 opacity-80">
              {registryCount}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('iocs')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'iocs'
                ? 'bg-indigo-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <Fingerprint className="h-3.5 w-3.5 text-cyan-400" />
            <span>IOCs</span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-black/30 opacity-80">
              {iocCount}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('attack')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-colors ${
              activeTab === 'attack'
                ? 'bg-red-600 text-white font-semibold shadow-sm'
                : 'text-muted hover:text-primary hover:bg-elevated'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>MITRE &amp; Verdict</span>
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
        <div className="hidden lg:flex items-center gap-1.5 text-[11px] font-mono text-faint">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          <span className="text-cyan-400 font-medium">VirtIO Tap Active</span>
        </div>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-hidden">
        {activeTab === 'dag' && (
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
        {activeTab === 'events' && (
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
        {activeTab === 'network' && (
          <NetworkSinksView sinks={networkSinks} sessionId={sessionId} />
        )}
        {activeTab === 'registry' && (
          <RegistryView events={events} sessionId={sessionId} />
        )}
        {activeTab === 'iocs' && (
          <IocView
            sessionId={sessionId}
            events={events}
            networkSinks={networkSinks}
          />
        )}
        {activeTab === 'attack' && <AttackMatrixView verdict={verdict} events={events} />}
      </div>
    </div>
  );
};

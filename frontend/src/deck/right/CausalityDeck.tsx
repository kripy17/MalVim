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
  activeTab,
  onTabChange,
  onDetonateChild,
}) => {
  const [internalTab, setInternalTab] = useState<CausalityTabType>('dag');
  const [isBlindSpotsExpanded, setIsBlindSpotsExpanded] = useState(false);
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
    walk(tree);
    return count;
  }, [tree]);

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
    <div className="flex flex-col h-full overflow-hidden bg-[#0F172A] border border-slate-800/80 rounded-xl shadow-xl">
      {/* Tabs Header - Fixed 36px (h-9) with no scrollbar */}
      <div className="h-9 max-h-9 px-2 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-1 overflow-x-auto no-scrollbar shrink-0 select-none">
        <div className="flex items-center gap-1 font-mono text-xs whitespace-nowrap">
          <button
            onClick={() => handleSelectTab('dag')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'dag'
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <GitBranch className="h-3 w-3 text-cyan-400" />
            <span>Process DAG</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">1</kbd>
            <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
              {totalDagNodes}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('events')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'events'
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <ListFilter className="h-3 w-3 text-indigo-400" />
            <span>Telemetry</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">2</kbd>
            <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
              {events.length}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('network')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'network'
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Globe className="h-3 w-3 text-cyan-400" />
            <span>Network</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">3</kbd>
            <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
              {networkSinks.length}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('registry')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'registry'
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Database className="h-3 w-3 text-amber-400" />
            <span>Registry</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">4</kbd>
            <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
              {registryCount}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('iocs')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'iocs'
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <Fingerprint className="h-3 w-3 text-cyan-400" />
            <span>IOCs</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">5</kbd>
            <span className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">
              {iocCount}
            </span>
          </button>

          <button
            onClick={() => handleSelectTab('attack')}
            className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] transition-all cursor-pointer ${
              currentTab === 'attack'
                ? 'bg-slate-800 text-rose-300 font-semibold border border-rose-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
            }`}
          >
            <ShieldAlert className="h-3 w-3 text-rose-400" />
            <span>MITRE</span>
            <kbd className="text-[9px] px-1 py-0.2 rounded bg-black/40 text-slate-400">6</kbd>
            <span
              className={`text-[9px] px-1.5 py-0.2 rounded font-bold ${
                verdict.verdict === 'MALICIOUS'
                  ? 'bg-rose-950/80 text-rose-300 border border-rose-800/80'
                  : verdict.verdict === 'SUSPICIOUS'
                  ? 'bg-amber-950/80 text-amber-300 border border-amber-800/80'
                  : 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/80'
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

      {/* Coverage Blind-Spot Diagnostic Strip (Step 4) */}
      {verdict?.blind_spots && verdict.blind_spots.length > 0 && (
        <div className="border-b border-amber-500/30 bg-amber-950/20 px-3 py-1.5 transition-all font-mono select-none">
          <div
            onClick={() => setIsBlindSpotsExpanded(!isBlindSpotsExpanded)}
            className="flex items-center justify-between cursor-pointer group"
          >
            <div className="flex items-center gap-2 overflow-x-auto no-scrollbar py-0.5">
              <div className="flex items-center gap-1.5 text-amber-400 font-bold text-[11px] shrink-0">
                <AlertTriangle className="h-3.5 w-3.5 animate-pulse" />
                <span>Coverage Blind Spots ({verdict.blind_spots.length})</span>
              </div>

              <div className="flex items-center gap-1.5">
                {verdict.blind_spots.map((bs, idx) => (
                  <span
                    key={idx}
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-medium border shrink-0 ${
                      bs.type === 'c2_sink_simulated'
                        ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                        : bs.type === 'short_execution_window'
                        ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                        : 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                    }`}
                  >
                    {bs.type === 'c2_sink_simulated' ? (
                      <Info className="h-2.5 w-2.5" />
                    ) : bs.type === 'short_execution_window' ? (
                      <Clock className="h-2.5 w-2.5" />
                    ) : (
                      <AlertTriangle className="h-2.5 w-2.5" />
                    )}
                    <span>{bs.title}</span>
                  </span>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-1 text-[10px] text-slate-400 group-hover:text-amber-300 shrink-0 ml-2">
              <span className="hidden sm:inline">{isBlindSpotsExpanded ? 'Collapse' : 'Details'}</span>
              {isBlindSpotsExpanded ? (
                <ChevronUp className="h-3 w-3" />
              ) : (
                <ChevronDown className="h-3 w-3" />
              )}
            </div>
          </div>

          {/* Expanded Drawer Details */}
          {isBlindSpotsExpanded && (
            <div className="mt-2 pt-2 border-t border-amber-500/20 grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-sans">
              {verdict.blind_spots.map((bs, idx) => (
                <div
                  key={idx}
                  className="p-2.5 rounded-lg bg-[#080C14]/90 border border-slate-800 text-slate-300 flex flex-col justify-between"
                >
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-mono font-bold text-slate-100 flex items-center gap-1">
                        <AlertTriangle className="h-3 w-3 text-amber-400" />
                        {bs.title}
                      </span>
                      {bs.impact && (
                        <span
                          className={`text-[9px] font-mono px-1.5 py-0.2 rounded font-bold uppercase ${
                            bs.impact === 'High'
                              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                              : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                          }`}
                        >
                          {bs.impact} Impact
                        </span>
                      )}
                    </div>
                    <p className="text-slate-400 text-xs leading-relaxed">{bs.description}</p>
                  </div>

                  {bs.remediation && (
                    <div className="mt-2 pt-1.5 border-t border-slate-800/80 text-[10px] font-mono text-cyan-300">
                      <strong className="text-slate-400 uppercase tracking-wider">Fix: </strong>
                      {bs.remediation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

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
            onDetonateChild={onDetonateChild}
          />
        )}
        {currentTab === 'attack' && <AttackMatrixView verdict={verdict} events={events} />}
      </div>
    </div>
  );
};

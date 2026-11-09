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
        <div className="proc-tabs-left">
          <div
            onClick={() => handleSelectTab('dag')}
            className={`ptab ${currentTab === 'dag' ? 'active' : ''}`}
          >
            <span>Processes</span>
            <span style={{ color: 'var(--ar-cyan, #00d2ff)' }}>{totalDagNodes}</span>
          </div>

          <div
            onClick={() => handleSelectTab('events')}
            className={`ptab ${currentTab === 'events' ? 'active' : ''}`}
          >
            <span>Browser Data</span>
            <span style={{ background: '#f1c40f', color: '#000', fontSize: '9px', padding: '1px 4px', borderRadius: '2px', fontWeight: 700 }}>
              0 new
            </span>
          </div>

          <div
            onClick={() => handleSelectTab('network')}
            className={`ptab ${currentTab === 'network' ? 'active' : ''}`}
          >
            <span>Actions</span>
            <span style={{ background: '#f1c40f', color: '#000', fontSize: '9px', padding: '1px 4px', borderRadius: '2px', fontWeight: 700 }}>
              5 beta
            </span>
          </div>
        </div>

        <div className="proc-filter-right">
          <input
            type="text"
            placeholder="Filter by PID or name"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
          />
          <label className="flex items-center gap-1.5 text-slate-400 cursor-pointer">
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
          <ProcessTreeDag
            tree={tree}
            selectedPid={selectedPid}
            onSelectPid={onSelectPid}
            events={events}
            networkSinks={networkSinks}
            connectionMode={connectionMode}
            sessionId={sessionId}
            searchQuery={searchQuery}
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

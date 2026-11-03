import React, { useState, useMemo } from 'react';
import {
  ShieldAlert,
  Flame,
  Key,
  ExternalLink,
  X,
  Copy,
  Check,
  Search,
  Layers,
  Activity,
  Terminal,
  FileCode,
  Cpu,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { VerdictSummary, AnalysisEvent, CapaCapabilityMatch } from '../../types/telemetry';

interface AttackMatrixViewProps {
  verdict: VerdictSummary;
  events?: AnalysisEvent[];
}

interface MatrixTechniqueDef {
  id: string;
  name: string;
  tactic: string;
  description?: string;
  weight?: number;
}

interface MatrixTacticDef {
  id: string;
  name: string;
  techniques: MatrixTechniqueDef[];
}

const MITRE_TACTICS: MatrixTacticDef[] = [
  {
    id: 'TA0001',
    name: 'Initial Access',
    techniques: [
      { id: 'T1566', name: 'Phishing', tactic: 'Initial Access' },
      { id: 'T1190', name: 'Exploit Public-Facing App', tactic: 'Initial Access' },
      { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
      { id: 'T1189', name: 'Drive-by Compromise', tactic: 'Initial Access' },
    ],
  },
  {
    id: 'TA0002',
    name: 'Execution',
    techniques: [
      { id: 'T1059', name: 'Command & Scripting Interpreter', tactic: 'Execution' },
      { id: 'T1059.004', name: 'Unix Shell', tactic: 'Execution' },
      { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution' },
      { id: 'T1204', name: 'User Execution', tactic: 'Execution' },
      { id: 'T1106', name: 'Native API', tactic: 'Execution' },
      { id: 'T1053', name: 'Scheduled Task/Job', tactic: 'Execution' },
    ],
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    techniques: [
      { id: 'T1547', name: 'Boot or Logon Autostart', tactic: 'Persistence' },
      { id: 'T1053', name: 'Scheduled Task/Job', tactic: 'Persistence' },
      { id: 'T1136', name: 'Create Account', tactic: 'Persistence' },
      { id: 'T1543', name: 'Modify System Process', tactic: 'Persistence' },
    ],
  },
  {
    id: 'TA0004',
    name: 'Privilege Escalation',
    techniques: [
      { id: 'T1548', name: 'Abuse Elevation Control', tactic: 'Privilege Escalation' },
      { id: 'T1068', name: 'Exploitation for Priv Esc', tactic: 'Privilege Escalation' },
      { id: 'T1543', name: 'System Process Escalation', tactic: 'Privilege Escalation' },
    ],
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    techniques: [
      { id: 'T1222', name: 'Permissions Modification', tactic: 'Defense Evasion' },
      { id: 'T1222.002', name: 'Linux File Permissions', tactic: 'Defense Evasion' },
      { id: 'T1564', name: 'Hide Artifacts', tactic: 'Defense Evasion' },
      { id: 'T1564.001', name: 'Hidden Files & Dirs', tactic: 'Defense Evasion' },
      { id: 'T1070', name: 'Indicator Removal', tactic: 'Defense Evasion' },
      { id: 'T1036', name: 'Masquerading', tactic: 'Defense Evasion' },
      { id: 'T1497', name: 'Sandbox Evasion', tactic: 'Defense Evasion' },
    ],
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    techniques: [
      { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access' },
      { id: 'T1552', name: 'Unsecured Credentials', tactic: 'Credential Access' },
      { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
    ],
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    techniques: [
      { id: 'T1082', name: 'System Info Discovery', tactic: 'Discovery' },
      { id: 'T1083', name: 'File & Directory Discovery', tactic: 'Discovery' },
      { id: 'T1057', name: 'Process Discovery', tactic: 'Discovery' },
      { id: 'T1016', name: 'System Network Discovery', tactic: 'Discovery' },
      { id: 'T1049', name: 'System Network Connections', tactic: 'Discovery' },
    ],
  },
  {
    id: 'TA0008',
    name: 'Lateral Movement',
    techniques: [
      { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
      { id: 'T1570', name: 'Lateral Tool Transfer', tactic: 'Lateral Movement' },
    ],
  },
  {
    id: 'TA0009',
    name: 'Collection',
    techniques: [
      { id: 'T1005', name: 'Data from Local System', tactic: 'Collection' },
      { id: 'T1056', name: 'Input Capture', tactic: 'Collection' },
      { id: 'T1113', name: 'Screen Capture', tactic: 'Collection' },
      { id: 'T1119', name: 'Automated Collection', tactic: 'Collection' },
    ],
  },
  {
    id: 'TA0011',
    name: 'Command and Control',
    techniques: [
      { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
      { id: 'T1071.001', name: 'Web Protocols', tactic: 'Command and Control' },
      { id: 'T1071.004', name: 'DNS', tactic: 'Command and Control' },
      { id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control' },
      { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
      { id: 'T1090', name: 'Proxy', tactic: 'Command and Control' },
    ],
  },
  {
    id: 'TA0010',
    name: 'Exfiltration',
    techniques: [
      { id: 'T1041', name: 'Exfiltration Over C2', tactic: 'Exfiltration' },
      { id: 'T1048', name: 'Exfiltration Over Alt Protocol', tactic: 'Exfiltration' },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' },
      { id: 'T1489', name: 'Service Stop', tactic: 'Impact' },
      { id: 'T1490', name: 'Inhibit System Recovery', tactic: 'Impact' },
    ],
  },
];

export const AttackMatrixView: React.FC<AttackMatrixViewProps> = ({
  verdict,
  events = [],
}) => {
  const [filterText, setFilterText] = useState('');
  const [onlyTriggered, setOnlyTriggered] = useState(true);
  const [selectedTechnique, setSelectedTechnique] = useState<{
    def: MatrixTechniqueDef;
    observed?: {
      id: string;
      name: string;
      tactic?: string;
      confidence: number;
      count: number;
      is_capa?: boolean;
      sources?: string[];
    };
  } | null>(null);
  const [selectedCapa, setSelectedCapa] = useState<CapaCapabilityMatch | null>(null);
  const [capaExpanded, setCapaExpanded] = useState(false);
  const [copiedId, setCopiedId] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const isMalicious = verdict.verdict === 'MALICIOUS';

  // Build observed technique lookup map
  const observedMap = useMemo(() => {
    const map = new Map<
      string,
      {
        id: string;
        name: string;
        tactic?: string;
        confidence: number;
        count: number;
        is_capa?: boolean;
        sources?: string[];
      }
    >();
    for (const tech of verdict.mitreTechniques) {
      map.set(tech.id, tech);
      if (tech.id.includes('.')) {
        const baseId = tech.id.split('.')[0];
        if (!map.has(baseId)) {
          map.set(baseId, tech);
        }
      }
    }
    return map;
  }, [verdict.mitreTechniques]);

  // Merge predefined 12 tactics with any dynamically observed techniques
  const tactics = useMemo(() => {
    const cols = MITRE_TACTICS.map((col) => ({
      ...col,
      techniques: [...col.techniques],
    }));

    for (const obs of verdict.mitreTechniques) {
      const tacticLower = (obs.tactic || 'Execution').toLowerCase();
      let matchedCol = cols.find(
        (c) =>
          c.name.toLowerCase() === tacticLower ||
          c.name.toLowerCase().includes(tacticLower) ||
          tacticLower.includes(c.name.toLowerCase())
      );
      if (!matchedCol) {
        matchedCol = cols.find((c) => c.name === 'Execution') || cols[1];
      }

      if (matchedCol) {
        const exists = matchedCol.techniques.some((t) => t.id === obs.id);
        if (!exists) {
          matchedCol.techniques.unshift({
            id: obs.id,
            name: obs.name,
            tactic: matchedCol.name,
          });
        }
      }
    }

    return cols;
  }, [verdict.mitreTechniques]);

  // Filter tactics and techniques
  const filteredTactics = useMemo(() => {
    return tactics.map((col) => {
      const techniques = col.techniques.filter((tech) => {
        const obs = observedMap.get(tech.id);
        if (onlyTriggered && !obs) return false;
        if (filterText) {
          const q = filterText.toLowerCase();
          return tech.id.toLowerCase().includes(q) || tech.name.toLowerCase().includes(q);
        }
        return true;
      });
      const activeCount = col.techniques.filter((t) => observedMap.has(t.id)).length;
      return {
        ...col,
        techniques,
        activeCount,
      };
    });
  }, [tactics, observedMap, onlyTriggered, filterText]);

  const totalObservedCount = verdict.mitreTechniques.length;
  const totalAllTechniques = useMemo(
    () => tactics.reduce((acc, col) => acc + col.techniques.length, 0),
    [tactics]
  );

  const handleCopyTechId = (id: string) => {
    navigator.clipboard.writeText(id);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 2000);
  };

  const handleCopyCmd = (cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 2000);
  };

  // Find evidence events for selected technique
  const attributedEvents = useMemo(() => {
    if (!selectedTechnique) return [];
    const techId = selectedTechnique.def.id;
    const baseId = techId.split('.')[0];
    return events.filter((ev) => {
      if (!ev.tags) return false;
      return (
        ev.tags.includes(techId) ||
        ev.tags.includes(baseId) ||
        (techId === 'T1071' && (ev.tags.includes('net_dns') || ev.tags.includes('net_http'))) ||
        (techId.startsWith('T1071') &&
          (ev.category === 'network' || ev.tags.some((t) => t.startsWith('net_')))) ||
        (techId.startsWith('T1059') &&
          ev.category === 'process' &&
          (ev.tags.includes('execution:entry') ||
            ev.tags.includes('sample_root') ||
            ev.tags.includes('process:spawn'))) ||
        (techId.startsWith('T1222') && ev.action.includes('chmod')) ||
        (techId.startsWith('T1564') && (ev.target?.path?.includes('/.') || ev.tags.includes('staging:tmp')))
      );
    });
  }, [selectedTechnique, events]);

  // Find capa capabilities matching selected technique
  const matchedCapaCaps = useMemo(() => {
    if (!selectedTechnique || !verdict.capa?.capabilities) return [];
    const techId = selectedTechnique.def.id;
    const baseId = techId.split('.')[0];
    return verdict.capa.capabilities.filter(
      (c) => c.attack_ids?.includes(techId) || c.attack_ids?.includes(baseId)
    );
  }, [selectedTechnique, verdict.capa]);

  // Determine attribution sources for a technique: [SYS], [NET], [CAPA]
  const getTechniqueSources = (techId: string) => {
    const baseId = techId.split('.')[0];
    const obs = observedMap.get(techId) || observedMap.get(baseId);
    const sources: ('SYS' | 'NET' | 'CAPA')[] = [];

    // Check capa
    const isCapa =
      obs?.is_capa ||
      obs?.sources?.includes('capa') ||
      Boolean(
        verdict.capa?.attack_mapping &&
          (verdict.capa.attack_mapping[techId] || verdict.capa.attack_mapping[baseId])
      );
    if (isCapa) sources.push('CAPA');

    // Check dynamic events for NET vs SYS
    let hasNet = false;
    let hasSys = false;
    for (const ev of events) {
      if (!ev.tags) continue;
      if (ev.tags.includes(techId) || ev.tags.includes(baseId)) {
        if (ev.category === 'network' || ev.tags.some((t) => t.startsWith('net_'))) {
          hasNet = true;
        } else {
          hasSys = true;
        }
      }
    }
    if (hasNet || (obs?.sources?.includes('network'))) sources.push('NET');
    if (hasSys || (obs && !isCapa && !hasNet) || (obs?.sources?.includes('system'))) sources.push('SYS');

    return Array.from(new Set(sources));
  };

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#0a0f1d] font-mono text-xs select-none relative">
      {/* High-Density Top Toolbar */}
      <div className="h-9 px-2.5 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          {/* Search Input */}
          <div className="relative w-52 max-w-xs shrink-0">
            <Search className="absolute left-2 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search ID (T1059) or name..."
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              className="w-full pl-7 pr-2 py-1 text-[11px] bg-slate-900 border border-slate-800 rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Filter Chips */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              onClick={() => setOnlyTriggered(true)}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors cursor-pointer ${
                onlyTriggered
                  ? 'bg-rose-950/80 text-rose-300 font-semibold border border-rose-800/80'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Triggered ({totalObservedCount})
            </button>
            <button
              onClick={() => setOnlyTriggered(false)}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors cursor-pointer ${
                !onlyTriggered
                  ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Full Matrix ({totalAllTechniques})
            </button>
          </div>

          {/* Verdict Score Pill */}
          <div className="hidden lg:flex items-center gap-1.5 pl-2 border-l border-slate-800 text-[11px]">
            <span
              className={`px-1.5 py-0.2 rounded font-bold uppercase text-[9px] ${
                isMalicious
                  ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                  : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
              }`}
            >
              {verdict.verdict} {verdict.score}/100
            </span>
          </div>

          {/* Mandiant Capa Latent Count */}
          {verdict.capa && verdict.capa.total_capabilities > 0 && (
            <button
              onClick={() => setCapaExpanded(!capaExpanded)}
              className={`hidden md:flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded border transition-colors cursor-pointer ${
                capaExpanded
                  ? 'bg-cyan-950/80 text-cyan-300 border-cyan-500/50'
                  : 'bg-slate-900 text-cyan-400 border-slate-800 hover:border-slate-700'
              }`}
            >
              <Cpu className="h-3 w-3 text-cyan-400" />
              <span>Capa: {verdict.capa.total_capabilities} Latent</span>
              {capaExpanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </button>
          )}
        </div>

        {/* Action: MITRE ATT&CK Matrix Link */}
        <div className="flex items-center gap-1.5 shrink-0">
          <a
            href="https://attack.mitre.org/matrices/enterprise/"
            target="_blank"
            rel="noreferrer"
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px] font-medium transition-colors cursor-pointer border border-slate-700"
            title="Open MITRE ATT&CK Enterprise Matrix official website"
          >
            <span>MITRE ATT&amp;CK</span>
            <ExternalLink className="h-3 w-3 text-slate-400" />
          </a>
        </div>
      </div>

      {/* Collapsible Mandiant Capa Static Capabilities Strip */}
      {capaExpanded && verdict.capa?.capabilities && (
        <div className="border-b border-slate-800 bg-[#080C14] px-3 py-2 flex flex-wrap gap-1.5 max-h-32 overflow-y-auto shrink-0 select-text">
          {verdict.capa.capabilities.map((cap) => (
            <button
              key={cap.name}
              onClick={() => setSelectedCapa(cap)}
              className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-cyan-500/30 text-left transition-colors flex items-center gap-1.5 text-[11px] cursor-pointer"
            >
              <span className="text-[9px] px-1 py-0.2 rounded bg-cyan-950 text-cyan-300 border border-cyan-600/40 font-semibold uppercase">
                {cap.namespace.split('/')[0]}
              </span>
              <span className="text-slate-200">{cap.name}</span>
              {cap.attack_ids?.length > 0 && (
                <span className="text-[9px] text-amber-400 font-bold">{cap.attack_ids[0]}</span>
              )}
            </button>
          ))}
        </div>
      )}

      {/* Main 12-Column Horizontal Heatmap Scroll Area */}
      <div className="flex-1 overflow-x-auto overflow-y-auto p-2">
        <div className="flex gap-2 min-w-max pb-3 items-start">
          {filteredTactics.map((col) => (
            <div
              key={col.id}
              className="w-40 shrink-0 flex flex-col bg-[#080C14] rounded border border-slate-800/80 overflow-hidden shadow-sm"
            >
              {/* Tactic Column Header */}
              <div
                className={`h-7 px-2 border-b border-slate-800 flex items-center justify-between gap-1 ${
                  col.activeCount > 0 ? 'bg-indigo-950/30' : 'bg-slate-900/60'
                }`}
              >
                <div className="truncate pr-1">
                  <span className="text-[10px] font-mono font-bold text-slate-200 truncate" title={col.name}>
                    {col.name}
                  </span>
                </div>
                {col.activeCount > 0 ? (
                  <span className="text-[9px] font-mono px-1.5 py-0.2 rounded font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 shrink-0">
                    {col.activeCount}
                  </span>
                ) : (
                  <span className="text-[9px] font-mono text-slate-600 shrink-0">0</span>
                )}
              </div>

              {/* Technique Cards Stack */}
              <div className="p-1 space-y-1 flex-1 max-h-[580px] overflow-y-auto">
                {col.techniques.length === 0 ? (
                  <div className="p-2 text-center text-[10px] font-mono text-slate-600 italic">
                    No active techniques
                  </div>
                ) : (
                  col.techniques.map((tech) => {
                    const obs = observedMap.get(tech.id);
                    const isObserved = Boolean(obs);
                    const sources = getTechniqueSources(tech.id);
                    const isSelected = selectedTechnique?.def.id === tech.id;

                    return (
                      <div
                        key={tech.id}
                        onClick={() => setSelectedTechnique({ def: tech, observed: obs })}
                        className={`p-1.5 rounded border text-left cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-slate-800 border-cyan-500 shadow-sm'
                            : isObserved
                            ? 'bg-slate-900/90 hover:bg-slate-800/90 border-rose-500/40 hover:border-rose-400'
                            : 'bg-slate-950/40 hover:bg-slate-900 border-slate-800/50 text-slate-500 opacity-60 hover:opacity-100'
                        }`}
                      >
                        {/* Header: Tech ID, Source Tags [SYS], [NET], [CAPA], and external link icon */}
                        <div className="flex items-center justify-between gap-1 mb-0.5">
                          <span
                            className={`font-mono text-[10px] font-bold ${
                              isObserved ? 'text-rose-400' : 'text-slate-400'
                            }`}
                          >
                            {tech.id}
                          </span>

                          <div className="flex items-center gap-1">
                            {/* Source Indicators */}
                            {sources.map((src) => (
                              <span
                                key={src}
                                className={`text-[8px] font-mono px-1 py-0.2 rounded font-bold ${
                                  src === 'CAPA'
                                    ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                                    : src === 'NET'
                                    ? 'bg-purple-500/20 text-purple-300 border border-purple-500/30'
                                    : 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
                                }`}
                                title={`Attributed via ${src === 'CAPA' ? 'Mandiant capa' : src === 'NET' ? 'Network IDS' : 'Kernel Sysmon/Netlink'}`}
                              >
                                {src}
                              </span>
                            ))}

                            {/* 1-Click External MITRE Link Icon */}
                            <a
                              href={`https://attack.mitre.org/techniques/${tech.id.replace('.', '/')}/`}
                              target="_blank"
                              rel="noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              className="text-slate-500 hover:text-cyan-300 p-0.5 transition-colors"
                              title={`Open ${tech.id} on attack.mitre.org`}
                            >
                              <ExternalLink className="h-2.5 w-2.5" />
                            </a>
                          </div>
                        </div>

                        {/* Technique Name */}
                        <div
                          className={`text-[10px] font-medium leading-tight truncate ${
                            isObserved ? 'text-slate-200' : 'text-slate-400'
                          }`}
                          title={tech.name}
                        >
                          {tech.name}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Slide-over Technique Inspector Drawer */}
      {selectedTechnique && (
        <div className="w-96 border-l border-slate-800 bg-[#080C14] flex flex-col absolute inset-y-0 right-0 z-30 shadow-2xl font-mono animate-in slide-in-from-right-4 duration-150 select-text">
          {/* Header */}
          <div className="h-9 px-3 border-b border-slate-800 flex items-center justify-between bg-slate-900/60 shrink-0">
            <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
              <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
              <span>{selectedTechnique.def.id}</span>
              <span className="text-slate-400 font-normal">|</span>
              <span className="text-slate-200 truncate max-w-[140px]">
                {selectedTechnique.def.name}
              </span>
            </div>
            <button
              onClick={() => setSelectedTechnique(null)}
              className="text-slate-400 hover:text-slate-100 p-1 rounded hover:bg-slate-800 transition-colors"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Drawer Body */}
          <div className="flex-1 overflow-y-auto p-3 space-y-3">
            {/* Quick Actions */}
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleCopyTechId(selectedTechnique.def.id)}
                className="flex-1 flex items-center justify-center gap-1.5 py-1 px-2.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 transition-colors cursor-pointer"
              >
                {copiedId ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                <span>{copiedId ? 'Copied ID' : 'Copy ID'}</span>
              </button>

              <a
                href={`https://attack.mitre.org/techniques/${selectedTechnique.def.id.replace('.', '/')}/`}
                target="_blank"
                rel="noreferrer"
                className="flex-1 flex items-center justify-center gap-1.5 py-1 px-2.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition-colors cursor-pointer"
              >
                <span>MITRE ATT&amp;CK</span>
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>

            {/* Tactic & Status Details */}
            <div className="p-2.5 rounded bg-slate-950 border border-slate-800 space-y-1.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Tactic:</span>
                <span className="text-indigo-400 font-bold">{selectedTechnique.def.tactic}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Status:</span>
                {selectedTechnique.observed ? (
                  <span className="px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold text-[10px]">
                    TRIGGERED ({selectedTechnique.observed.count} events)
                  </span>
                ) : (
                  <span className="text-[10px] text-slate-500">NOT OBSERVED</span>
                )}
              </div>
              {selectedTechnique.observed?.confidence && (
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Confidence:</span>
                  <span className="text-emerald-400 font-bold">
                    {Math.round(selectedTechnique.observed.confidence * 100)}%
                  </span>
                </div>
              )}
            </div>

            {/* Matched Capa Static Capabilities */}
            {matchedCapaCaps.length > 0 && (
              <div className="p-2.5 rounded bg-cyan-950/20 border border-cyan-500/30 space-y-2">
                <div className="flex items-center justify-between text-xs font-bold text-cyan-300">
                  <div className="flex items-center gap-1.5">
                    <Cpu className="h-3.5 w-3.5" />
                    <span>Mandiant capa Capabilities</span>
                  </div>
                  <span className="text-[10px] px-1 py-0.2 rounded bg-cyan-500/20 text-cyan-200">
                    {matchedCapaCaps.length}
                  </span>
                </div>
                <div className="space-y-1">
                  {matchedCapaCaps.map((c) => (
                    <div
                      key={c.name}
                      onClick={() => setSelectedCapa(c)}
                      className="p-1.5 rounded bg-slate-900 border border-slate-800 hover:border-cyan-500/50 cursor-pointer text-xs"
                    >
                      <div className="font-bold text-slate-200">{c.name}</div>
                      <div className="text-[10px] text-cyan-400">{c.namespace}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Evidence & Attributed Processes */}
            <div className="space-y-1.5">
              <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider flex items-center justify-between">
                <span>Attributed Evidence &amp; Telemetry</span>
                <span className="text-cyan-400">{attributedEvents.length} events</span>
              </div>

              {attributedEvents.length === 0 ? (
                <div className="p-3 rounded bg-slate-950 border border-slate-800 text-center text-xs text-slate-500 italic">
                  {selectedTechnique.observed
                    ? 'Technique correlated via static capability or rule match.'
                    : 'No telemetry events observed for this technique in current run.'}
                </div>
              ) : (
                <div className="space-y-1.5 max-h-72 overflow-y-auto">
                  {attributedEvents.map((ev, idx) => (
                    <div
                      key={idx}
                      className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] text-cyan-400">+{ev.relative_sec?.toFixed(2)}s</span>
                        <span
                          className={`text-[9px] px-1.5 py-0.2 rounded font-bold uppercase ${
                            ev.severity === 'malicious'
                              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                              : ev.severity === 'suspicious'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                              : 'text-slate-500'
                          }`}
                        >
                          {ev.severity}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5 text-slate-200">
                        <Terminal className="h-3 w-3 text-indigo-400 shrink-0" />
                        <span className="font-bold">PID {ev.actor.pid}</span>
                        <span className="text-slate-400">({ev.actor.exe})</span>
                      </div>

                      {ev.actor.cmdline && (
                        <div className="p-1 rounded bg-black/60 border border-slate-800 text-[10px] text-cyan-300 flex items-center justify-between gap-1">
                          <span className="truncate">{ev.actor.cmdline}</span>
                          <button
                            onClick={() => handleCopyCmd(ev.actor.cmdline)}
                            className="text-slate-400 hover:text-white p-0.5 shrink-0"
                            title="Copy command"
                          >
                            {copiedCmd === ev.actor.cmdline ? (
                              <Check className="h-2.5 w-2.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-2.5 w-2.5" />
                            )}
                          </button>
                        </div>
                      )}

                      {ev.target?.path && (
                        <div className="text-[10px] text-slate-400 truncate">
                          Target: {ev.target.path}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Capa Capability Details Modal */}
      {selectedCapa && (
        <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl max-w-lg w-full p-4 font-mono space-y-3 animate-in fade-in zoom-in-95 duration-150 select-text">
            <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <div className="text-[10px] text-cyan-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5" />
                  Mandiant capa Capability Rule
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">{selectedCapa.name}</h3>
                <div className="text-xs text-slate-400 mt-0.5">{selectedCapa.namespace}</div>
              </div>
              <button
                onClick={() => setSelectedCapa(null)}
                className="p-1 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <div className="text-slate-400 text-[10px] uppercase font-bold mb-1">Description</div>
                <div className="text-slate-300 bg-slate-950 p-2.5 rounded border border-slate-800 leading-relaxed">
                  {selectedCapa.description}
                </div>
              </div>

              <div>
                <div className="text-slate-400 text-[10px] uppercase font-bold mb-1">MITRE ATT&amp;CK Mapping</div>
                <div className="flex flex-wrap gap-1.5">
                  {selectedCapa.attack_ids?.length > 0 ? (
                    selectedCapa.attack_ids.map((att) => (
                      <span
                        key={att}
                        className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-bold"
                      >
                        {att}
                      </span>
                    ))
                  ) : (
                    <span className="text-slate-500 italic">No ATT&amp;CK techniques mapped</span>
                  )}
                </div>
              </div>

              <div>
                <div className="text-slate-400 text-[10px] uppercase font-bold mb-1">
                  Matched Indicators &amp; API Symbols ({selectedCapa.matched_features?.length || 0})
                </div>
                <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto p-2 bg-slate-950 rounded border border-slate-800">
                  {selectedCapa.matched_features?.length > 0 ? (
                    selectedCapa.matched_features.map((feat) => (
                      <span
                        key={feat}
                        className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700 text-[10px]"
                      >
                        {feat}
                      </span>
                    ))
                  ) : (
                    <span className="text-slate-500 italic">Heuristic / Rule match</span>
                  )}
                </div>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setSelectedCapa(null)}
                className="px-4 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

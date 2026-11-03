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
      { id: 'T1555', name: 'Password Stores', tactic: 'Credential Access' },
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
      { id: 'T1016', name: 'System Network Config', tactic: 'Discovery' },
      { id: 'T1049', name: 'Network Conn Discovery', tactic: 'Discovery' },
    ],
  },
  {
    id: 'TA0008',
    name: 'Lateral Movement',
    techniques: [
      { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
      { id: 'T1570', name: 'Lateral Tool Transfer', tactic: 'Lateral Movement' },
      { id: 'T1563', name: 'Session Hijacking', tactic: 'Lateral Movement' },
    ],
  },
  {
    id: 'TA0009',
    name: 'Collection',
    techniques: [
      { id: 'T1005', name: 'Data from Local System', tactic: 'Collection' },
      { id: 'T1074', name: 'Data Staged', tactic: 'Collection' },
      { id: 'T1113', name: 'Screen Capture', tactic: 'Collection' },
      { id: 'T1115', name: 'Clipboard Data', tactic: 'Collection' },
    ],
  },
  {
    id: 'TA0011',
    name: 'Command and Control',
    techniques: [
      { id: 'T1071', name: 'App Layer Protocol', tactic: 'Command and Control' },
      { id: 'T1071.001', name: 'Web Protocols (HTTP/S)', tactic: 'Command and Control' },
      { id: 'T1071.004', name: 'DNS C2 Protocol', tactic: 'Command and Control' },
      { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
      { id: 'T1095', name: 'Non-App Layer Protocol', tactic: 'Command and Control' },
      { id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control' },
    ],
  },
  {
    id: 'TA0010',
    name: 'Exfiltration',
    techniques: [
      { id: 'T1041', name: 'Exfil Over C2 Channel', tactic: 'Exfiltration' },
      { id: 'T1048', name: 'Exfil Over Alt Protocol', tactic: 'Exfiltration' },
      { id: 'T1567', name: 'Exfil Over Web Service', tactic: 'Exfiltration' },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' },
      { id: 'T1485', name: 'Data Destruction', tactic: 'Impact' },
      { id: 'T1496', name: 'Resource Hijacking (Miner)', tactic: 'Impact' },
      { id: 'T1489', name: 'Service Stop', tactic: 'Impact' },
    ],
  },
];

export const AttackMatrixView: React.FC<AttackMatrixViewProps> = ({ verdict, events = [] }) => {
  const [filterText, setFilterText] = useState('');
  const [onlyTriggered, setOnlyTriggered] = useState(false);
  const [capaExpanded, setCapaExpanded] = useState(true);
  const [selectedCapa, setSelectedCapa] = useState<CapaCapabilityMatch | null>(null);
  const [selectedTechnique, setSelectedTechnique] = useState<{
    def: MatrixTechniqueDef;
    observed?: {
      id: string;
      name: string;
      tactic: string;
      confidence: number;
      count: number;
      is_capa?: boolean;
      sources?: string[];
    };
  } | null>(null);
  const [copiedId, setCopiedId] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const isMalicious = verdict.verdict === 'MALICIOUS';

  // Build map of observed techniques
  const observedMap = useMemo(() => {
    const map = new Map<string, { id: string; name: string; tactic: string; confidence: number; count: number; is_capa?: boolean; sources?: string[] }>();
    for (const t of verdict.mitreTechniques) {
      map.set(t.id, t);
      // Also map base id (e.g. T1059 from T1059.004) if not already present
      const base = t.id.split('.')[0];
      if (!map.has(base)) {
        map.set(base, t);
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

    // Inject any observed technique not already in predefined list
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
        (techId.startsWith('T1071') && (ev.category === 'network' || ev.tags.some((t) => t.startsWith('net_')))) ||
        (techId.startsWith('T1059') && ev.category === 'process' && (ev.tags.includes('execution:entry') || ev.tags.includes('sample_root') || ev.tags.includes('process:spawn'))) ||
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

  return (
    <div className="flex flex-col h-full overflow-hidden font-sans bg-surface select-none relative">
      {/* Dynamic Verdict Banner */}
      <div className="p-3 border-b border-subtle bg-elevated/40 shrink-0">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className={`p-2 rounded-lg ${
                isMalicious ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-300'
              }`}
            >
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[10px] font-mono font-bold tracking-wider text-faint uppercase">
                Dynamic Behavioral Verdict
              </div>
              <div
                className={`text-lg font-bold font-mono tracking-tight ${
                  isMalicious ? 'text-red-400' : 'text-amber-300'
                }`}
              >
                {verdict.verdict} (Score: {verdict.score}/100)
              </div>
            </div>
          </div>

          <div className="flex items-center gap-4 text-xs font-mono">
            <div className="text-right">
              <div className="text-faint text-[10px]">Confidence</div>
              <div className="font-bold text-primary">{Math.round(verdict.confidence * 100)}%</div>
            </div>
            <div className="text-right">
              <div className="text-faint text-[10px]">Techniques Hit</div>
              <div className="font-bold text-cyan-400">{totalObservedCount} Active</div>
            </div>
          </div>
        </div>

        {/* Threat Signatures Row */}
        {verdict.detectedSignatures && verdict.detectedSignatures.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 mt-2">
            <span className="text-[10px] font-mono text-faint uppercase mr-1">Signatures:</span>
            {verdict.detectedSignatures.map((sig) => (
              <span
                key={sig}
                className="text-[10px] font-mono px-2 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/30 flex items-center gap-1 font-semibold"
              >
                <Flame className="h-3 w-3 text-red-400" />
                {sig}
              </span>
            ))}
          </div>
        )}

        {/* Extracted C2 Artifacts if present */}
        {verdict.extractedConfigs && (
          <div className="mt-2.5 p-2 rounded-lg bg-inset border border-indigo-500/30 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <div className="flex items-center gap-1.5 text-indigo-400 font-bold">
              <Key className="h-3.5 w-3.5" />
              <span>Extracted RAT: {verdict.extractedConfigs.family}</span>
            </div>
            {verdict.extractedConfigs.c2Servers?.length > 0 && (
              <div className="text-cyan-300">
                C2: <span className="font-bold">{verdict.extractedConfigs.c2Servers.join(', ')}</span>
              </div>
            )}
            {verdict.extractedConfigs.mutex && (
              <div className="text-amber-300">
                Mutex: <span className="font-bold">{verdict.extractedConfigs.mutex}</span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Collapsible Mandiant capa Static Capabilities Bar */}
      {verdict.capa && verdict.capa.capabilities && verdict.capa.capabilities.length > 0 && (
        <div className="border-b border-subtle bg-slate-900/60 shrink-0">
          <div
            onClick={() => setCapaExpanded(!capaExpanded)}
            className="px-3 py-2 flex items-center justify-between cursor-pointer hover:bg-slate-800/40 transition-colors"
          >
            <div className="flex items-center gap-2">
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              <span className="text-xs font-mono font-bold text-slate-200">
                Static Binary Capabilities (capa)
              </span>
              <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 font-bold">
                {verdict.capa.total_capabilities} Latent
              </span>
              {verdict.capa.namespaces?.map((ns) => (
                <span
                  key={ns}
                  className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-slate-800 text-slate-400 border border-slate-700 hidden sm:inline"
                >
                  {ns}
                </span>
              ))}
            </div>
            <div className="flex items-center gap-1.5 text-muted hover:text-primary">
              <span className="text-[10px] font-mono text-faint">
                {capaExpanded ? 'Hide' : 'Show Details'}
              </span>
              {capaExpanded ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </div>
          </div>

          {capaExpanded && (
            <div className="px-3 pb-2.5 pt-0.5 flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
              {verdict.capa.capabilities.map((cap) => (
                <button
                  key={cap.name}
                  onClick={() => setSelectedCapa(cap)}
                  className="group px-2 py-1 rounded bg-slate-800/80 hover:bg-slate-700/80 border border-cyan-500/30 hover:border-cyan-400 text-left transition-colors flex items-center gap-1.5"
                >
                  <span className="text-[9px] font-mono px-1 py-0.2 rounded bg-cyan-950 text-cyan-300 border border-cyan-600/40 font-semibold uppercase">
                    {cap.namespace.split('/')[0]}
                  </span>
                  <span className="text-xs font-mono text-slate-200 group-hover:text-cyan-200">
                    {cap.name}
                  </span>
                  {cap.attack_ids?.length > 0 && (
                    <span className="text-[9px] font-mono text-amber-400/90 font-bold">
                      {cap.attack_ids[0]}
                    </span>
                  )}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Navigator Matrix Control Bar */}
      <div className="px-3 py-2 border-b border-subtle bg-surface flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-primary">
            <Layers className="h-3.5 w-3.5 text-indigo-400" />
            <span>MITRE ATT&amp;CK Enterprise Matrix</span>
          </div>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-semibold">
            12 Tactics
          </span>
        </div>

        <div className="flex items-center gap-2">
          {/* Quick Search */}
          <div className="relative">
            <Search className="absolute left-2 top-2 h-3 w-3 text-muted" />
            <input
              type="text"
              placeholder="Search technique..."
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              className="pl-7 pr-2 py-1 text-xs font-mono bg-inset rounded border border-subtle text-primary placeholder-faint focus:outline-none focus:border-indigo-400 w-36 sm:w-44"
            />
          </div>

          {/* Filter Triggered Toggle */}
          <button
            onClick={() => setOnlyTriggered(!onlyTriggered)}
            className={`px-2 py-1 rounded text-xs font-mono transition-colors border ${
              onlyTriggered
                ? 'bg-indigo-600 border-indigo-400 text-white font-bold'
                : 'bg-inset border-subtle text-muted hover:text-primary'
            }`}
          >
            Triggered ({totalObservedCount})
          </button>
        </div>
      </div>

      {/* 12-Column Horizontal Heatmap Scroll Area */}
      <div className="flex-1 overflow-x-auto overflow-y-auto p-3">
        <div className="flex gap-2.5 min-w-max pb-4 items-start">
          {filteredTactics.map((col) => (
            <div
              key={col.id}
              className="w-44 shrink-0 flex flex-col bg-inset/40 rounded-xl border border-subtle overflow-hidden shadow-sm"
            >
              {/* Tactic Column Header */}
              <div
                className={`p-2.5 border-b border-subtle flex items-center justify-between gap-1 ${
                  col.activeCount > 0 ? 'bg-indigo-950/30' : 'bg-surface/50'
                }`}
              >
                <div>
                  <div className="text-[9px] font-mono text-faint uppercase">{col.id}</div>
                  <div className="text-xs font-bold font-mono text-slate-200 truncate" title={col.name}>
                    {col.name}
                  </div>
                </div>
                {col.activeCount > 0 ? (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-red-500/20 text-red-300 border border-red-500/30 font-bold shrink-0">
                    {col.activeCount}
                  </span>
                ) : (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-inset border border-subtle text-faint shrink-0">
                    0
                  </span>
                )}
              </div>

              {/* Technique Cards Stack */}
              <div className="p-1.5 space-y-1.5 flex-1 max-h-[600px] overflow-y-auto">
                {col.techniques.length === 0 ? (
                  <div className="p-3 text-center text-[10px] font-mono text-faint italic">
                    No techniques
                  </div>
                ) : (
                  col.techniques.map((tech) => {
                    const obs = observedMap.get(tech.id);
                    const isObserved = !!obs;
                    const isThreatHigh = isObserved && (isMalicious || (obs?.count || 0) > 1);
                    const isCapaMatched =
                      obs?.is_capa ||
                      obs?.sources?.includes('capa') ||
                      Boolean(
                        verdict.capa?.attack_mapping &&
                          (verdict.capa.attack_mapping[tech.id] ||
                            verdict.capa.attack_mapping[tech.id.split('.')[0]])
                      );

                    return (
                      <div
                        key={tech.id}
                        onClick={() => setSelectedTechnique({ def: tech, observed: obs })}
                        className={`p-2 rounded-lg border text-left cursor-pointer transition-all duration-150 ${
                          isObserved
                            ? isThreatHigh
                              ? 'bg-red-950/40 hover:bg-red-900/50 border-red-500/60 text-red-200 shadow-sm shadow-red-500/20 ring-1 ring-red-500/30'
                              : 'bg-amber-950/40 hover:bg-amber-900/50 border-amber-500/60 text-amber-200 shadow-sm shadow-amber-500/20 ring-1 ring-amber-500/30'
                            : isCapaMatched
                              ? 'bg-cyan-950/30 hover:bg-cyan-900/40 border-cyan-500/50 text-cyan-200 shadow-sm shadow-cyan-500/10 ring-1 ring-cyan-500/30'
                              : 'bg-surface/60 hover:bg-surface border-subtle/60 text-muted hover:text-primary hover:border-subtle opacity-70 hover:opacity-100'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 mb-1">
                          <span
                            className={`font-mono text-[10px] font-bold ${
                              isObserved
                                ? isThreatHigh
                                  ? 'text-red-400'
                                  : 'text-amber-400'
                                : isCapaMatched
                                  ? 'text-cyan-400'
                                  : 'text-faint'
                            }`}
                          >
                            {tech.id}
                          </span>
                          <div className="flex items-center gap-1">
                            {isCapaMatched && (
                              <span
                                className="text-[8px] font-mono px-1 py-0.2 rounded font-bold bg-cyan-500/25 text-cyan-300 border border-cyan-500/40"
                                title="Attributed via Mandiant capa static capability analysis"
                              >
                                CAPA
                              </span>
                            )}
                            {isObserved && (
                              <span
                                className={`text-[9px] font-mono px-1 py-0.2 rounded font-bold ${
                                  isThreatHigh
                                    ? 'bg-red-500/25 text-red-300 border border-red-500/40'
                                    : 'bg-amber-500/25 text-amber-300 border border-amber-500/40'
                                }`}
                              >
                                {obs.count} ev
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="text-[11px] font-medium leading-snug line-clamp-2">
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

      {/* Technique Inspector Drawer / Modal */}
      {selectedTechnique && (
        <div className="absolute inset-y-0 right-0 w-full sm:w-[420px] bg-surface border-l border-subtle shadow-2xl z-30 flex flex-col font-mono animate-in slide-in-from-right duration-200">
          {/* Header */}
          <div className="p-3.5 border-b border-subtle bg-elevated/70 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-indigo-400" />
              <div>
                <div className="text-[10px] text-faint uppercase">ATT&amp;CK Technique Inspector</div>
                <div className="text-sm font-bold text-primary flex items-center gap-1.5">
                  <span>{selectedTechnique.def.id}</span>
                  <span className="text-muted font-normal">|</span>
                  <span className="text-slate-200 truncate">{selectedTechnique.def.name}</span>
                </div>
              </div>
            </div>
            <button
              onClick={() => setSelectedTechnique(null)}
              className="p-1 rounded-lg hover:bg-inset text-muted hover:text-primary transition-colors"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Drawer Body */}
          <div className="flex-1 overflow-y-auto p-4 space-y-4">
            {/* Status & Attributes */}
            <div className="p-3 rounded-xl bg-inset border border-subtle space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-faint">Tactic:</span>
                <span className="text-indigo-400 font-bold">{selectedTechnique.def.tactic}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-faint">Observation Status:</span>
                {selectedTechnique.observed ? (
                  <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 font-bold flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-red-400 animate-pulse" />
                    TRIGGERED ({selectedTechnique.observed.count} events)
                  </span>
                ) : (
                  <span className="px-2 py-0.5 rounded bg-inset border border-subtle text-faint font-semibold">
                    NOT OBSERVED
                  </span>
                )}
              </div>
              {selectedTechnique.observed && (
                <div className="flex items-center justify-between">
                  <span className="text-faint">Confidence Score:</span>
                  <span className="text-emerald-400 font-bold">
                    {Math.round(selectedTechnique.observed.confidence * 100)}%
                  </span>
                </div>
              )}
            </div>

            {/* Quick Actions & MITRE Links */}
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleCopyTechId(selectedTechnique.def.id)}
                className="flex-1 flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-lg bg-inset hover:bg-elevated border border-subtle text-xs font-semibold text-slate-300 transition-colors"
              >
                {copiedId ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedId ? 'Copied ID' : 'Copy ID'}</span>
              </button>

              <a
                href={`https://attack.mitre.org/techniques/${selectedTechnique.def.id.replace('.', '/')}/`}
                target="_blank"
                rel="noreferrer"
                className="flex-1 flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-md shadow-indigo-600/20 transition-colors"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                <span>MITRE ATT&amp;CK</span>
              </a>
            </div>

            {/* Matched Static Capabilities (capa) */}
            {matchedCapaCaps.length > 0 && (
              <div className="p-3 rounded-xl bg-cyan-950/20 border border-cyan-500/30 space-y-2">
                <div className="flex items-center justify-between text-xs font-bold text-cyan-300">
                  <div className="flex items-center gap-1.5">
                    <Cpu className="h-3.5 w-3.5" />
                    <span>Static Capabilities (capa)</span>
                  </div>
                  <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-200 border border-cyan-500/30">
                    {matchedCapaCaps.length}
                  </span>
                </div>
                <div className="space-y-1.5">
                  {matchedCapaCaps.map((c) => (
                    <div
                      key={c.name}
                      onClick={() => setSelectedCapa(c)}
                      className="p-2 rounded-lg bg-inset border border-subtle hover:border-cyan-500/50 cursor-pointer transition-colors"
                    >
                      <div className="flex items-center justify-between text-[11px] font-bold text-slate-200">
                        <span>{c.name}</span>
                        <span className="text-[9px] font-mono text-cyan-400">{c.namespace}</span>
                      </div>
                      <p className="text-[10px] text-muted mt-0.5 line-clamp-2">{c.description}</p>
                      {c.matched_features?.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-1">
                          {c.matched_features.slice(0, 3).map((f) => (
                            <span
                              key={f}
                              className="text-[9px] font-mono px-1 py-0.2 rounded bg-slate-800 text-cyan-300 border border-slate-700"
                            >
                              {f}
                            </span>
                          ))}
                          {c.matched_features.length > 3 && (
                            <span className="text-[9px] font-mono text-faint">
                              +{c.matched_features.length - 3} more
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Evidence & Attributed Processes */}
            <div className="space-y-2">
              <div className="text-[11px] font-bold text-faint uppercase tracking-wider flex items-center justify-between">
                <span>Attributed Telemetry &amp; Evidence</span>
                <span className="text-cyan-400 font-semibold">{attributedEvents.length} events</span>
              </div>

              {attributedEvents.length === 0 ? (
                <div className="p-4 rounded-xl bg-inset/60 border border-subtle text-center text-xs text-faint italic">
                  {selectedTechnique.observed
                    ? 'Technique correlated via static heuristic or rule match.'
                    : 'No telemetry events observed for this technique in current run.'}
                </div>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
                  {attributedEvents.map((ev, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded-xl bg-inset border border-subtle hover:border-slate-700 text-xs space-y-1.5 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-[10px] text-faint">+{ev.relative_sec?.toFixed(2)}s</span>
                        <span
                          className={`text-[9px] px-1.5 py-0.2 rounded font-bold uppercase ${
                            ev.severity === 'malicious'
                              ? 'bg-red-500/20 text-red-300 border border-red-500/30'
                              : ev.severity === 'suspicious'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                              : 'bg-inset text-faint'
                          }`}
                        >
                          {ev.severity}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5 text-slate-200">
                        <Terminal className="h-3 w-3 text-indigo-400 shrink-0" />
                        <span className="font-bold">PID {ev.actor.pid}</span>
                        <span className="text-faint">({ev.actor.exe})</span>
                      </div>

                      {ev.actor.cmdline && (
                        <div className="p-1.5 rounded bg-surface/80 border border-subtle text-[10px] text-cyan-300 flex items-center justify-between gap-1 group">
                          <span className="truncate">{ev.actor.cmdline}</span>
                          <button
                            onClick={() => handleCopyCmd(ev.actor.cmdline)}
                            className="opacity-60 hover:opacity-100 p-0.5 rounded text-faint hover:text-white shrink-0"
                            title="Copy command"
                          >
                            {copiedCmd === ev.actor.cmdline ? (
                              <Check className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </button>
                        </div>
                      )}

                      {ev.target?.path && (
                        <div className="flex items-center gap-1 text-[10px] text-faint">
                          <FileCode className="h-3 w-3 text-muted" />
                          <span className="truncate">{ev.target.path}</span>
                        </div>
                      )}

                      {ev.target?.addr && (
                        <div className="text-[10px] text-cyan-400 truncate">
                          Target Addr: {ev.target.addr}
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
          <div className="bg-surface border border-cyan-500/40 rounded-xl shadow-2xl max-w-lg w-full p-4 font-mono space-y-3 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-start justify-between gap-2 border-b border-subtle pb-3">
              <div>
                <div className="text-[10px] text-cyan-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5" />
                  Mandiant capa Capability Rule
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">{selectedCapa.name}</h3>
                <div className="text-xs text-muted mt-0.5">{selectedCapa.namespace}</div>
              </div>
              <button
                onClick={() => setSelectedCapa(null)}
                className="p-1 rounded-lg hover:bg-inset text-muted hover:text-primary transition-colors"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <div className="text-faint text-[10px] uppercase font-bold mb-1">Description</div>
                <div className="text-slate-300 bg-inset p-2.5 rounded-lg border border-subtle leading-relaxed">
                  {selectedCapa.description}
                </div>
              </div>

              <div>
                <div className="text-faint text-[10px] uppercase font-bold mb-1">MITRE ATT&amp;CK Mapping</div>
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
                    <span className="text-faint italic">No ATT&amp;CK techniques mapped</span>
                  )}
                </div>
              </div>

              <div>
                <div className="text-faint text-[10px] uppercase font-bold mb-1">
                  Matched Indicators &amp; API Symbols ({selectedCapa.matched_features?.length || 0})
                </div>
                <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto p-2 bg-inset rounded-lg border border-subtle">
                  {selectedCapa.matched_features?.length > 0 ? (
                    selectedCapa.matched_features.map((feat) => (
                      <span
                        key={feat}
                        className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700 text-[11px]"
                      >
                        {feat}
                      </span>
                    ))
                  ) : (
                    <span className="text-faint italic">Heuristic / Rule match</span>
                  )}
                </div>
              </div>
            </div>

            <div className="pt-2 border-t border-subtle flex justify-end">
              <button
                onClick={() => setSelectedCapa(null)}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition-colors"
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

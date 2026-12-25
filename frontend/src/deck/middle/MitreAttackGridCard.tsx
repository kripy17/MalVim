import React, { useMemo } from 'react';
import { ShieldAlert, Crosshair, ChevronRight, Activity, Terminal } from 'lucide-react';
import { VerdictSummary, AnalysisEvent, MitreTechnique } from '../../types/telemetry';

export interface MitreAttackGridCardProps {
  verdict?: VerdictSummary | null;
  events?: AnalysisEvent[];
  onSelectTechnique?: (techniqueId: string) => void;
  selectedTechniqueId?: string | null;
}

interface TacticalTechnique {
  id: string;
  name: string;
  description: string;
}

interface TacticalTactic {
  id: string;
  name: string;
  tacticKey: string;
  techniques: TacticalTechnique[];
}

const TACTICAL_COLUMNS: TacticalTactic[] = [
  {
    id: 'TA0002',
    name: 'Execution',
    tacticKey: 'execution',
    techniques: [
      { id: 'T1059', name: 'Command & Scripting', description: 'Executes scripts, shells or command interpreters' },
      { id: 'T1059.004', name: 'Unix Shell', description: 'Execution via /bin/sh, /bin/bash or ash' },
      { id: 'T1059.001', name: 'PowerShell', description: 'PowerShell script or command invocation' },
      { id: 'T1204', name: 'User Execution', description: 'Victim interaction opening malware payload' },
      { id: 'T1106', name: 'Native API', description: 'Direct syscall execution (execve, mprotect)' },
    ],
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    tacticKey: 'persistence',
    techniques: [
      { id: 'T1547', name: 'Boot / Autostart', description: 'Registry Run keys, startup folders, systemd init' },
      { id: 'T1053', name: 'Scheduled Task', description: 'Cron jobs, systemd timers, at/schtasks' },
      { id: 'T1543', name: 'System Process', description: 'Creates or modifies background service/daemon' },
      { id: 'T1546', name: 'Event Trigger', description: 'WMI events, trap handlers, shell profile hooks' },
    ],
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    tacticKey: 'defense-evasion',
    techniques: [
      { id: 'T1497', name: 'Sandbox Evasion', description: 'RDTSC timing, mouse check, hypervisor artifacts' },
      { id: 'T1027', name: 'Obfuscated Files', description: 'Base64 cradles, XOR strings, packed payloads' },
      { id: 'T1055', name: 'Process Injection', description: 'Process hollowing, thread hijack, ptrace inject' },
      { id: 'T1070', name: 'Indicator Removal', description: 'Log clearing, memory unlinking, self-deletion' },
    ],
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    tacticKey: 'credential-access',
    techniques: [
      { id: 'T1003', name: 'OS Cred Dumping', description: 'Dumping /etc/shadow, SAM, LSASS memory' },
      { id: 'T1555', name: 'Password Stores', description: 'Chrome logins, KeePass database, wallet.dat' },
      { id: 'T1552', name: 'Unsecured Credentials', description: '.aws/credentials, id_rsa, environment keys' },
      { id: 'T1110', name: 'Brute Force', description: 'Password guessing or spraying' },
    ],
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    tacticKey: 'discovery',
    techniques: [
      { id: 'T1082', name: 'System Info Discovery', description: 'OS version, kernel release, CPU hardware info' },
      { id: 'T1083', name: 'File Discovery', description: 'Directory scanning, searching documents/keys' },
      { id: 'T1057', name: 'Process Discovery', description: 'Enumerating /proc, tasklist, running processes' },
      { id: 'T1016', name: 'Network Config', description: 'IP address, route table, network interfaces' },
    ],
  },
  {
    id: 'TA0011',
    name: 'Command & Control',
    tacticKey: 'command-and-control',
    techniques: [
      { id: 'T1071', name: 'App Layer Protocol', description: 'HTTP/HTTPS beaconing, DNS C2 tunneling' },
      { id: 'T1071.001', name: 'Web Protocols', description: 'Standard HTTP/S POST telemetry exfiltration' },
      { id: 'T1071.004', name: 'DNS Tunneling', description: 'Encoding commands/data inside TXT/A queries' },
      { id: 'T1041', name: 'Exfil Over C2', description: 'Data staged and transmitted back to controller' },
    ],
  },
];

export const MitreAttackGridCard: React.FC<MitreAttackGridCardProps> = ({
  verdict,
  events = [],
  onSelectTechnique,
  selectedTechniqueId,
}) => {
  // Aggregate technique hits from verdict + events
  const techniqueHits = useMemo(() => {
    const hits: Record<string, { count: number; name: string; severity: 'critical' | 'high' | 'medium' }> = {};

    // 1. From verdict.mitreTechniques or verdict.mitre_techniques
    const rawVerdictTechs = (verdict?.mitreTechniques || (verdict as any)?.mitre_techniques || []) as Array<
      MitreTechnique | string
    >;
    if (Array.isArray(rawVerdictTechs)) {
      rawVerdictTechs.forEach((t) => {
        if (typeof t === 'string') {
          const id = t.trim().toUpperCase();
          if (id && !hits[id]) {
            hits[id] = { count: 1, name: id, severity: 'high' };
          }
          return;
        }
        if (t && t.id) {
          const id = String(t.id).trim().toUpperCase();
          hits[id] = {
            count: t.count || 1,
            name: t.name || id,
            severity: (t.confidence ?? 0) >= 80 ? 'critical' : 'high',
          };
        }
      });
    }

    // 2. From event tags (e.g. mitre:T1059, mitre:T1497)
    events.forEach((ev) => {
      ev.tags?.forEach((tag) => {
        if (tag.toLowerCase().startsWith('mitre:')) {
          const techId = tag.slice(6).trim().toUpperCase();
          if (!techId) return;
          if (!hits[techId]) {
            hits[techId] = {
              count: 1,
              name: techId,
              severity: ev.severity === 'malicious' ? 'critical' : 'high',
            };
          } else {
            hits[techId].count += 1;
          }
        }
      });
    });

    return hits;
  }, [verdict, events]);

  const totalActiveTechniques = useMemo(() => {
    return Object.keys(techniqueHits).length;
  }, [techniqueHits]);

  return (
    <div
      id="mitre-attack-matrix-grid"
      className="bg-[#050B14] border border-[#143554] rounded-xl p-3 shadow-xl font-mono text-xs select-none flex flex-col gap-2.5 my-2"
    >
      {/* Header */}
      <div className="flex items-center justify-between pb-2 border-b border-[#143554] flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <div className="w-6 h-6 rounded-lg bg-cyan-950/80 border border-cyan-500/50 flex items-center justify-center text-cyan-400">
            <Crosshair className="w-3.5 h-3.5" />
          </div>
          <div>
            <h4 className="text-xs font-bold text-white tracking-wide flex items-center gap-2">
              <span>MITRE ATT&amp;CK Tactical Matrix</span>
              <span className="text-[10px] uppercase font-mono px-1.5 py-0.2 rounded bg-cyan-950 text-cyan-300 border border-cyan-500/40 font-bold">
                Enterprise 6-Tactic Grid
              </span>
            </h4>
            <p className="text-[10px] text-slate-400 font-sans">
              Click any highlighted technique pill to filter the forensic event stream
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-[10px]">
          {totalActiveTechniques > 0 ? (
            <span className="px-2 py-0.5 rounded bg-rose-950/80 border border-rose-500/50 text-rose-300 font-bold flex items-center gap-1 shadow-sm">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-pulse" />
              <span>{totalActiveTechniques} Active Technique{totalActiveTechniques !== 1 ? 's' : ''} Detected</span>
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              <span>0 Active Techniques Detected</span>
            </span>
          )}
        </div>
      </div>

      {totalActiveTechniques === 0 && (
        <div
          id="mitre-empty-state"
          className="px-3 py-2 rounded-lg bg-[#06121f] border border-emerald-500/30 text-slate-300 text-[11px] font-sans flex items-center justify-between"
        >
          <span>0 MITRE ATT&amp;CK techniques observed in this session.</span>
          <span className="font-mono text-[10px] text-emerald-400">CLEAN / NO TTP HITS</span>
        </div>
      )}

      {/* 6-Column Tactical Matrix Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
        {TACTICAL_COLUMNS.map((tactic) => {
          // Check if this tactic has active hits
          const activeInTactic = tactic.techniques.filter((t) => {
            const hit = techniqueHits[t.id.toUpperCase()] ||
              Object.keys(techniqueHits).some((k) => k.startsWith(t.id.toUpperCase()));
            return Boolean(hit);
          });

          return (
            <div
              key={tactic.id}
              className="flex flex-col gap-1.5 bg-[#06121f] border border-[#143554] rounded-lg p-2 overflow-hidden"
            >
              {/* Tactic Header */}
              <div className="flex items-center justify-between pb-1 border-b border-[#143554]/80 text-[10px]">
                <span className="font-bold text-cyan-300 truncate font-sans uppercase tracking-wider" title={tactic.name}>
                  {tactic.name}
                </span>
                <span
                  className={`px-1 rounded text-[9px] font-bold ${
                    activeInTactic.length > 0
                      ? 'bg-rose-900/60 text-rose-300 border border-rose-500/40'
                      : 'text-slate-500'
                  }`}
                >
                  {activeInTactic.length}
                </span>
              </div>

              {/* Techniques List in Column */}
              <div className="flex flex-col gap-1">
                {tactic.techniques.map((tech) => {
                  const techUpper = tech.id.toUpperCase();
                  const hit = techniqueHits[techUpper] ||
                    Object.entries(techniqueHits).find(([k]) => k.startsWith(techUpper))?.[1];

                  const isObserved = Boolean(hit);
                  const isSelected = selectedTechniqueId === tech.id;
                  const count = hit?.count || 0;

                  return (
                    <button
                      key={tech.id}
                      type="button"
                      id={`btn-mitre-tech-${tech.id.toLowerCase().replace(/[^a-z0-9]/g, '_')}`}
                      onClick={() => onSelectTechnique?.(tech.id)}
                      className={`text-left p-1.5 rounded transition-all cursor-pointer flex flex-col gap-0.5 border ${
                        isSelected
                          ? 'bg-cyan-500/25 border-cyan-400 text-cyan-200 ring-1 ring-cyan-400 shadow-[0_0_12px_rgba(6,182,212,0.4)]'
                          : isObserved
                          ? 'bg-rose-950/70 hover:bg-rose-900/80 border-rose-500/60 text-rose-200 shadow-[0_0_8px_rgba(244,63,94,0.3)] animate-in fade-in'
                          : 'bg-[#030912]/80 hover:bg-[#071524] border-[#102a43]/60 text-slate-500 hover:text-slate-300 opacity-60 hover:opacity-100'
                      }`}
                      title={`${tech.id}: ${tech.name} — ${tech.description}`}
                    >
                      <div className="flex items-center justify-between gap-1 w-full text-[9.5px]">
                        <span className={`font-bold font-mono truncate ${isObserved ? 'text-white' : 'text-slate-400'}`}>
                          {tech.id}
                        </span>
                        {isObserved && (
                          <span className="px-1 py-0.2 rounded-full bg-rose-500 text-white font-bold text-[8.5px] leading-tight shrink-0 shadow-sm">
                            {count}
                          </span>
                        )}
                      </div>
                      <span className={`text-[9.5px] truncate font-sans leading-tight ${isObserved ? 'text-rose-200 font-medium' : 'text-slate-500'}`}>
                        {tech.name}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

import React, { useState, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { AnalysisEvent, MitreTechnique, NetworkSinkEntry, ScoreBreakdownItem } from '../../types/telemetry';

export interface MitreMatrixModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const ENTERPRISE_TACTICS = [
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command & Control',
  'Exfiltration',
  'Impact',
] as const;

function normalizeTacticName(raw?: string): string {
  if (!raw) return 'Execution';
  const cleaned = raw.trim().toLowerCase().replace(/[_-]+/g, ' ').replace(/\s+and\s+/g, ' & ');
  const exact = ENTERPRISE_TACTICS.find((t) => t.toLowerCase() === cleaned);
  if (exact) return exact;
  if (cleaned.includes('command') && cleaned.includes('control')) return 'Command & Control';
  if (cleaned.includes('privilege')) return 'Privilege Escalation';
  if (cleaned.includes('defense') || cleaned.includes('evasion')) return 'Defense Evasion';
  if (cleaned.includes('credential')) return 'Credential Access';
  if (cleaned.includes('lateral')) return 'Lateral Movement';
  if (cleaned.includes('initial')) return 'Initial Access';
  if (cleaned.includes('persist')) return 'Persistence';
  if (cleaned.includes('discov')) return 'Discovery';
  if (cleaned.includes('collect')) return 'Collection';
  if (cleaned.includes('exfil')) return 'Exfiltration';
  if (cleaned.includes('impact')) return 'Impact';
  if (cleaned.includes('exec')) return 'Execution';
  return 'Execution';
}

function eventMatchesTech(ev: AnalysisEvent, techId: string): boolean {
  const baseId = techId.split('.')[0];
  return (ev.tags || []).some((tag) => tag === techId || tag === baseId || tag.startsWith(`${techId}.`));
}

function sinkMatchesTech(sink: NetworkSinkEntry, techId: string): boolean {
  const baseId = techId.split('.')[0];
  return (sink.ids_alerts || []).some(
    (alert) =>
      alert.mitre_technique === techId ||
      alert.mitre_technique === baseId ||
      (alert.mitre_technique || '').startsWith(`${techId}.`)
  );
}

function breakdownMatchesTech(item: ScoreBreakdownItem, techId: string): boolean {
  const baseId = techId.split('.')[0];
  return (
    item.technique_id === techId ||
    item.technique_id === baseId ||
    (item.technique_id || '').startsWith(`${techId}.`)
  );
}

export const MitreMatrixModal: React.FC<MitreMatrixModalProps> = ({ isOpen, onClose }) => {
  const { session, verdict, events, networkSinks } = useTelemetryContext();
  const sampleName = session.sample?.name || (session.id === 'standby' ? 'Hypervisor Standby' : session.id);

  const observedTechniques: MitreTechnique[] = useMemo(() => {
    const raw = verdict?.mitreTechniques || [];
    const byId = new Map<string, MitreTechnique>();
    for (const tech of raw) {
      if (!tech?.id) continue;
      const existing = byId.get(tech.id);
      if (existing) {
        existing.count = Math.max(existing.count || 1, tech.count || 1);
        existing.confidence = Math.max(existing.confidence || 0.8, tech.confidence || 0.8);
      } else {
        byId.set(tech.id, { ...tech });
      }
    }
    return Array.from(byId.values());
  }, [verdict]);

  const [selectedTech, setSelectedTech] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    if (observedTechniques.length === 0) {
      setSelectedTech(null);
    } else if (!selectedTech || !observedTechniques.some((t) => t.id === selectedTech)) {
      setSelectedTech(observedTechniques[0].id);
    }
  }, [isOpen, observedTechniques, selectedTech]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const tacticColumns = useMemo(() => {
    return ENTERPRISE_TACTICS.map((tacticName) => {
      const techs = observedTechniques.filter((t) => normalizeTacticName(t.tactic) === tacticName);
      return {
        name: tacticName,
        count: techs.length,
        techniques: techs.map((t) => ({
          ...t,
          sev: (t.confidence || 0.8) >= 0.85 ? 'danger' : 'warning',
        })),
      };
    });
  }, [observedTechniques]);

  const activeTacticCount = useMemo(
    () => tacticColumns.filter((col) => col.count > 0).length,
    [tacticColumns]
  );

  const selectedDetail = useMemo(() => {
    if (!selectedTech) return null;
    const tech = observedTechniques.find((t) => t.id === selectedTech);
    if (!tech) return null;

    const matchingEvents = events.filter((ev) => eventMatchesTech(ev, tech.id));
    const matchingSinks = networkSinks.filter((sink) => sinkMatchesTech(sink, tech.id));
    const matchingBreakdown = (verdict?.score_breakdown || []).filter((b) =>
      breakdownMatchesTech(b, tech.id)
    );

    const pids = new Set<number>();
    matchingEvents.forEach((ev) => {
      if (ev.actor?.pid !== undefined && ev.actor?.pid !== null) pids.add(ev.actor.pid);
    });
    matchingSinks.forEach((s) => {
      if (s.pid !== undefined && s.pid !== null) pids.add(s.pid);
    });

    const artifacts: string[] = [];
    matchingSinks.forEach((s) => {
      const alertNames = (s.ids_alerts || []).map((a) => a.name).join(', ');
      artifacts.push(
        `[PID ${s.pid}] ${s.type.toUpperCase()} ${s.request} -> ${s.response}${alertNames ? ` (${alertNames})` : ''}`
      );
    });
    matchingEvents.forEach((ev) => {
      const targetStr = ev.target?.path || ev.target?.domain || ev.target?.rule || ev.actor?.cmdline || ev.actor?.exe;
      artifacts.push(
        `[PID ${ev.actor?.pid ?? 'N/A'}] ${ev.category.toUpperCase()}:${ev.action}${targetStr ? ` — ${targetStr}` : ''}`
      );
    });
    matchingBreakdown.forEach((b) => {
      artifacts.push(`[+${b.points} pts] ${b.rule}: ${b.reason}`);
    });

    const hasHighSevEvent =
      matchingEvents.some((e) => e.severity === 'malicious') ||
      matchingSinks.some((s) => (s.ids_alerts || []).some((a) => a.severity === 'critical' || a.severity === 'high'));

    return {
      id: tech.id,
      name: tech.name,
      tactic: normalizeTacticName(tech.tactic),
      severity: hasHighSevEvent || (tech.confidence || 0.8) >= 0.85 ? 'MALICIOUS' : 'SUSPICIOUS',
      confidence: `${Math.round((tech.confidence || 0.8) * 100)}%`,
      pids: pids.size > 0 ? Array.from(pids).join(', ') : 'Not bound to live PID',
      eventsCount: matchingEvents.length + matchingSinks.length || tech.count || 0,
      sources: tech.sources && tech.sources.length > 0 ? tech.sources.join(', ') : null,
      artifactSummary:
        artifacts.length > 0
          ? artifacts.slice(0, 4).join('\n')
          : 'Attributed in session analysis summary (no individual syscall/socket record archived for this technique).',
      desc: `Attributed to ${normalizeTacticName(tech.tactic)} tactic based on recorded ${sampleName} detonation telemetry.`,
    };
  }, [selectedTech, observedTechniques, events, networkSinks, verdict, sampleName]);

  if (!isOpen) return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="mitre-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[1400px] h-[840px] max-h-[95vh] bg-[#081624] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-[#e74c3c] text-base">🎯</span>
            <span id="mitre-modal-title" className="truncate">
              MITRE ATT&CK® Enterprise Matrix — {sampleName}
            </span>
            <span
              className={`text-white text-[10px] font-bold px-2 py-0.5 rounded ml-2 whitespace-nowrap ${
                observedTechniques.length > 0 ? 'bg-[#e74c3c]' : 'bg-slate-700 text-slate-300'
              }`}
            >
              {observedTechniques.length} {observedTechniques.length === 1 ? 'TECHNIQUE' : 'TECHNIQUES'} OBSERVED ({activeTacticCount} {activeTacticCount === 1 ? 'TACTIC' : 'TACTICS'})
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        {observedTechniques.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center p-10 text-center bg-[#06111d]">
            <div className="w-14 h-14 rounded-full border border-[#143554] bg-[#091a2b] flex items-center justify-center text-2xl mb-3">
              🎯
            </div>
            <div className="text-sm font-bold text-white mb-1 font-sans">
              No MITRE ATT&CK® Techniques Observed
            </div>
            <p className="text-xs text-[#799ab8] max-w-md font-sans leading-relaxed">
              This session has no behavioral, network IDS, or CAPA technique attributions recorded in its telemetry ledger.
            </p>
          </div>
        ) : (
          <div className="flex-1 flex flex-col overflow-hidden">
            {/* Scrollable 12 Tactics Columns */}
            <div className="flex-1 flex gap-2 p-3 bg-[#06111d] overflow-x-auto min-h-0">
              {tacticColumns.map((tac) => (
                <div
                  key={tac.name}
                  className="min-w-[160px] flex-1 bg-[#0a1b2d] border border-[#143554] rounded flex flex-col overflow-hidden"
                >
                  <div className="bg-[#0f2842] p-2 border-b border-[#143554] text-[11px] font-bold text-[#cfddec] flex justify-between items-center flex-shrink-0">
                    <span className="truncate pr-1">{tac.name}</span>
                    <span
                      className={`font-mono text-[10px] px-1 rounded ${
                        tac.count > 0 ? 'bg-[#e74c3c]/20 text-[#e74c3c]' : 'text-slate-500'
                      }`}
                    >
                      {tac.count}
                    </span>
                  </div>
                  <div className="p-1.5 flex flex-col gap-1.5 overflow-y-auto flex-1">
                    {tac.techniques.length === 0 ? (
                      <div className="text-[10px] text-slate-600 text-center py-4 font-sans">
                        None observed
                      </div>
                    ) : (
                      tac.techniques.map((tech) => (
                        <div
                          key={tech.id}
                          onClick={() => setSelectedTech(tech.id)}
                          className={`p-2 rounded bg-[#0d2238] border border-[#163e63] cursor-pointer text-[11px] transition-all ${
                            selectedTech === tech.id
                              ? 'border-[#00b4d8] shadow-[0_0_10px_rgba(0,180,216,0.3)] bg-[#143554]'
                              : 'hover:border-[#00b4d8]'
                          } ${
                            tech.sev === 'danger'
                              ? 'border-l-[3px] border-l-[#e74c3c]'
                              : 'border-l-[3px] border-l-[#f39c12]'
                          }`}
                        >
                          <div className="font-mono text-[9.5px] text-[#799ab8]">{tech.id}</div>
                          <div className="font-semibold text-white leading-tight font-sans mt-0.5">
                            {tech.name}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              ))}
            </div>

            {/* Selected Technique Details Pane */}
            {selectedDetail && (
              <div className="h-56 bg-[#091a2b] border-t border-[#143554] flex p-4 gap-6 flex-shrink-0">
                <div className="flex-1 overflow-y-auto">
                  <div className="flex items-center gap-2.5 mb-2 flex-wrap">
                    <span className="font-mono text-sm font-bold text-[#00b4d8]">{selectedDetail.id}</span>
                    <span className="text-sm font-bold text-white font-sans">{selectedDetail.name}</span>
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                        selectedDetail.severity === 'MALICIOUS'
                          ? 'bg-[#e74c3c] text-white'
                          : 'bg-[#f39c12] text-black'
                      }`}
                    >
                      {selectedDetail.severity}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-[#0d2238] border border-[#163e63] text-[#799ab8]">
                      {selectedDetail.tactic}
                    </span>
                  </div>
                  <p className="text-xs text-[#9bb7d4] leading-relaxed mb-2 font-sans">
                    {selectedDetail.desc}
                    {selectedDetail.sources ? ` Sources: ${selectedDetail.sources}.` : ''}
                  </p>
                  <div className="text-[11px] font-bold text-[#cfddec] mb-1">OBSERVED ARTIFACT IN TASK:</div>
                  <pre className="bg-[#06111d] border border-[#143554] rounded p-2 font-mono text-[11px] text-[#00b4d8] whitespace-pre-wrap break-all select-all">
                    {selectedDetail.artifactSummary}
                  </pre>
                </div>

                <div className="w-64 bg-[#071524] border border-[#143554] rounded p-3 flex flex-col justify-between flex-shrink-0">
                  <div>
                    <div className="text-[11px] font-bold text-[#799ab8] mb-2 uppercase">TECHNIQUE METRICS</div>
                    <div className="text-xs text-[#cfddec] mb-1 font-sans">
                      Confidence: <span className="text-[#2ecc71] font-bold">{selectedDetail.confidence}</span>
                    </div>
                    <div className="text-xs text-[#cfddec] mb-1 font-sans">
                      Executing PID: <span className="font-mono text-[#00b4d8]">{selectedDetail.pids}</span>
                    </div>
                    <div className="text-xs text-[#cfddec] font-sans">
                      Events Triggered: <span className="font-bold text-white">{selectedDetail.eventsCount}</span>
                    </div>
                  </div>
                  <button
                    onClick={() => navigator.clipboard?.writeText(selectedDetail.id)}
                    className="w-full bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-xs font-semibold py-1 rounded cursor-pointer transition-colors"
                  >
                    📋 Copy Technique IOC
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>,
    document.body
  );
};

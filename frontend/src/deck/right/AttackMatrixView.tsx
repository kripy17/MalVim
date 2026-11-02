import React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Flame,
  Terminal,
  Key,
  Database,
  ExternalLink,
} from 'lucide-react';
import { VerdictSummary } from '../../types/telemetry';

interface AttackMatrixViewProps {
  verdict: VerdictSummary;
}

export const AttackMatrixView: React.FC<AttackMatrixViewProps> = ({ verdict }) => {
  const isMalicious = verdict.verdict === 'MALICIOUS';

  return (
    <div className="flex flex-col h-full overflow-y-auto p-3 font-sans space-y-3">
      {/* Dynamic Verdict Banner */}
      <div
        className={`p-4 rounded-xl border transition-all ${
          isMalicious
            ? 'bg-red-950/25 border-red-500/50 shadow-lg shadow-red-500/10'
            : 'bg-amber-950/25 border-amber-500/50'
        }`}
      >
        <div className="flex items-center justify-between gap-3 mb-2">
          <div className="flex items-center gap-2.5">
            <div
              className={`p-2 rounded-lg ${
                isMalicious ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-300'
              }`}
            >
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <div className="text-[11px] font-mono font-bold tracking-wider text-faint uppercase">
                Dynamic Behavioral Verdict
              </div>
              <div
                className={`text-xl font-bold font-mono tracking-tight ${
                  isMalicious ? 'text-red-400' : 'text-amber-300'
                }`}
              >
                {verdict.verdict} (Score: {verdict.score}/100)
              </div>
            </div>
          </div>

          <div className="text-right font-mono text-xs">
            <div className="text-faint">Confidence</div>
            <div className="text-base font-bold text-primary">{verdict.confidence}%</div>
          </div>
        </div>

        {/* Threat Signatures Pill Row */}
        <div className="space-y-1 mt-2">
          <div className="text-[10px] font-mono text-faint uppercase">Detected Signatures:</div>
          <div className="flex flex-wrap gap-1.5">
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
        </div>
      </div>

      {/* Offline Extracted RAT Configurations (Demonstrating salvaged decoders) */}
      {verdict.extractedConfigs && (
        <div className="panel p-3 bg-surface border-subtle">
          <div className="flex items-center gap-2 text-xs font-mono font-bold text-indigo-400 mb-2">
            <Key className="h-3.5 w-3.5" />
            <span>EXTRACTED C2 &amp; DECODER ARTIFACTS</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
            <div className="p-2 rounded bg-inset border border-subtle">
              <span className="text-faint">Family: </span>
              <span className="text-slate-200 font-bold">{verdict.extractedConfigs.family}</span>
            </div>
            <div className="p-2 rounded bg-inset border border-subtle">
              <span className="text-faint">C2 Servers: </span>
              <span className="text-cyan-300">{verdict.extractedConfigs.c2Servers.join(', ')}</span>
            </div>
            <div className="p-2 rounded bg-inset border border-subtle">
              <span className="text-faint">Mutex: </span>
              <span className="text-amber-300">{verdict.extractedConfigs.mutex}</span>
            </div>
            <div className="p-2 rounded bg-inset border border-subtle">
              <span className="text-faint">Install Target: </span>
              <span className="text-emerald-300">{verdict.extractedConfigs.installPath}</span>
            </div>
          </div>
        </div>
      )}

      {/* MITRE ATT&CK Matrix Grid */}
      <div className="space-y-2">
        <div className="text-[11px] font-mono text-faint uppercase tracking-wider flex items-center justify-between">
          <span>MITRE ATT&amp;CK Matrix Correlation</span>
          <span className="text-cyan-400">{verdict.mitreTechniques.length} Techniques Observed</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {verdict.mitreTechniques.map((tech) => (
            <div
              key={tech.id}
              className="p-2.5 rounded-xl bg-surface hover:bg-elevated border border-subtle text-xs transition-colors"
            >
              <div className="flex items-center justify-between gap-1 mb-1 font-mono">
                <span className="font-bold text-indigo-400">{tech.id}</span>
                <span className="text-[10px] px-1.5 py-0.2 rounded bg-inset border border-subtle text-muted">
                  {tech.tactic}
                </span>
              </div>
              <div className="text-slate-200 font-medium mb-1 truncate">{tech.name}</div>
              <div className="flex items-center justify-between text-[10px] font-mono text-faint">
                <span>Confidence: {tech.confidence}%</span>
                <span className="text-cyan-400 font-semibold">{tech.count} events</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

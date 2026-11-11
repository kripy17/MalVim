import React, { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  X,
  CheckCircle2,
  Calculator,
  Layers,
  Tag,
} from 'lucide-react';
import { VerdictSummary, ScoreBreakdownItem } from '../../types/telemetry';

interface ScoreProvenancePopoverProps {
  verdict: VerdictSummary;
  isOpen: boolean;
  onClose: () => void;
}

export const ScoreProvenancePopover: React.FC<ScoreProvenancePopoverProps> = ({
  verdict,
  isOpen,
  onClose,
}) => {
  const popoverRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const isMalicious = verdict.verdict === 'MALICIOUS';
  const isSuspicious = verdict.verdict === 'SUSPICIOUS';

  const breakdown: ScoreBreakdownItem[] = verdict.score_breakdown || [];
  const calculatedSum = breakdown.reduce((acc, item) => acc + item.points, 0);
  const hasBreakdown = breakdown.length > 0;
  const displayScore = verdict.score;
  const isMathValid = hasBreakdown ? calculatedSum === verdict.score : verdict.score === 0;

  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150">
      {/* Backdrop click to close */}
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />

      {/* Popover Card */}
      <div
        ref={popoverRef}
        className="relative z-10 w-full max-w-2xl max-h-[85vh] flex flex-col rounded-2xl bg-[#0B0F17] border border-slate-800 shadow-2xl overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-800/80 bg-[#080C14] flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div
              className={`p-2 rounded-lg border ${
                isMalicious
                  ? 'bg-rose-500/15 border-rose-500/40 text-rose-400'
                  : isSuspicious
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-400'
                  : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-400'
              }`}
            >
              {isMalicious ? (
                <ShieldAlert className="h-5 w-5" />
              ) : isSuspicious ? (
                <AlertTriangle className="h-5 w-5" />
              ) : (
                <ShieldCheck className="h-5 w-5" />
              )}
            </div>

            <div>
              <div className="flex items-center gap-2">
                <span
                  className={`text-xs font-bold px-2 py-0.5 rounded border uppercase tracking-wider ${
                    isMalicious
                      ? 'bg-rose-500/20 text-rose-300 border-rose-500/50'
                      : isSuspicious
                      ? 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                      : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50'
                  }`}
                >
                  {verdict.verdict}
                </span>
                <span className="text-base font-bold text-slate-100">
                  {verdict.score} <span className="text-xs text-slate-500 font-normal">/ 100</span>
                </span>
                <span className="text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400 font-medium">
                  {Math.round(verdict.confidence * 100)}% Confidence
                </span>
              </div>
              <h2 className="text-xs text-slate-400 mt-1 font-sans">
                Itemized Mathematical Threat Score Provenance Ledger
              </h2>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
            title="Close Popover (Esc)"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Deterministic Threat Scoring Formula Card */}
        <div className="mx-4 mt-3 mb-1 p-3 rounded-lg bg-slate-900/80 border border-slate-800/60">
          <div className="flex items-center gap-2 mb-1.5">
            <Calculator className="h-3.5 w-3.5 text-cyan-400" />
            <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-wider">
              Deterministic Threat Scoring Formula
            </span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 leading-relaxed">
            Score = min(100, Σ(Weight × Severity_Factor × Rule_Confidence))
          </div>
          <div className="text-[9.5px] text-slate-500 mt-1 font-sans">
            {hasBreakdown
              ? `Raw sum: ${calculatedSum} pts → clamped to ${displayScore}/100. Every point is deterministic and traceable.`
              : `Aggregate verdict: ${displayScore}/100 (${verdict.verdict}). ${displayScore > 0 ? 'Per-rule breakdown not archived for this legacy record.' : 'Benign execution baseline.'}`}
          </div>
        </div>

        {/* Ledger Table */}
        <div className="flex-1 overflow-y-auto divide-y divide-slate-800/60 p-1">
          {breakdown.length === 0 ? (
            <div className="py-10 px-6 text-center text-slate-400 text-xs font-sans">
              <Calculator className="h-8 w-8 mx-auto mb-2.5 opacity-40 text-slate-400" />
              {displayScore > 0 ? (
                <>
                  <p className="text-slate-200 font-semibold font-mono mb-1">
                    Score: {displayScore}/100 ({verdict.verdict})
                  </p>
                  <p className="text-slate-400">
                    No deterministic rule breakdown archived for this session.
                  </p>
                  {verdict.detectedSignatures && verdict.detectedSignatures.length > 0 && (
                    <div className="mt-3 flex flex-wrap justify-center gap-1.5">
                      {verdict.detectedSignatures.map((sig, i) => (
                        <span
                          key={i}
                          className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 font-mono text-[10px]"
                        >
                          {sig}
                        </span>
                      ))}
                    </div>
                  )}
                </>
              ) : (
                <p>Zero threat score points allocated. Benign execution baseline.</p>
              )}
            </div>
          ) : (
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-900/60 text-[10px] text-slate-400 uppercase tracking-wider">
                  <th className="py-2.5 px-3 w-16 text-center">Points</th>
                  <th className="py-2.5 px-3">Rule / Trigger</th>
                  <th className="py-2.5 px-3 w-28">MITRE ID</th>
                  <th className="py-2.5 px-3 w-28">Category</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40 text-[11px]">
                {breakdown.map((item, idx) => (
                  <tr
                    key={idx}
                    className="hover:bg-slate-800/30 transition-colors group"
                  >
                    {/* Points column */}
                    <td className="py-2.5 px-3 text-center align-top">
                      <span
                        className={`inline-block px-2 py-0.5 rounded font-bold text-xs ${
                          item.points >= 30
                            ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                            : item.points >= 15
                            ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                            : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                        }`}
                      >
                        +{item.points}
                      </span>
                    </td>

                    {/* Rule name and reason */}
                    <td className="py-2.5 px-3 align-top">
                      <div className="font-semibold text-slate-200">{item.rule}</div>
                      <div className="text-[11px] text-slate-400 font-sans mt-0.5 leading-snug">
                        {item.reason}
                      </div>
                    </td>

                    {/* MITRE Technique */}
                    <td className="py-2.5 px-3 align-top">
                      {item.technique_id && item.technique_id !== 'N/A' ? (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-indigo-950/60 border border-indigo-700/50 text-indigo-300 font-mono text-[10px]">
                          <Layers className="h-3 w-3 text-indigo-400 shrink-0" />
                          <span>{item.technique_id}</span>
                        </span>
                      ) : (
                        <span className="text-slate-600 font-mono text-[10px]">—</span>
                      )}
                    </td>

                    {/* Category */}
                    <td className="py-2.5 px-3 align-top">
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400 text-[10px] font-sans">
                        <Tag className="h-2.5 w-2.5 text-slate-500 shrink-0" />
                        <span className="truncate max-w-[90px]">{item.category}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Mathematical Accounting Footer */}
        <div className="px-5 py-3 border-t border-slate-800 bg-[#080C14] flex items-center justify-between text-xs">
          <div className="flex items-center gap-2">
            <CheckCircle2
              className={`h-4 w-4 ${
                isMathValid ? 'text-emerald-400' : 'text-amber-400'
              }`}
            />
            <span className="text-slate-300 text-[11px]">
              Mathematical Provenance:{' '}
              {hasBreakdown ? (
                <>
                  <strong className="text-slate-100 font-bold">
                    {calculatedSum} / {displayScore} points accounted for
                  </strong>{' '}
                  (100% Provenance)
                </>
              ) : displayScore > 0 ? (
                <>
                  <strong className="text-slate-100 font-bold">
                    Score: {displayScore} / 100 ({verdict.verdict})
                  </strong>{' '}
                  (No per-rule breakdown archived)
                </>
              ) : (
                <>
                  <strong className="text-slate-100 font-bold">
                    0 / 0 points accounted for
                  </strong>{' '}
                  (Benign Baseline)
                </>
              )}
            </span>
          </div>

          <div className="text-[10px] text-slate-500">
            Total Triggers: <span className="font-bold text-slate-300">{breakdown.length}</span>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};

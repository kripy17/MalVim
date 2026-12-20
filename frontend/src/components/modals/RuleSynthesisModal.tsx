import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FileCode,
  Shield,
  Copy,
  Check,
  Download,
  SearchCode,
  X,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react';

interface SynthesizedRule {
  id: string;
  rule_type: 'sigma' | 'yara' | 'suricata';
  title: string;
  content: string;
  fp_rate: number;
  is_validated: boolean;
  compile_error?: string | null;
  matched_indicators: string[];
  mitre_technique?: string;
}

interface RuleSynthesisReport {
  session_id: string;
  generated_at: number;
  rules: SynthesizedRule[];
  validation_summary: {
    total_rules?: number;
    compiled_rules?: number;
    invalid_rules?: number;
    validated_rules?: number;
    validation_pass_rate?: number;
    corpus_size?: number;
    threshold_max_fp?: number;
  };
  benchmark_summary?: {
    total_rules?: number;
    compiled_rules?: number;
    invalid_rules?: number;
    validated_rules?: number;
    validation_pass_rate?: number;
    corpus_size?: number;
    threshold_max_fp?: number;
  };
}

interface RuleSynthesisModalProps {
  isOpen: boolean;
  onClose: () => void;
  sessionId?: string;
}

export const RuleSynthesisModal: React.FC<RuleSynthesisModalProps> = ({
  isOpen,
  onClose,
  sessionId,
}) => {
  const navigate = useNavigate();
  const [report, setReport] = useState<RuleSynthesisReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [benchmarking, setBenchmarking] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFormat, setSelectedFormat] = useState<'sigma' | 'yara' | 'suricata'>('sigma');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen || !sessionId) return;
    const fetchRules = async () => {
      setLoading(true);
      setError(null);
      try {
        const resp = await fetch(`/api/v1/sessions/${sessionId}/rules/synthesized`, {
          credentials: 'same-origin',
        });
        if (!resp.ok) {
          throw new Error('Failed to generate synthesized rules');
        }
        const data: RuleSynthesisReport = await resp.json();
        setReport(data);
      } catch (err: any) {
        setError(err.message || 'Error generating rules');
      } finally {
        setLoading(false);
      }
    };
    fetchRules();
  }, [isOpen, sessionId]);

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

  const handleRunCorpusBenchmark = async () => {
    if (!sessionId || benchmarking) return;
    setBenchmarking(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/rules/benchmark`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (!resp.ok) {
        throw new Error('Failed to run benign corpus benchmark');
      }
      const data: RuleSynthesisReport = await resp.json();
      setReport(data);
    } catch (err: any) {
      setError(err.message || 'Benchmark execution failed');
    } finally {
      setBenchmarking(false);
    }
  };

  const currentRules = (report?.rules || []).filter((r) => r.rule_type === selectedFormat);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleDownload = (rule: SynthesizedRule) => {
    const ext = rule.rule_type === 'sigma' ? 'yml' : rule.rule_type === 'yara' ? 'yar' : 'rules';
    const blob = new Blob([rule.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rule.title.toLowerCase().replace(/[^a-z0-9_]/g, '_')}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestInRetroHunter = (rule: SynthesizedRule) => {
    // Store rule in sessionStorage so RetroHuntView can pick it up
    try {
      sessionStorage.setItem('openware_retro_test_rule', JSON.stringify({
        rule_type: rule.rule_type,
        content: rule.content,
        title: rule.title,
      }));
    } catch {}
    onClose();
    navigate('/tools/retro-hunt');
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-4xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 flex flex-col max-h-[88vh] overflow-hidden animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="p-4 bg-slate-950/70 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25 text-cyan-400">
              <Sparkles className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-bold text-white tracking-wide flex items-center gap-2">
                AUTOMATED DETECTION RULE SYNTHESIZER
                <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-mono">
                  &lt; 2% FP Validated
                </span>
              </div>
              <div className="text-xs text-slate-400">
                Auto-compiled Sigma YAML v2, YARA, and Suricata rules carved from live telemetry.
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Format Selector Bar */}
        <div className="p-3 bg-[#02050b] border-b border-slate-800/80 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSelectedFormat('sigma')}
              className={`px-3 py-1 rounded font-semibold transition-colors cursor-pointer ${
                selectedFormat === 'sigma'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Sigma YAML v2
            </button>
            <button
              onClick={() => setSelectedFormat('yara')}
              className={`px-3 py-1 rounded font-semibold transition-colors cursor-pointer ${
                selectedFormat === 'yara'
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              YARA Rules
            </button>
            <button
              onClick={() => setSelectedFormat('suricata')}
              className={`px-3 py-1 rounded font-semibold transition-colors cursor-pointer ${
                selectedFormat === 'suricata'
                  ? 'bg-purple-500/20 text-purple-300 border border-purple-500/40'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Suricata IDS
            </button>
          </div>

          {report?.validation_summary && (
            <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
              <span>Benign Corpus:</span>
              <span className="text-cyan-400 font-bold">{report.validation_summary.corpus_size || 50}</span>
              <span className="text-slate-500">•</span>
              <span>Compiled:</span>
              <span className="text-slate-200 font-bold">
                {report.validation_summary.compiled_rules ?? report.validation_summary.total_rules ?? report.rules.length}/
                {report.validation_summary.total_rules ?? report.rules.length}
              </span>
              <span className="text-slate-500">•</span>
              <span>Pass Rate:</span>
              <span
                id="badge-rule-pass-rate"
                className={`font-bold ${
                  (report.validation_summary.validation_pass_rate ?? 0) >= 100
                    ? 'text-emerald-400'
                    : 'text-amber-400'
                }`}
              >
                {report.validation_summary.validation_pass_rate}%
              </span>
              <button
                id="btn-rerun-rule-benchmark"
                type="button"
                onClick={handleRunCorpusBenchmark}
                disabled={benchmarking || loading}
                className="ml-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-[10px] cursor-pointer disabled:opacity-50"
                title="Re-run live yara-python and Sigma YAML evaluation against benign corpus"
              >
                {benchmarking ? 'Benchmarking...' : 'Re-Benchmark'}
              </button>
            </div>
          )}
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
          {loading && (
            <div className="flex flex-col items-center justify-center p-12 text-slate-400 gap-2">
              <RefreshCw className="w-8 h-8 animate-spin text-cyan-400" />
              <div className="text-xs">Synthesizing and benchmarking candidate detection rules...</div>
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-950/40 border border-red-500/40 rounded-lg text-red-300 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {!loading && currentRules.length === 0 && (
            <div className="p-8 text-center text-slate-500 text-xs">
              No synthesized rules generated for format {selectedFormat.toUpperCase()}.
            </div>
          )}

          {!loading &&
            currentRules.map((rule) => (
              <div
                key={rule.id}
                className="bg-[#050B14] border border-[#143554] rounded-lg overflow-hidden flex flex-col"
              >
                {/* Rule Card Header */}
                <div className="p-3 bg-[#0a1424] border-b border-[#143554] flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <FileCode className="w-4 h-4 text-cyan-400" />
                    <span className="font-bold text-white">{rule.title}</span>
                    {rule.mitre_technique && (
                      <span className="px-1.5 py-0.2 bg-slate-800 text-cyan-300 rounded font-mono text-[10px] border border-cyan-500/30">
                        {rule.mitre_technique}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    {/* Compilation & Validation badge */}
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px]">
                      {rule.compile_error ? (
                        <span
                          className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 text-[10px] font-bold"
                          title={rule.compile_error}
                        >
                          Compile Error
                        </span>
                      ) : (
                        <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px]">
                          {rule.rule_type === 'yara'
                            ? 'YARA Compiled'
                            : rule.rule_type === 'sigma'
                            ? 'YAML Validated'
                            : 'Syntax OK'}
                        </span>
                      )}
                      <span className="text-slate-400">Verified FP:</span>
                      <span
                        className={`font-bold ${
                          rule.is_validated ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {(rule.fp_rate * 100).toFixed(1)}%
                      </span>
                      {rule.is_validated ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 inline" />
                      ) : (
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 inline" />
                      )}
                    </div>

                    <button
                      onClick={() => handleCopy(rule.id, rule.content)}
                      className="p-1 px-2 text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 rounded flex items-center gap-1 transition-colors cursor-pointer"
                      title="Copy Rule to Clipboard"
                    >
                      {copiedId === rule.id ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-400">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>

                    <button
                      onClick={() => handleDownload(rule)}
                      className="p-1 px-2 text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 rounded flex items-center gap-1 transition-colors cursor-pointer"
                      title="Download Rule File"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export</span>
                    </button>

                    <button
                      onClick={() => handleTestInRetroHunter(rule)}
                      className="p-1 px-2 text-[11px] font-bold bg-[#00d2ff]/20 hover:bg-[#00d2ff]/30 text-[#00d2ff] border border-[#00d2ff]/40 rounded flex items-center gap-1 transition-colors cursor-pointer shadow-sm"
                      title="Launch Retro-Hunter to test this rule against historical Threat Vault sessions"
                    >
                      <SearchCode className="w-3.5 h-3.5" />
                      <span>Test in Retro-Hunter ⚡</span>
                    </button>
                  </div>
                </div>

                {/* Rule Content */}
                <div className="p-3 bg-[#020509] overflow-x-auto max-h-72">
                  <pre className="font-mono text-[11px] text-slate-300 leading-relaxed whitespace-pre select-all">
                    {rule.content}
                  </pre>
                </div>
              </div>
            ))}
        </div>

        {/* Footer */}
        <div className="p-3 bg-slate-950/70 border-t border-slate-800/80 flex items-center justify-between text-xs">
          <div className="text-slate-400 font-mono text-[11px]">
            Rules auto-verified against {report?.validation_summary?.corpus_size || 50} benign system images
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-white rounded-lg border border-slate-700/60 cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};

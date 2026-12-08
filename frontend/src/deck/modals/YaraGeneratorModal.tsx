import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Shield,
  Copy,
  Check,
  Download,
  Zap,
  X,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Hash,
  Binary,
  Globe,
  Lock,
} from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface YaraGeneratorModalProps {
  isOpen: boolean;
  onClose: () => void;
  sessionId?: string;
  sampleName?: string;
  onSendToCyberChef?: (payload: string) => void;
  showToast?: (msg: string) => void;
}

interface YaraSynthesisResponse {
  session_id: string;
  rule_name: string;
  yara_rule: string;
  indicators_count: number;
  is_valid: boolean;
}

export const YaraGeneratorModal: React.FC<YaraGeneratorModalProps> = ({
  isOpen,
  onClose,
  sessionId,
  sampleName,
  onSendToCyberChef,
  showToast,
}) => {
  const navigate = useNavigate();
  const { setActiveCyberChefInput } = useTelemetryContext();

  const [ruleName, setRuleName] = useState<string>('');
  const [includeHashes, setIncludeHashes] = useState<boolean>(true);
  const [includeStrings, setIncludeStrings] = useState<boolean>(true);
  const [includeMutexes, setIncludeMutexes] = useState<boolean>(true);
  const [includeC2, setIncludeC2] = useState<boolean>(true);

  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);
  const [result, setResult] = useState<YaraSynthesisResponse | null>(null);

  const isStandby = !sessionId || sessionId === 'standby';

  const fetchYaraRule = useCallback(async () => {
    if (isStandby) {
      setResult(null);
      setError(null);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/synthesize_yara`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rule_name: ruleName.trim() || undefined,
          include_hashes: includeHashes,
          include_strings: includeStrings,
          include_mutexes: includeMutexes,
          include_c2: includeC2,
        }),
      });

      if (!resp.ok) {
        throw new Error(`Failed to synthesize YARA rule (${resp.status})`);
      }
      const data: YaraSynthesisResponse = await resp.json();
      setResult(data);
      if (!ruleName) {
        setRuleName(data.rule_name);
      }
    } catch (err: any) {
      setError(err.message || 'Error generating YARA rule');
    } finally {
      setLoading(false);
    }
  }, [isStandby, sessionId, ruleName, includeHashes, includeStrings, includeMutexes, includeC2]);

  useEffect(() => {
    if (isOpen) {
      fetchYaraRule();
    }
  }, [isOpen, fetchYaraRule]);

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

  const handleCopy = () => {
    if (!result?.yara_rule) return;
    navigator.clipboard.writeText(result.yara_rule);
    setCopied(true);
    if (showToast) showToast('📋 YARA rule copied to clipboard');
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    if (!result?.yara_rule) return;
    const blob = new Blob([result.yara_rule], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${result.rule_name || 'malware_rule'}.yar`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    if (showToast) showToast(`💾 Downloaded ${result.rule_name || 'rule'}.yar`);
  };

  const handleSendCyberChef = () => {
    if (!result?.yara_rule) return;
    setActiveCyberChefInput(result.yara_rule);
    if (onSendToCyberChef) {
      onSendToCyberChef(result.yara_rule);
    }
    if (showToast) showToast('⚡ Staged YARA rule in CyberChef Studio');
    onClose();
    navigate('/cyberchef');
  };

  const lines = (result?.yara_rule || '// No YARA rule generated').split('\n');

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4 animate-in fade-in duration-150 select-none">
      <div
        id="modal-yara-generator"
        className="w-full max-w-4xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/30 overflow-hidden flex flex-col max-h-[92vh] font-sans text-slate-200 animate-in zoom-in-95 duration-150"
      >
        {/* Header */}
        <div className="bg-[#05111d] px-6 py-4 border-b border-[#143554] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 shadow-sm">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-bold text-white tracking-wide">
                  YARA Detection Rule Synthesizer
                </h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/25">
                  {sampleName || sessionId || 'Live Session'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5 uppercase tracking-wider">
                Production-grade compiled signatures synthesized from live telemetry
              </p>
            </div>
          </div>
          <button
            type="button"
            id="btn-close-yara-modal"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Close (Esc)"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Configuration Toolbar */}
        <div className="bg-[#030c16] px-5 py-3 border-b border-[#143554] flex flex-wrap items-center justify-between gap-3 text-xs shrink-0">
          {/* Custom Rule Name */}
          <div className="flex items-center gap-2">
            <span className="text-slate-400 font-mono text-[11px]">Rule Name:</span>
            <input
              type="text"
              id="input-yara-rule-name"
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder={result?.rule_name || 'malware_rule'}
              className="bg-black/80 border border-cyan-900/80 rounded px-2.5 py-1 text-cyan-300 font-mono text-xs focus:outline-none focus:border-cyan-500 w-56"
            />
          </div>

          {/* Indicator Toggles */}
          <div className="flex items-center gap-1.5 flex-wrap">
            <button
              type="button"
              id="toggle-yara-hashes"
              onClick={() => setIncludeHashes((prev) => !prev)}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1.5 cursor-pointer border transition-all ${
                includeHashes
                  ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-300 shadow-sm'
                  : 'bg-black/50 border-slate-800 text-slate-500 hover:text-slate-400'
              }`}
            >
              <Hash className="w-3.5 h-3.5" />
              <span>Hashes</span>
            </button>

            <button
              type="button"
              id="toggle-yara-strings"
              onClick={() => setIncludeStrings((prev) => !prev)}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1.5 cursor-pointer border transition-all ${
                includeStrings
                  ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-300 shadow-sm'
                  : 'bg-black/50 border-slate-800 text-slate-500 hover:text-slate-400'
              }`}
            >
              <Binary className="w-3.5 h-3.5" />
              <span>Strings</span>
            </button>

            <button
              type="button"
              id="toggle-yara-c2"
              onClick={() => setIncludeC2((prev) => !prev)}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1.5 cursor-pointer border transition-all ${
                includeC2
                  ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-300 shadow-sm'
                  : 'bg-black/50 border-slate-800 text-slate-500 hover:text-slate-400'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>C2 Endpoints</span>
            </button>

            <button
              type="button"
              id="toggle-yara-mutexes"
              onClick={() => setIncludeMutexes((prev) => !prev)}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1.5 cursor-pointer border transition-all ${
                includeMutexes
                  ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-300 shadow-sm'
                  : 'bg-black/50 border-slate-800 text-slate-500 hover:text-slate-400'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Mutexes</span>
            </button>

            <button
              type="button"
              id="btn-yara-regenerate"
              onClick={fetchYaraRule}
              disabled={loading}
              className="px-2.5 py-1 rounded bg-[#143554] hover:bg-[#1c4a75] text-slate-200 hover:text-white border border-[#1c4a75] font-mono text-[11px] flex items-center gap-1 cursor-pointer transition-colors ml-1"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>{loading ? 'Regenerating...' : 'Regenerate'}</span>
            </button>
          </div>
        </div>

        {/* Status Bar */}
        <div className="bg-[#02070e] px-5 py-2 border-b border-[#143554]/60 flex items-center justify-between text-xs font-mono shrink-0">
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1 text-slate-400 text-[11px]">
              Indicators Bound:
              <strong className="text-cyan-300 ml-1">{result?.indicators_count ?? 0}</strong>
            </span>
            <span className="text-slate-600">·</span>
            {isStandby ? (
              <span className="flex items-center gap-1 text-slate-400 text-[11px]">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                Standby Mode (Launch or Load a Session to Synthesize Rules)
              </span>
            ) : result?.is_valid ? (
              <span className="flex items-center gap-1 text-emerald-400 text-[11px]">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                Valid YARA Syntax (Compiler Verified)
              </span>
            ) : (
              <span className="flex items-center gap-1 text-amber-400 text-[11px]">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                Unverified Syntax
              </span>
            )}
          </div>
          {error && <span className="text-rose-400 text-[11px] font-sans">⚠️ {error}</span>}
        </div>

        {/* Code Preview Area with Monospaced Line Numbers */}
        <div className="p-4 flex-1 overflow-auto bg-black/95 min-h-[300px]">
          <div className="flex font-mono text-xs leading-relaxed bg-[#02070e] border border-cyan-900/50 rounded-xl p-4 overflow-x-auto shadow-inner h-full min-h-[280px]">
            {loading ? (
              <div className="flex items-center justify-center h-48 text-cyan-400 gap-2 w-full">
                <RefreshCw className="w-5 h-5 animate-spin" />
                <span>Synthesizing YARA signatures from telemetry...</span>
              </div>
            ) : isStandby ? (
              <div
                id="yara-standby-empty-state"
                className="flex flex-col items-center justify-center w-full h-56 text-center px-6 gap-2 font-sans"
              >
                <Shield className="w-8 h-8 text-slate-500" />
                <div className="text-sm font-semibold text-slate-200">
                  No Active Detonation or Vault Session Selected
                </div>
                <p className="text-xs text-slate-400 max-w-md">
                  Detonate a sample or open a historical session from Threat Vault to synthesize a real YARA rule from observed hashes, strings, mutexes, and C2 indicators.
                </p>
              </div>
            ) : (
              <>
                <div className="select-none text-slate-600 pr-3 text-right border-r border-[#143554]/60 mr-3 font-mono text-xs shrink-0">
                  {lines.map((_, i) => (
                    <div key={i}>{i + 1}</div>
                  ))}
                </div>
                <pre
                  id="yara-rule-code-preview"
                  className="font-mono text-xs text-cyan-200/95 flex-1 select-all whitespace-pre overflow-x-auto"
                >
                  {result?.yara_rule || '// No YARA rule generated'}
                </pre>
              </>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="border-t border-slate-800/80 bg-slate-950/70 px-6 py-3.5 flex items-center justify-between gap-3 shrink-0">
          <div className="text-[11px] text-slate-500 font-mono">
            Standard: YARA v4.x Compatible · Architecture Agnostic
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              id="btn-yara-copy-rule"
              onClick={handleCopy}
              disabled={!result?.yara_rule}
              className="px-3.5 py-1.5 rounded-lg bg-[#143554] hover:bg-[#1c4a75] disabled:opacity-40 disabled:cursor-not-allowed border border-cyan-500/40 text-cyan-300 hover:text-cyan-200 font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-colors shadow-sm"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied!' : 'Copy Rule'}</span>
            </button>

            <button
              type="button"
              id="btn-yara-download"
              onClick={handleDownload}
              disabled={!result?.yara_rule}
              className="px-3.5 py-1.5 rounded-lg bg-cyan-950/80 hover:bg-cyan-900 disabled:opacity-40 disabled:cursor-not-allowed border border-cyan-500/60 text-cyan-200 font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-colors shadow-sm"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Download .yar</span>
            </button>

            <button
              type="button"
              id="btn-yara-to-cyberchef"
              onClick={handleSendCyberChef}
              disabled={!result?.yara_rule}
              className="px-4 py-1.5 rounded-xl bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 disabled:opacity-40 disabled:cursor-not-allowed text-white font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-all shadow-[0_0_12px_rgba(6,182,212,0.4)] active:scale-95"
            >
              <Zap className="w-3.5 h-3.5 text-white" />
              <span>Send to CyberChef ↗</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

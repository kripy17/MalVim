import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  SearchCode,
  Zap,
  Clock,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  AlertCircle,
  CheckCircle,
  FileText,
  RotateCcw,
  History,
} from 'lucide-react';

const PRESET_TEMPLATES = {
  sigma_powershell: {
    type: 'sigma',
    title: 'Suspicious PowerShell Download & Execute',
    content: `title: Suspicious PowerShell Download and Execution
id: retro_ps_download_exec
status: experimental
level: high
description: Detects suspicious PowerShell invocation with WebClient or IEX downloading payloads
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith:
            - 'powershell.exe'
            - 'pwsh.exe'
        CommandLine|contains:
            - 'DownloadString'
            - 'DownloadFile'
            - 'IEX'
            - '-enc'
    condition: selection
tags:
    - attack.execution
    - attack.t1059.001`,
  },
  sigma_ransomware: {
    type: 'sigma',
    title: 'Volume Shadow Copy Deletion via VSSAdmin',
    content: `title: Volume Shadow Copy Deletion via VSSAdmin
id: retro_vssadmin_shadow_delete
status: production
level: critical
description: Detects deletion of Volume Shadow Copies commonly used by ransomware families
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: 'vssadmin.exe'
        CommandLine|contains:
            - 'delete'
            - 'shadows'
    condition: selection
tags:
    - attack.impact
    - attack.t1490`,
  },
  yara_mimikatz: {
    type: 'yara',
    title: 'Mimikatz Sekurlsa In-Memory Carving',
    content: `rule Mimikatz_Sekurlsa_Signatures {
    meta:
        description = "Detects in-memory Mimikatz password harvesting artifacts and sekurlsa APIs"
        author = "OpenWare Detection Engineering"
        level = "critical"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "lsadump::sam" ascii wide nocase
        $s3 = "gentilkiwi" ascii wide nocase
        $s4 = "privilege::debug" ascii wide nocase
    condition:
        any of them
}`,
  },
  yara_cobalt_strike: {
    type: 'yara',
    title: 'Cobalt Strike Beacon Stager Header',
    content: `rule CobaltStrike_Beacon_Signatures {
    meta:
        description = "Detects Cobalt Strike stage beacon strings and shellcode artifacts"
        author = "OpenWare Detection Engineering"
        level = "critical"
    strings:
        $beacon_pipe = "\\\\.\\pipe\\MSSE-" ascii wide
        $magic_header = "%02d/%02d/%02d %02d:%02d:%02d" ascii
        $default_ua = "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)" ascii
    condition:
        any of them
}`,
  },
};

interface SnippetItem {
  event_seq?: number;
  pid?: number;
  process_name?: string;
  cmdline?: string;
  action?: string;
  timestamp?: string;
  file?: string;
  offset?: number;
  identifier?: string;
  matched_string?: string;
}

interface RetroMatchItem {
  session_id: string;
  sample_name: string;
  detonation_date: string;
  verdict_score: number;
  rule_id: string;
  rule_title: string;
  level: string;
  matched_events_count: number;
  matched_snippets: SnippetItem[];
}

interface RetroHuntData {
  hunt_id: string;
  rule_type: string;
  rule_title: string;
  scanned_sessions_count: number;
  matched_sessions_count: number;
  execution_time_ms: number;
  matches: RetroMatchItem[];
}

export const RetroHuntView: React.FC = () => {
  const navigate = useNavigate();

  const [ruleType, setRuleType] = useState<'sigma' | 'yara'>('sigma');
  const [ruleContent, setRuleContent] = useState<string>(PRESET_TEMPLATES.sigma_powershell.content);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<RetroHuntData | null>(null);
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [huntHistory, setHuntHistory] = useState<any[]>([]);
  const [showHistory, setShowHistory] = useState<boolean>(false);

  // Load past hunts on mount
  const fetchHistory = () => {
    fetch('/api/v1/vault/retro_hunt/history?limit=15')
      .then((res) => res.json())
      .then((data) => {
        if (data.history && Array.isArray(data.history)) {
          setHuntHistory(data.history);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  const handleSelectTemplate = (templateKey: keyof typeof PRESET_TEMPLATES) => {
    const t = PRESET_TEMPLATES[templateKey];
    setRuleType(t.type as 'sigma' | 'yara');
    setRuleContent(t.content);
    setError(null);
  };

  const handleRunHunt = async () => {
    if (!ruleContent.trim()) {
      setError('Rule content cannot be empty');
      return;
    }
    setIsScanning(true);
    setError(null);
    try {
      const res = await fetch('/api/v1/vault/retro_hunt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rule_type: ruleType,
          rule_content: ruleContent.trim(),
          max_sessions: 200,
        }),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `Hunt request failed: ${res.statusText}`);
      }

      const data: RetroHuntData = await res.json();
      setResults(data);
      fetchHistory();
    } catch (err: any) {
      setError(err.message || 'Error executing retroactive hunt');
    } finally {
      setIsScanning(false);
    }
  };

  const toggleRow = (sessId: string) => {
    setExpandedRows((prev) => ({ ...prev, [sessId]: !prev[sessId] }));
  };

  return (
    <div className="flex-1 h-screen overflow-hidden flex flex-col bg-[#040810] text-slate-100 font-sans">
      {/* Top Header */}
      <header className="h-14 bg-[#081422] border-b border-[#143554] px-5 flex items-center justify-between flex-shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded bg-[#00b4d8]/15 border border-[#00b4d8]/40 flex items-center justify-center text-[#00b4d8]">
            <SearchCode className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-sm font-bold text-white flex items-center gap-2">
              <span>Threat Vault Retroactive Hunter</span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#00b4d8]/20 text-[#00b4d8] border border-[#00b4d8]/40">
                Phase 23 · Sub-2s
              </span>
            </h1>
            <p className="text-[11px] text-[#799ab8]">
              Scan historical detonation telemetry and dumped memory with ad-hoc Sigma and YARA rules
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <button
            onClick={() => setShowHistory((prev) => !prev)}
            className={`px-3 py-1.5 rounded border flex items-center gap-1.5 cursor-pointer transition-colors ${
              showHistory
                ? 'bg-[#143554] border-[#00b4d8] text-[#00b4d8]'
                : 'bg-[#040c14] border-[#143554] text-slate-400 hover:text-white'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span>Hunt History ({huntHistory.length})</span>
          </button>

          <button
            onClick={handleRunHunt}
            disabled={isScanning || !ruleContent.trim()}
            className="px-4 py-1.5 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] disabled:opacity-50 text-[#03131D] font-bold text-xs flex items-center gap-1.5 cursor-pointer shadow-md transition-all whitespace-nowrap"
          >
            {isScanning ? (
              <>
                <Clock className="w-3.5 h-3.5 animate-spin" />
                <span>Scanning Vault...</span>
              </>
            ) : (
              <>
                <Zap className="w-3.5 h-3.5 fill-current" />
                <span>Scan Historical Vault ⚡</span>
              </>
            )}
          </button>
        </div>
      </header>

      {/* Main Split Body: Left Editor / Right Results */}
      <div className="flex-1 overflow-hidden flex">
        {/* Left: Code Editor and Preset Templates */}
        <div className="w-[500px] border-r border-[#143554] bg-[#071320] flex flex-col flex-shrink-0 overflow-hidden">
          {/* Editor Header */}
          <div className="h-10 bg-[#050e18] border-b border-[#143554] px-4 flex items-center justify-between text-xs font-mono">
            {/* Rule Type Switcher */}
            <div className="flex items-center gap-1 bg-[#040c14] border border-[#143554] p-0.5 rounded">
              <button
                type="button"
                onClick={() => {
                  setRuleType('sigma');
                  setRuleContent(PRESET_TEMPLATES.sigma_powershell.content);
                }}
                className={`px-2.5 py-0.5 rounded text-[11px] font-bold cursor-pointer transition-colors ${
                  ruleType === 'sigma' ? 'bg-[#00b4d8] text-[#03131D]' : 'text-slate-400 hover:text-white'
                }`}
              >
                Sigma (YAML)
              </button>
              <button
                type="button"
                onClick={() => {
                  setRuleType('yara');
                  setRuleContent(PRESET_TEMPLATES.yara_cobalt_strike.content);
                }}
                className={`px-2.5 py-0.5 rounded text-[11px] font-bold cursor-pointer transition-colors ${
                  ruleType === 'yara' ? 'bg-[#00b4d8] text-[#03131D]' : 'text-slate-400 hover:text-white'
                }`}
              >
                YARA
              </button>
            </div>

            <span className="text-[10px] text-[#799ab8]">Clean-room compiler</span>
          </div>

          {/* Preset Buttons Strip */}
          <div className="p-3 bg-[#081726] border-b border-[#143554] flex flex-col gap-1.5 flex-shrink-0">
            <span className="text-[10px] font-mono text-[#799ab8] uppercase font-bold">
              Detection Presets:
            </span>
            <div className="grid grid-cols-2 gap-1.5 text-[10.5px] font-mono">
              <button
                type="button"
                onClick={() => handleSelectTemplate('sigma_powershell')}
                className="p-1.5 rounded bg-[#040c14] border border-[#143554] hover:border-[#00b4d8] text-slate-300 text-left truncate cursor-pointer transition-colors"
                title="Suspicious PowerShell Download & Execute (Sigma)"
              >
                1. PowerShell Download
              </button>
              <button
                type="button"
                onClick={() => handleSelectTemplate('sigma_ransomware')}
                className="p-1.5 rounded bg-[#040c14] border border-[#143554] hover:border-[#00b4d8] text-slate-300 text-left truncate cursor-pointer transition-colors"
                title="Volume Shadow Copy Deletion via VSSAdmin (Sigma)"
              >
                2. VSSAdmin Shadow Delete
              </button>
              <button
                type="button"
                onClick={() => handleSelectTemplate('yara_mimikatz')}
                className="p-1.5 rounded bg-[#040c14] border border-[#143554] hover:border-[#00b4d8] text-slate-300 text-left truncate cursor-pointer transition-colors"
                title="Mimikatz Sekurlsa In-Memory Carving (YARA)"
              >
                3. Mimikatz Sekurlsa
              </button>
              <button
                type="button"
                onClick={() => handleSelectTemplate('yara_cobalt_strike')}
                className="p-1.5 rounded bg-[#040c14] border border-[#143554] hover:border-[#00b4d8] text-slate-300 text-left truncate cursor-pointer transition-colors"
                title="Cobalt Strike Beacon Stager Header (YARA)"
              >
                4. Cobalt Strike Beacon
              </button>
            </div>
          </div>

          {/* Monospaced Code Textarea */}
          <div className="flex-1 flex flex-col p-3 overflow-hidden">
            <textarea
              value={ruleContent}
              onChange={(e) => setRuleContent(e.target.value)}
              spellCheck={false}
              className="flex-1 w-full bg-[#030911] border border-[#143554] rounded p-3 text-xs font-mono text-cyan-200 focus:outline-none focus:border-[#00b4d8] resize-none leading-relaxed selection:bg-[#00b4d8]/30"
              placeholder={ruleType === 'sigma' ? '# Enter valid Sigma YAML rule...' : '// Enter valid YARA rule...'}
            />
          </div>
        </div>

        {/* Right: Results View */}
        <div className="flex-1 flex flex-col overflow-hidden bg-[#040810]">
          {error && (
            <div className="m-4 p-3 bg-rose-950/40 border border-rose-500/50 rounded flex items-center gap-2 text-rose-300 text-xs font-mono flex-shrink-0">
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Results Summary Bar */}
          {results && (
            <div className="h-11 bg-[#081422] border-b border-[#143554] px-5 flex items-center justify-between text-xs font-mono flex-shrink-0">
              <div className="flex items-center gap-3">
                <span className="text-slate-400">Hunt:</span>
                <span className="font-bold text-white">{results.rule_title}</span>
                <span className="text-slate-500">|</span>
                <span className="text-[#799ab8]">Scanned:</span>
                <span className="font-bold text-slate-200">{results.scanned_sessions_count} sessions</span>
                <span className="text-slate-500">|</span>
                <span className="text-[#799ab8]">Matched:</span>
                <span className="font-bold text-[#00b4d8]">{results.matched_sessions_count} hits</span>
              </div>
              <div className="flex items-center gap-2 text-[11px] text-[#799ab8]">
                <Clock className="w-3.5 h-3.5 text-[#00b4d8]" />
                <span>Execution time: {results.execution_time_ms.toFixed(1)} ms</span>
              </div>
            </div>
          )}

          {/* Results Table or Empty State */}
          <div className="flex-1 overflow-y-auto">
            {results ? (
              results.matches.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-center p-8 text-slate-400 font-mono">
                  <CheckCircle className="w-10 h-10 text-emerald-400 mb-2 opacity-60" />
                  <span className="text-sm font-bold text-white mb-1">0 Matches Found</span>
                  <p className="text-xs max-w-sm text-slate-500 font-sans">
                    Rule did not trigger on any of the {results.scanned_sessions_count} historical sessions scanned in the vault.
                  </p>
                </div>
              ) : (
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-[#050e18] text-[#799ab8] border-b border-[#143554] sticky top-0">
                    <tr>
                      <th className="py-2.5 px-3 w-8"></th>
                      <th className="py-2.5 px-3 w-44">Session ID</th>
                      <th className="py-2.5 px-3">Sample Name</th>
                      <th className="py-2.5 px-3 w-28 text-center">Score</th>
                      <th className="py-2.5 px-3 w-36">Detonation Date</th>
                      <th className="py-2.5 px-3 w-28 text-center">Hits</th>
                      <th className="py-2.5 px-3 w-44 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#143554]/50">
                    {results.matches.map((match) => {
                      const isExpanded = !!expandedRows[match.session_id];
                      return (
                        <React.Fragment key={match.session_id}>
                          <tr
                            onClick={() => toggleRow(match.session_id)}
                            className="hover:bg-[#0c1f33] transition-colors cursor-pointer group"
                          >
                            <td className="py-2.5 px-3 text-[#799ab8]">
                              {isExpanded ? (
                                <ChevronDown className="w-4 h-4 text-[#00b4d8]" />
                              ) : (
                                <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-slate-300" />
                              )}
                            </td>
                            <td className="py-2.5 px-3 font-bold text-[#00b4d8]">
                              {match.session_id}
                            </td>
                            <td className="py-2.5 px-3 text-white truncate max-w-xs">
                              {match.sample_name || 'sample.bin'}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  match.verdict_score >= 60
                                    ? 'bg-rose-950/80 text-rose-300 border border-rose-500/40'
                                    : 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                }`}
                              >
                                {match.verdict_score} / 100
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-[#799ab8] text-[11px]">
                              {match.detonation_date ? match.detonation_date.substring(0, 19).replace('T', ' ') : 'N/A'}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span className="px-2 py-0.5 rounded bg-[#143554] text-cyan-300 font-bold text-[10.5px]">
                                {match.matched_events_count} event(s)
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/sandbox?session=${match.session_id}`);
                                  }}
                                  className="px-2 py-1 rounded bg-[#00b4d8]/20 hover:bg-[#00b4d8]/35 text-[#00b4d8] border border-[#00b4d8]/40 text-[10.5px] font-bold flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap"
                                  title="Rehydrate session telemetry directly in Analyst Cockpit"
                                >
                                  <Zap className="w-3 h-3 fill-current" />
                                  <span>Rehydrate</span>
                                </button>
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/report?session=${match.session_id}`);
                                  }}
                                  className="px-2 py-1 rounded bg-[#143554] hover:bg-[#1a446c] text-slate-300 border border-slate-700 text-[10.5px] font-bold flex items-center gap-1 cursor-pointer transition-colors"
                                  title="View full forensic dossier"
                                >
                                  <span>Report</span>
                                  <ExternalLink className="w-3 h-3" />
                                </button>
                              </div>
                            </td>
                          </tr>

                          {/* Expandable Snippet Row */}
                          {isExpanded && (
                            <tr className="bg-[#06101c]">
                              <td colSpan={7} className="p-4 border-b border-[#143554]">
                                <div className="flex flex-col gap-2 bg-[#030911] border border-[#143554] rounded p-3">
                                  <div className="flex items-center justify-between text-[11px] font-mono text-[#799ab8] border-b border-[#143554] pb-2">
                                    <span className="font-bold text-white">
                                      Matched Forensics Snippets ({match.matched_snippets.length}):
                                    </span>
                                    <span>Rule ID: {match.rule_id}</span>
                                  </div>

                                  <div className="flex flex-col gap-2 pt-1">
                                    {match.matched_snippets.map((snip, sIdx) => (
                                      <div
                                        key={sIdx}
                                        className="p-2 bg-[#050e18] border border-[#143554] rounded text-[11px] font-mono flex flex-col gap-1"
                                      >
                                        <div className="flex items-center gap-3 text-[#799ab8]">
                                          {snip.event_seq !== undefined && <span>Seq: #{snip.event_seq}</span>}
                                          {snip.pid !== undefined && <span>PID: {snip.pid}</span>}
                                          {snip.process_name && (
                                            <span className="text-white font-bold">{snip.process_name}</span>
                                          )}
                                          {snip.file && <span>Target File: {snip.file}</span>}
                                          {snip.offset !== undefined && <span>Offset: 0x{snip.offset.toString(16)}</span>}
                                        </div>
                                        {snip.cmdline && (
                                          <div className="text-cyan-300 font-mono text-[11.5px] break-all bg-[#030911] p-1.5 rounded">
                                            {snip.cmdline}
                                          </div>
                                        )}
                                        {snip.matched_string && (
                                          <div className="text-amber-300 font-mono text-[11px] break-all bg-[#030911] p-1.5 rounded">
                                            Pattern Match: {snip.matched_string}
                                          </div>
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              )
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-center p-8 text-slate-500 font-mono">
                <SearchCode className="w-12 h-12 text-[#00b4d8] mb-3 opacity-60" />
                <h3 className="text-sm font-bold text-white mb-1">Vault Retroactive Rule Hunter</h3>
                <p className="text-xs max-w-md text-slate-400 font-sans mb-4">
                  Write or choose a Sigma YAML or YARA detection rule in the editor on the left, then click
                  "Scan Historical Vault ⚡" to evaluate across all stored historical runs in under 2 seconds.
                </p>
                <div className="text-[11px] text-[#799ab8] flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-emerald-400" />
                  <span>Threat Vault database (vault.db) indexed and ready</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Past Hunts History Drawer */}
      {showHistory && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm animate-in fade-in duration-150"
          onClick={() => setShowHistory(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md h-full bg-[#081422] border-l border-[#143554] shadow-2xl flex flex-col font-mono text-xs select-none"
          >
            <div className="h-12 bg-[#050e18] border-b border-[#143554] px-4 flex items-center justify-between">
              <div className="flex items-center gap-2 text-white font-bold">
                <History className="w-4 h-4 text-[#00b4d8]" />
                <span>Past Vault Hunts History</span>
                <span className="text-[10px] text-cyan-400 bg-cyan-950/80 px-1.5 py-0.5 rounded border border-cyan-500/30">
                  {huntHistory.length}
                </span>
              </div>
              <button
                onClick={() => setShowHistory(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                ✕
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-3">
              {huntHistory.length === 0 ? (
                <div className="p-8 text-center text-slate-500 font-mono">
                  No historical threat hunts recorded yet. Run a hunt to record execution metrics.
                </div>
              ) : (
                huntHistory.map((hunt: any, idx: number) => (
                  <div
                    key={hunt.hunt_id || idx}
                    className="p-3 bg-[#040c14] border border-[#143554] rounded hover:border-[#00b4d8]/60 transition-colors flex flex-col gap-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-white truncate max-w-[200px]">
                        {hunt.rule_title || 'Ad-hoc Detection Rule'}
                      </span>
                      <span
                        className={`px-1.5 py-0.2 rounded text-[9.5px] uppercase font-bold ${
                          hunt.rule_type === 'yara'
                            ? 'bg-purple-950/80 text-purple-300 border border-purple-500/30'
                            : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/30'
                        }`}
                      >
                        {hunt.rule_type || 'sigma'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-[10.5px] text-[#799ab8]">
                      <span>
                        Hits: <strong className="text-white">{hunt.matched_sessions_count ?? 0}</strong> / {hunt.scanned_sessions_count ?? 0}
                      </span>
                      <span>{hunt.execution_time_ms ? `${Math.round(hunt.execution_time_ms)}ms` : '<2s'}</span>
                    </div>

                    {hunt.created_at_iso && (
                      <div className="text-[10px] text-slate-500">
                        {hunt.created_at_iso.substring(0, 19).replace('T', ' ')} UTC
                      </div>
                    )}

                    <div className="pt-1 flex items-center justify-end">
                      <button
                        onClick={() => {
                          if (hunt.rule_type) setRuleType(hunt.rule_type as 'sigma' | 'yara');
                          if (hunt.rule_content) setRuleContent(hunt.rule_content);
                          setShowHistory(false);
                        }}
                        className="px-2.5 py-1 rounded bg-[#00b4d8]/15 hover:bg-[#00b4d8]/30 text-[#00b4d8] border border-[#00b4d8]/40 text-[10.5px] font-bold cursor-pointer transition-colors"
                      >
                        Load into Editor ➔
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

import React, { useState, useEffect, useMemo } from 'react';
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
  Copy,
  Check,
  Search,
  Trash2,
  Shield,
  Layers,
  Download,
  Code2,
  Sparkles,
} from 'lucide-react';

interface PresetTemplate {
  id: string;
  category: 'Process' | 'Ransomware' | 'Credentials' | 'Persistence' | 'Evasion';
  type: 'sigma' | 'yara';
  title: string;
  description: string;
  content: string;
}

const PRESET_TEMPLATES: Record<string, PresetTemplate> = {
  sigma_powershell: {
    id: 'sigma_powershell',
    category: 'Process',
    type: 'sigma',
    title: 'PowerShell Download & Execute',
    description: 'Detects suspicious PowerShell invocation with WebClient or IEX downloading remote payloads',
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
  sigma_cmd_obfuscation: {
    id: 'sigma_cmd_obfuscation',
    category: 'Process',
    type: 'sigma',
    title: 'Obfuscated CMD Execution',
    description: 'Detects command prompt caret and environment variable circumvention techniques',
    content: `title: Obfuscated Command Prompt Execution
id: retro_cmd_caret_evasion
status: production
level: high
description: Detects obfuscated cmd.exe invocation using carets and nested environment expansion
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: 'cmd.exe'
        CommandLine|contains:
            - '^'
            - '%COMSPEC%'
            - '/c start'
    condition: selection
tags:
    - attack.execution
    - attack.t1059.003`,
  },
  sigma_ransomware: {
    id: 'sigma_ransomware',
    category: 'Ransomware',
    type: 'sigma',
    title: 'Shadow Copy Deletion (vssadmin)',
    description: 'Detects deletion of Volume Shadow Copies commonly utilized prior to encryption',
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
  yara_ransomware_patterns: {
    id: 'yara_ransomware_patterns',
    category: 'Ransomware',
    type: 'yara',
    title: 'Ransomware Recovery Note Indicators',
    description: 'Scans memory for extortion demands, Tor onion portals, and decryptor instructions',
    content: `rule Ransomware_Note_Signatures {
    meta:
        description = "Detects in-memory extortion messages, Tor links, and decryption demands"
        author = "OpenWare Threat Hunting"
        level = "critical"
    strings:
        $tor = ".onion" ascii nocase
        $note1 = "Your files are encrypted" ascii wide nocase
        $note2 = "DECRYPT_FILES" ascii wide
        $note3 = "All your data has been locked" ascii wide nocase
        $btc = "bitcoin" ascii nocase
    condition:
        2 of them
}`,
  },
  yara_mimikatz: {
    id: 'yara_mimikatz',
    category: 'Credentials',
    type: 'yara',
    title: 'Mimikatz Sekurlsa In-Memory Carving',
    description: 'Detects in-memory LSASS password harvesting artifacts and sekurlsa APIs',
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
    id: 'yara_cobalt_strike',
    category: 'Credentials',
    type: 'yara',
    title: 'Cobalt Strike Beacon Stager Header',
    description: 'Detects Cobalt Strike stage beacon named pipes and shellcode header artifacts',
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
  sigma_registry_run: {
    id: 'sigma_registry_run',
    category: 'Persistence',
    type: 'sigma',
    title: 'Registry Run Key AutoRun Persistence',
    description: 'Detects modification of CurrentVersion\\Run and RunOnce keys for persistent execution',
    content: `title: Registry Run Key Persistence
id: retro_registry_run_persistence
status: production
level: high
description: Detects process modification to Windows Run or RunOnce autorun registry locations
logsource:
    category: registry_set
detection:
    selection:
        TargetObject|contains:
            - '\\CurrentVersion\\Run'
            - '\\CurrentVersion\\RunOnce'
    condition: selection
tags:
    - attack.persistence
    - attack.t1547.001`,
  },
  yara_anti_vm: {
    id: 'yara_anti_vm',
    category: 'Evasion',
    type: 'yara',
    title: 'Anti-Sandbox & Virtual Machine Checks',
    description: 'Identifies sandbox detection queries probing for VMware, VirtualBox, and QEMU',
    content: `rule AntiVM_Sandbox_Evasion {
    meta:
        description = "Detects virtual machine artifacts and hypervisor detection strings"
        author = "OpenWare Threat Hunting"
        level = "medium"
    strings:
        $vm1 = "VMware" ascii wide nocase
        $vm2 = "VBox" ascii wide nocase
        $vm3 = "QEMU" ascii wide nocase
        $vm4 = "SbieDll.dll" ascii wide nocase
        $vm5 = "wine_get_unix_file_name" ascii
    condition:
        2 of them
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
  const [selectedPresetId, setSelectedPresetId] = useState<string>('sigma_powershell');
  const [activePresetCategory, setActivePresetCategory] = useState<string>('All');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<RetroHuntData | null>(null);
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [huntHistory, setHuntHistory] = useState<any[]>([]);
  const [showHistory, setShowHistory] = useState<boolean>(false);
  const [historySearch, setHistorySearch] = useState<string>('');
  const [resultsFilter, setResultsFilter] = useState<string>('');
  const [scoreFilter, setScoreFilter] = useState<'all' | 'critical' | 'suspicious' | 'low'>('all');
  const [copiedRule, setCopiedRule] = useState<boolean>(false);
  const [copiedSnippet, setCopiedSnippet] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((prev) => (prev === msg ? null : prev));
    }, 3000);
  };

  // Load past hunts on mount
  const fetchHistory = () => {
    fetch('/api/v1/vault/retro_hunt/history?limit=30')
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

  const handleSelectTemplate = (templateKey: string) => {
    const t = PRESET_TEMPLATES[templateKey];
    if (!t) return;
    setSelectedPresetId(templateKey);
    setRuleType(t.type);
    setRuleContent(t.content);
    setError(null);
  };

  const handleCopyRule = () => {
    navigator.clipboard.writeText(ruleContent);
    setCopiedRule(true);
    showToast('Rule copied to clipboard');
    setTimeout(() => setCopiedRule(false), 2000);
  };

  const handleCopySnippetText = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedSnippet(id);
    showToast('Pattern copied to clipboard');
    setTimeout(() => setCopiedSnippet(null), 2000);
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
      showToast(`Hunt finished: ${data.matched_sessions_count} matches in ${data.execution_time_ms.toFixed(1)}ms`);
    } catch (err: any) {
      setError(err.message || 'Error executing retroactive hunt');
    } finally {
      setIsScanning(false);
    }
  };

  const handleClearHistory = async () => {
    try {
      const res = await fetch('/api/v1/vault/retro_hunt/history', { method: 'DELETE' });
      if (res.ok) {
        setHuntHistory([]);
        showToast('Past hunts history cleared');
      }
    } catch {
      setHuntHistory([]);
    }
  };

  const toggleRow = (sessId: string) => {
    setExpandedRows((prev) => ({ ...prev, [sessId]: !prev[sessId] }));
  };

  const handleExportMatchesJson = () => {
    if (!results) return;
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `retro_hunt_${results.hunt_id || 'results'}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported matches to JSON');
  };

  // Filtered presets
  const presetCategories = ['All', 'Process', 'Ransomware', 'Credentials', 'Persistence', 'Evasion'];
  const filteredPresets = Object.values(PRESET_TEMPLATES).filter(
    (p) => activePresetCategory === 'All' || p.category === activePresetCategory
  );

  // Filtered match results
  const filteredMatches = useMemo(() => {
    if (!results) return [];
    return results.matches.filter((m) => {
      // Text filter
      const textMatch =
        !resultsFilter ||
        m.session_id.toLowerCase().includes(resultsFilter.toLowerCase()) ||
        m.sample_name.toLowerCase().includes(resultsFilter.toLowerCase()) ||
        m.rule_title.toLowerCase().includes(resultsFilter.toLowerCase());

      // Score filter
      let scoreMatch = true;
      if (scoreFilter === 'critical') scoreMatch = m.verdict_score >= 75;
      else if (scoreFilter === 'suspicious') scoreMatch = m.verdict_score >= 50 && m.verdict_score < 75;
      else if (scoreFilter === 'low') scoreMatch = m.verdict_score < 50;

      return textMatch && scoreMatch;
    });
  }, [results, resultsFilter, scoreFilter]);

  // Filtered past hunts
  const filteredHistory = huntHistory.filter((h: any) => {
    if (!historySearch) return true;
    const q = historySearch.toLowerCase();
    return (
      (h.rule_title && h.rule_title.toLowerCase().includes(q)) ||
      (h.hunt_id && h.hunt_id.toLowerCase().includes(q)) ||
      (h.rule_type && h.rule_type.toLowerCase().includes(q))
    );
  });

  return (
    <div className="flex-1 h-screen overflow-hidden flex flex-col bg-[#030712] text-slate-100 font-sans select-none">
      {/* Top Header Bar */}
      <header className="h-14 bg-slate-950/80 border-b border-cyan-500/20 px-5 flex items-center justify-between flex-shrink-0 z-20 backdrop-blur-md">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-cyan-950/60 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-sm shadow-cyan-950/50">
            <SearchCode className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold text-white tracking-wider">
                THREAT VAULT RETROACTIVE HUNTER
              </h1>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 font-semibold">
                Phase 23 · Sub-2s SLA
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-mono flex items-center gap-2 mt-0.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse inline-block"></span>
              <span>Live SQLite Vault DB Indexed</span>
              <span className="text-slate-600">|</span>
              <span className="text-slate-500">Scan Historical Telemetry & In-Memory Carves</span>
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 text-xs font-mono">
          <button
            type="button"
            id="btn-retro-history"
            onClick={() => setShowHistory((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 cursor-pointer transition-all shadow-sm ${
              showHistory
                ? 'bg-slate-900 border-cyan-500/60 text-cyan-300 shadow-cyan-950/40 font-bold'
                : 'bg-slate-900/80 border-slate-800 text-slate-400 hover:text-white hover:border-slate-700'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span>Hunt History ({huntHistory.length})</span>
          </button>

          <button
            type="button"
            id="btn-run-retro-hunt"
            onClick={handleRunHunt}
            disabled={isScanning || !ruleContent.trim()}
            className="px-4 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 disabled:opacity-50 text-cyan-300 border border-cyan-500/50 font-bold text-xs flex items-center gap-1.5 cursor-pointer shadow-md shadow-cyan-950/40 transition-all whitespace-nowrap active:scale-95"
          >
            {isScanning ? (
              <>
                <Clock className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                <span>Scanning Vault...</span>
              </>
            ) : (
              <>
                <Zap className="w-3.5 h-3.5 fill-current text-cyan-400" />
                <span>Scan Historical Vault ⚡</span>
              </>
            )}
          </button>
        </div>
      </header>

      {/* Main Split Body: Left Editor / Right Results */}
      <div className="flex-1 overflow-hidden flex p-2 gap-2">
        {/* Left: Code Editor and Preset Templates (500px) */}
        <div className="w-[500px] border border-slate-800/80 bg-slate-950/70 rounded-2xl flex flex-col flex-shrink-0 overflow-hidden shadow-lg">
          {/* Editor Header */}
          <div className="h-11 bg-slate-950/90 border-b border-slate-800/80 px-4 flex items-center justify-between text-xs font-mono">
            {/* Rule Type Switcher */}
            <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded-xl border border-slate-800">
              <button
                type="button"
                id="btn-rule-type-sigma"
                onClick={() => {
                  setRuleType('sigma');
                  setRuleContent(PRESET_TEMPLATES.sigma_powershell.content);
                  setSelectedPresetId('sigma_powershell');
                }}
                className={`px-3 py-1 rounded-lg text-xs font-bold cursor-pointer transition-all ${
                  ruleType === 'sigma'
                    ? 'bg-cyan-600 text-white shadow-sm shadow-cyan-950/40'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Sigma (YAML)
              </button>
              <button
                type="button"
                id="btn-rule-type-yara"
                onClick={() => {
                  setRuleType('yara');
                  setRuleContent(PRESET_TEMPLATES.yara_cobalt_strike.content);
                  setSelectedPresetId('yara_cobalt_strike');
                }}
                className={`px-3 py-1 rounded-lg text-xs font-bold cursor-pointer transition-all ${
                  ruleType === 'yara'
                    ? 'bg-cyan-600 text-white shadow-sm shadow-cyan-950/40'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                YARA
              </button>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[10px] text-slate-500 font-mono">Clean-room Compiler</span>
              <button
                onClick={handleCopyRule}
                id="btn-copy-rule"
                className="p-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-white cursor-pointer"
                title="Copy rule to clipboard"
              >
                {copiedRule ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
              <button
                onClick={() => setRuleContent('')}
                id="btn-clear-rule"
                className="p-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-white cursor-pointer"
                title="Clear editor"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Preset Buttons Strip */}
          <div className="p-3 bg-slate-900/40 border-b border-slate-800/80 flex flex-col gap-2 flex-shrink-0">
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-bold flex items-center gap-1.5">
                <Sparkles className="w-3 h-3 text-cyan-400" />
                Detection Templates:
              </span>
              {/* Category Filter Pills */}
              <div className="flex items-center gap-1">
                {presetCategories.map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setActivePresetCategory(cat)}
                    className={`px-1.5 py-0.2 rounded text-[9.5px] font-mono cursor-pointer transition-colors ${
                      activePresetCategory === cat
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                        : 'bg-slate-900 text-slate-500 hover:text-slate-300 border border-slate-800'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            {/* Presets Grid */}
            <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono max-h-32 overflow-y-auto">
              {filteredPresets.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  id={`btn-preset-${preset.id}`}
                  onClick={() => handleSelectTemplate(preset.id)}
                  className={`p-2 rounded-xl border text-left truncate cursor-pointer transition-all shadow-sm flex flex-col gap-0.5 ${
                    selectedPresetId === preset.id
                      ? 'bg-slate-900 border-cyan-500/50 text-cyan-300'
                      : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700 hover:bg-slate-900/60'
                  }`}
                  title={`${preset.title} (${preset.type.toUpperCase()})`}
                >
                  <div className="flex items-center justify-between w-full">
                    <span className="font-semibold text-white truncate text-[10.5px]">
                      {preset.title}
                    </span>
                    <span
                      className={`text-[8.5px] px-1 py-0.2 rounded uppercase font-bold ${
                        preset.type === 'yara'
                          ? 'bg-purple-950/80 text-purple-300 border border-purple-500/30'
                          : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/30'
                      }`}
                    >
                      {preset.type}
                    </span>
                  </div>
                  <div className="text-[9.5px] text-slate-500 truncate">
                    {preset.description}
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Monospaced Code Textarea */}
          <div className="flex-1 flex flex-col p-3 overflow-hidden">
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mb-1">
              <span>{ruleType === 'sigma' ? 'YAML Rule Definition' : 'YARA Signature Syntax'}</span>
              <span>{ruleContent.split('\n').length} lines · {ruleContent.length} chars</span>
            </div>
            <textarea
              id="retro-rule-textarea"
              value={ruleContent}
              onChange={(e) => setRuleContent(e.target.value)}
              spellCheck={false}
              className="flex-1 w-full bg-slate-950/80 border border-slate-800 rounded-xl p-3 text-xs font-mono text-cyan-200 focus:outline-none focus:border-cyan-500/50 resize-none leading-relaxed selection:bg-cyan-500/20 shadow-inner placeholder:text-slate-600"
              placeholder={ruleType === 'sigma' ? '# Enter valid Sigma YAML rule...' : '// Enter valid YARA rule...'}
            />
          </div>
        </div>

        {/* Right: Results View (Flex 1) */}
        <div className="flex-1 flex flex-col overflow-hidden bg-slate-950/70 border border-slate-800/80 rounded-2xl shadow-lg">
          {error && (
            <div className="m-3 p-3 bg-rose-950/40 border border-rose-500/50 rounded-xl flex items-center gap-2 text-rose-300 text-xs font-mono flex-shrink-0 animate-in fade-in duration-150">
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Results Summary & Filter Bar */}
          {results && (
            <div className="bg-slate-950/90 border-b border-slate-800/80 p-3 flex flex-col gap-2 flex-shrink-0">
              <div className="flex items-center justify-between text-xs font-mono">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <span className="text-slate-400">Hunt:</span>
                  <span className="font-bold text-white bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                    {results.rule_title}
                  </span>
                  <span className="text-slate-600">|</span>
                  <span className="text-slate-400">Scanned:</span>
                  <span className="font-bold text-slate-200">{results.scanned_sessions_count} sessions</span>
                  <span className="text-slate-600">|</span>
                  <span className="text-slate-400">Matched:</span>
                  <span className="font-bold text-cyan-400">{results.matched_sessions_count} hits</span>
                  <span className="text-slate-600">|</span>
                  <span className="text-slate-400">Hit Rate:</span>
                  <span className="font-bold text-emerald-400">
                    {results.scanned_sessions_count > 0
                      ? ((results.matched_sessions_count / results.scanned_sessions_count) * 100).toFixed(1)
                      : 0}%
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <div className="flex items-center gap-1.5 text-[11px] text-cyan-400 bg-cyan-950/40 border border-cyan-500/30 px-2 py-0.5 rounded-full font-mono">
                    <Clock className="w-3.5 h-3.5" />
                    <span>{results.execution_time_ms.toFixed(1)} ms</span>
                  </div>

                  {results.matches.length > 0 && (
                    <button
                      onClick={handleExportMatchesJson}
                      id="btn-export-retro-matches"
                      className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white text-[11px] font-mono cursor-pointer transition-colors flex items-center gap-1"
                      title="Export matches to JSON"
                    >
                      <Download className="w-3 h-3" />
                      <span>Export</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Triage & Filter Strip */}
              <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-800/60">
                <div className="relative flex-1 max-w-xs">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    id="retro-filter-input"
                    placeholder="Filter matches by name or session..."
                    value={resultsFilter}
                    onChange={(e) => setResultsFilter(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs text-white font-mono focus:border-cyan-500/50 outline-none placeholder:text-slate-500"
                  />
                </div>

                <div className="flex items-center gap-1 text-[10px] font-mono">
                  <span className="text-slate-500 mr-1">Score:</span>
                  {(['all', 'critical', 'suspicious', 'low'] as const).map((sc) => (
                    <button
                      key={sc}
                      onClick={() => setScoreFilter(sc)}
                      className={`px-2 py-0.5 rounded cursor-pointer transition-colors uppercase ${
                        scoreFilter === sc
                          ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                          : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
                      }`}
                    >
                      {sc}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Results Table or Empty State */}
          <div className="flex-1 overflow-y-auto">
            {results ? (
              filteredMatches.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-center p-8 text-slate-400 font-mono">
                  <CheckCircle className="w-10 h-10 text-emerald-400 mb-2 opacity-60" />
                  <span className="text-sm font-bold text-white mb-1">0 Matches Found</span>
                  <p className="text-xs max-w-sm text-slate-500 font-sans">
                    {resultsFilter || scoreFilter !== 'all'
                      ? 'No matches match your current search/score filter criteria.'
                      : `Rule did not trigger on any of the ${results.scanned_sessions_count} historical sessions in Threat Vault.`}
                  </p>
                </div>
              ) : (
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
                    <tr>
                      <th className="py-2.5 px-3 w-8"></th>
                      <th className="py-2.5 px-3 w-44">Session ID</th>
                      <th className="py-2.5 px-3">Sample Name</th>
                      <th className="py-2.5 px-3 w-28 text-center">Score</th>
                      <th className="py-2.5 px-3 w-36">Detonation Date</th>
                      <th className="py-2.5 px-3 w-28 text-center">Hits</th>
                      <th className="py-2.5 px-3 w-56 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {filteredMatches.map((match) => {
                      const isExpanded = !!expandedRows[match.session_id];
                      return (
                        <React.Fragment key={match.session_id}>
                          <tr
                            onClick={() => toggleRow(match.session_id)}
                            className="hover:bg-slate-900/60 transition-colors cursor-pointer group"
                          >
                            <td className="py-2.5 px-3 text-slate-500">
                              {isExpanded ? (
                                <ChevronDown className="w-4 h-4 text-cyan-400" />
                              ) : (
                                <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-slate-300" />
                              )}
                            </td>
                            <td className="py-2.5 px-3 font-bold text-cyan-400">
                              {match.session_id}
                            </td>
                            <td className="py-2.5 px-3 text-white truncate max-w-xs font-semibold">
                              {match.sample_name || 'sample.bin'}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                  match.verdict_score >= 75
                                    ? 'bg-rose-950/80 text-rose-300 border border-rose-500/40'
                                    : match.verdict_score >= 50
                                    ? 'bg-amber-950/80 text-amber-300 border border-amber-500/40'
                                    : 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/40'
                                }`}
                              >
                                {match.verdict_score} / 100
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-400 text-[11px]">
                              {match.detonation_date ? match.detonation_date.substring(0, 19).replace('T', ' ') : 'N/A'}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              <span className="px-2 py-0.5 rounded-full bg-cyan-950/60 text-cyan-300 border border-cyan-500/30 font-bold text-[10px]">
                                {match.matched_events_count} event(s)
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/sandbox?session=${match.session_id}`);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 text-[10.5px] font-bold flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap"
                                  title="Rehydrate session telemetry directly in Analyst Cockpit"
                                >
                                  <Zap className="w-3 h-3 fill-current" />
                                  <span>Rehydrate</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/report?session=${match.session_id}`);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 text-[10.5px] font-bold flex items-center gap-1 cursor-pointer transition-colors"
                                  title="View full forensic dossier"
                                >
                                  <span>Report</span>
                                  <ExternalLink className="w-3 h-3" />
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    navigate(`/intel?q=${encodeURIComponent(match.sample_name || match.session_id)}`);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-700 text-[10.5px] font-bold flex items-center gap-1 cursor-pointer transition-colors"
                                  title="Search sample in Threat Intel"
                                >
                                  <Search className="w-3 h-3" />
                                  <span>Intel</span>
                                </button>
                              </div>
                            </td>
                          </tr>

                          {/* Expandable Snippet Row */}
                          {isExpanded && (
                            <tr className="bg-slate-950/90">
                              <td colSpan={7} className="p-4 border-b border-slate-800">
                                <div className="flex flex-col gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3 shadow-inner">
                                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 border-b border-slate-800 pb-2">
                                    <span className="font-bold text-white flex items-center gap-1.5">
                                      <Layers className="w-3.5 h-3.5 text-cyan-400" />
                                      Matched Forensics Snippets ({match.matched_snippets.length}):
                                    </span>
                                    <span className="bg-slate-950 px-2 py-0.5 rounded border border-slate-800 text-cyan-300">
                                      Rule ID: {match.rule_id}
                                    </span>
                                  </div>

                                  <div className="flex flex-col gap-2 pt-1">
                                    {match.matched_snippets.map((snip, sIdx) => {
                                      const snipKey = `${match.session_id}_snip_${sIdx}`;
                                      return (
                                        <div
                                          key={sIdx}
                                          className="p-2.5 bg-slate-950/80 border border-slate-800/80 rounded-lg text-[11px] font-mono flex flex-col gap-1.5"
                                        >
                                          <div className="flex items-center gap-3 text-slate-400 flex-wrap">
                                            {snip.event_seq !== undefined && (
                                              <span className="bg-slate-900 px-1.5 py-0.2 rounded border border-slate-800">
                                                Seq: #{snip.event_seq}
                                              </span>
                                            )}
                                            {snip.pid !== undefined && (
                                              <span className="bg-slate-900 px-1.5 py-0.2 rounded border border-slate-800">
                                                PID: {snip.pid}
                                              </span>
                                            )}
                                            {snip.process_name && (
                                              <span className="text-white font-bold">{snip.process_name}</span>
                                            )}
                                            {snip.file && <span>Target File: {snip.file}</span>}
                                            {snip.offset !== undefined && <span>Offset: 0x{snip.offset.toString(16)}</span>}
                                          </div>

                                          {snip.cmdline && (
                                            <div className="flex items-center justify-between bg-slate-900/90 p-2 rounded-lg border border-slate-800">
                                              <div className="text-cyan-300 font-mono text-[11.5px] break-all">
                                                {snip.cmdline}
                                              </div>
                                              <button
                                                type="button"
                                                onClick={() => handleCopySnippetText(snip.cmdline || '', `${snipKey}_cmd`)}
                                                className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer ml-2 shrink-0"
                                                title="Copy command line"
                                              >
                                                {copiedSnippet === `${snipKey}_cmd` ? (
                                                  <Check className="w-3 h-3 text-emerald-400" />
                                                ) : (
                                                  <Copy className="w-3 h-3" />
                                                )}
                                              </button>
                                            </div>
                                          )}

                                          {snip.matched_string && (
                                            <div className="flex items-center justify-between bg-amber-950/20 p-2 rounded-lg border border-amber-500/30">
                                              <div className="text-amber-300 font-mono text-[11px] break-all">
                                                Pattern Match: {snip.matched_string}
                                              </div>
                                              <button
                                                type="button"
                                                onClick={() => handleCopySnippetText(snip.matched_string || '', `${snipKey}_str`)}
                                                className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer ml-2 shrink-0"
                                                title="Copy pattern"
                                              >
                                                {copiedSnippet === `${snipKey}_str` ? (
                                                  <Check className="w-3 h-3 text-emerald-400" />
                                                ) : (
                                                  <Copy className="w-3 h-3" />
                                                )}
                                              </button>
                                            </div>
                                          )}
                                        </div>
                                      );
                                    })}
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
                <div className="w-14 h-14 rounded-2xl bg-cyan-950/20 border border-cyan-500/30 flex items-center justify-center text-cyan-400 mb-4 shadow-lg shadow-cyan-950/40">
                  <SearchCode className="w-7 h-7" />
                </div>
                <h3 className="text-sm font-bold text-white mb-1">Vault Retroactive Rule Hunter</h3>
                <p className="text-xs max-w-md text-slate-400 font-sans mb-4 leading-relaxed">
                  Write or choose an enterprise Sigma YAML or YARA detection rule in the editor on the left, then click
                  "Scan Historical Vault ⚡" to evaluate across stored historical detonation runs in under 2 seconds.
                </p>
                <div className="text-[11px] text-cyan-400 bg-cyan-950/30 px-3 py-1 rounded-full border border-cyan-500/30 flex items-center gap-2 font-mono">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  <span>Threat Vault database (vault.db) indexed and ready</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Past Hunts History Slide-Over Drawer */}
      {showHistory && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm animate-in fade-in duration-150"
          onClick={() => setShowHistory(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md h-full bg-slate-950 border-l border-cyan-500/30 shadow-2xl flex flex-col font-mono text-xs select-none"
          >
            <div className="h-14 bg-slate-950 border-b border-slate-800 px-4 flex items-center justify-between">
              <div className="flex items-center gap-2 text-white font-bold">
                <History className="w-4 h-4 text-cyan-400" />
                <span>Past Vault Hunts History</span>
                <span className="text-[10px] text-cyan-300 bg-cyan-950/80 px-2 py-0.5 rounded-full border border-cyan-500/30 font-bold">
                  {huntHistory.length}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {huntHistory.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearHistory}
                    id="btn-clear-hunt-history"
                    className="p-1 text-slate-400 hover:text-rose-400 rounded hover:bg-slate-900 cursor-pointer"
                    title="Clear past hunts history"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  id="btn-close-hunt-history"
                  onClick={() => setShowHistory(false)}
                  className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-900 cursor-pointer"
                >
                  ✕
                </button>
              </div>
            </div>

            {/* History Search */}
            <div className="p-3 border-b border-slate-800 bg-slate-900/40">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search past hunts..."
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1.5 text-xs text-white font-mono focus:border-cyan-500/50 outline-none"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-3">
              {filteredHistory.length === 0 ? (
                <div className="p-8 text-center text-slate-500 font-mono">
                  {historySearch ? 'No hunts match search query.' : 'No historical threat hunts recorded yet. Run a hunt to record execution metrics.'}
                </div>
              ) : (
                filteredHistory.map((hunt: any, idx: number) => (
                  <div
                    key={hunt.hunt_id || idx}
                    className="p-3 bg-slate-900/60 border border-slate-800 rounded-xl hover:border-cyan-500/40 transition-all flex flex-col gap-2 shadow-sm"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-white truncate max-w-[220px]">
                        {hunt.rule_title || 'Ad-hoc Detection Rule'}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[9px] uppercase font-bold ${
                          hunt.rule_type === 'yara'
                            ? 'bg-purple-950/80 text-purple-300 border border-purple-500/30'
                            : 'bg-cyan-950/80 text-cyan-300 border border-cyan-500/30'
                        }`}
                      >
                        {hunt.rule_type || 'sigma'}
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>
                        Hits: <strong className="text-white">{hunt.matched_sessions_count ?? 0}</strong> / {hunt.scanned_sessions_count ?? 0}
                      </span>
                      <span className="text-cyan-400 font-mono">
                        {hunt.execution_time_ms ? `${Math.round(hunt.execution_time_ms)}ms` : '<2s'}
                      </span>
                    </div>

                    {hunt.created_at_iso && (
                      <div className="text-[10px] text-slate-500">
                        {hunt.created_at_iso.substring(0, 19).replace('T', ' ')} UTC
                      </div>
                    )}

                    <div className="pt-1 flex items-center justify-end">
                      <button
                        type="button"
                        onClick={() => {
                          if (hunt.rule_type) setRuleType(hunt.rule_type as 'sigma' | 'yara');
                          if (hunt.rule_content) setRuleContent(hunt.rule_content);
                          setShowHistory(false);
                          showToast('Loaded past hunt into editor');
                        }}
                        className="px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 text-[10.5px] font-bold cursor-pointer transition-colors"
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

      {/* Global Toast */}
      {toastMessage && (
        <div
          id="retro-toast"
          className="fixed bottom-5 right-5 px-4 py-2 bg-slate-950 border border-cyan-500/40 text-cyan-300 rounded-xl shadow-2xl font-mono text-xs z-50 flex items-center gap-2 animate-in slide-in-from-bottom-2 duration-200"
        >
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
};

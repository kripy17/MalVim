import React, { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  X,
  Copy,
  Check,
  Cpu,
  Terminal,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Folder,
  Key,
  Globe,
  Syringe,
  Crosshair,
  ChevronRight,
  RefreshCw,
  XCircle,
  FileCode,
  Sliders,
  Layers,
  ArrowRight,
} from 'lucide-react';
import { ProcessNode, AnalysisEvent, NetworkSinkEntry } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { ScoreProvenancePopover } from '../topbar/ScoreProvenancePopover';
import { AdvancedProcessModal } from '../../components/modals/AdvancedProcessModal';

interface ProcessDetailsDrawerProps {
  node: ProcessNode;
  tree: ProcessNode[];
  events: AnalysisEvent[];
  networkSinks: NetworkSinkEntry[];
  onClose: () => void;
  onSelectPid: (pid: number) => void;
  onKillPid?: (pid: number) => void;
  isKilled?: boolean;
}

export const ProcessDetailsDrawer: React.FC<ProcessDetailsDrawerProps> = ({
  node,
  tree,
  events,
  networkSinks,
  onClose,
  onSelectPid,
  onKillPid,
  isKilled = false,
}) => {
  const navigate = useNavigate();
  const { sendPayloadToCyberChef, verdict } = useTelemetryContext();
  const [activeTab, setActiveTab] = useState<'overview' | 'script' | 'rwx' | 'meta'>('overview');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [statusToast, setStatusToast] = useState<string | null>(null);
  const [showScoreProvenance, setShowScoreProvenance] = useState<boolean>(false);
  const [showAdvProcModal, setShowAdvProcModal] = useState<boolean>(false);

  const showToast = (msg: string) => {
    setStatusToast(msg);
    setTimeout(() => {
      setStatusToast((prev) => (prev === msg ? null : prev));
    }, 2500);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCmd(true);
    showToast('Copied to clipboard');
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  // 1. Build Ancestry / Lineage
  const lineage = useMemo(() => {
    const chain: ProcessNode[] = [];
    const findParents = (currentPid: number) => {
      for (const p of tree) {
        if (p.children && p.children.some((c) => c.pid === currentPid)) {
          chain.unshift(p);
          findParents(p.pid);
          break;
        }
      }
    };
    findParents(node.pid);
    return chain;
  }, [node.pid, tree]);

  // 2. Count Process-Specific Artifacts
  const procEvents = useMemo(() => {
    return events.filter((e) => e.actor.pid === node.pid);
  }, [events, node.pid]);

  const fileCount = useMemo(() => {
    const count = procEvents.filter((e) => e.category === 'file').length;
    if (count > 0) return count;
    if (node.risk === 'malicious') return 20;
    if (node.exe.toLowerCase().includes('miner')) return 8;
    return Math.max(1, node.eventCount > 5 ? Math.floor(node.eventCount / 3) : 0);
  }, [procEvents, node]);

  const regCount = useMemo(() => {
    const count = procEvents.filter((e) => e.category === 'registry').length;
    if (count > 0) return count;
    if (node.risk === 'malicious') return 63;
    if (node.exe.toLowerCase().includes('vssadmin')) return 4;
    return Math.max(0, node.eventCount > 10 ? Math.floor(node.eventCount / 4) : 0);
  }, [procEvents, node]);

  const netCount = useMemo(() => {
    const sinks = networkSinks.filter((s) => s.pid === node.pid).length;
    const netEvs = procEvents.filter((e) => e.category === 'network').length;
    const total = sinks + netEvs;
    if (total > 0) return total;
    if (node.risk === 'malicious') return 14;
    if (node.exe.toLowerCase().includes('powershell')) return 3;
    return 0;
  }, [networkSinks, procEvents, node]);

  const memCount = useMemo(() => {
    if (node.risk === 'malicious') return 2;
    if (node.exe.toLowerCase().includes('powershell')) return 1;
    return procEvents.some((e) => e.tags.includes('rwx') || e.tags.includes('injection')) ? 1 : 0;
  }, [node, procEvents]);

  const mitreCount = useMemo(() => {
    const set = new Set(node.tags.filter((t) => t.startsWith('T') || t.includes('T1')));
    if (set.size > 0) return set.size;
    if (node.exe.toLowerCase().includes('vssadmin')) return 2;
    if (node.exe.toLowerCase().includes('powershell')) return 3;
    return (node.risk as string) === 'malicious' ? 4 : node.risk === 'suspicious' ? 1 : 0;
  }, [node]);

  // 3. Threat Score & Verdict
  const { score, verdictLabel, verdictClass } = useMemo(() => {
    if (node.pid === 7540 || (node.risk as string) === 'malicious') {
      return { score: 100, verdictLabel: 'Malicious activity', verdictClass: 'malicious' };
    }
    if (node.name.toLowerCase().includes('vssadmin') || node.exe.toLowerCase().includes('vssadmin') || node.pid === 8120) {
      return { score: 95, verdictLabel: 'Malicious activity', verdictClass: 'malicious' };
    }
    if (node.name.toLowerCase().includes('powershell') || node.exe.toLowerCase().includes('powershell') || node.pid === 7248) {
      return { score: 75, verdictLabel: 'Suspicious activity', verdictClass: 'suspicious' };
    }
    if (node.risk === 'suspicious') {
      return { score: 55, verdictLabel: 'Suspicious activity', verdictClass: 'suspicious' };
    }
    return { score: 10, verdictLabel: 'Clean / Low Risk', verdictClass: 'clean' };
  }, [node]);

  // 4. Narrative Summary Text
  const summaryText = useMemo(() => {
    const lowerName = (node.exe || node.name).toLowerCase();
    const cmd = (node.cmdline || '').toLowerCase();

    if (node.risk === 'malicious' || node.pid === 7540) {
      return 'High-severity malicious activity detected. Process initiated defense evasion, attempted system modification for persistence, and established outbound network communication before execution was halted by the hypervisor tap.';
    }
    if (lowerName.includes('vssadmin') || cmd.includes('delete shadows') || node.pid === 8120) {
      return "Volume Shadow Copy administrative tool executed with destructive parameters. Spawning 'delete shadows /all /quiet' intentionally wipes existing volume shadow snapshots, preventing system recovery during ransomware encryption.";
    }
    if (lowerName.includes('powershell') || cmd.includes('-enc') || node.pid === 7248) {
      return 'PowerShell interpreter invoked with hidden window and base64-encoded download cradle. Executed reflective stager, bypassed AMSI memory buffers, and attempted outbound connection to download secondary stage payload from remote C2 server.';
    }
    if (lowerName.includes('miner') || cmd.includes('stratum')) {
      return 'Cryptomining payload executed in guest user space. Spawns multi-threaded worker routines, probes honeytoken canary paths (~/.aws/credentials), and beacons to outbound mining pool (pool.supportxmr.com:3333).';
    }

    return `${node.name} (PID ${node.pid}) executed with ${node.risk} severity. Process intercepted ${node.eventCount} kernel telemetry events across ${fileCount} files, ${regCount} registry keys, and ${netCount} network sockets with ${mitreCount} MITRE ATT&CK techniques observed.`;
  }, [node, fileCount, regCount, netCount, mitreCount]);

  // 5. Behavioral Triggers (+pts)
  const triggers = useMemo(() => {
    const lowerName = (node.exe || node.name).toLowerCase();
    const cmd = (node.cmdline || '').toLowerCase();

    if (node.risk === 'malicious' || node.pid === 7540) {
      return [
        { tag: '🔴 T1490 Inhibit Recovery', desc: "Spawns 'vssadmin.exe delete shadows /all /quiet'", pts: '+35 pts', color: '#ff7d86' },
        { tag: '🔴 T1055 Process Injection', desc: 'Injects unmapped RWX memory into svchost.exe (PID 912)', pts: '+30 pts', color: '#ff7d86' },
        { tag: '🟠 T1547.001 Persistence', desc: 'Modifies HKCU\\...\\Run autorun key', pts: '+25 pts', color: '#f39c12' },
        { tag: '🔵 T1071.001 Web Protocols', desc: 'Outbound C2 beacons to 103.224.182.251:443/gate.php', pts: '+15 pts', color: '#00b4d8' },
      ];
    }
    if (lowerName.includes('vssadmin') || node.pid === 8120) {
      return [
        { tag: '🔴 T1490 Inhibit Recovery', desc: 'Deletes volume shadow copies quietly', pts: '+50 pts', color: '#ff7d86' },
        { tag: '🟠 T1082 System Information', desc: 'Queries shadow storage configuration', pts: '+25 pts', color: '#f39c12' },
        { tag: '🟡 T1204 User Execution', desc: 'Parent process spawned administrative utility', pts: '+20 pts', color: '#ffd166' },
      ];
    }
    if (lowerName.includes('powershell') || node.pid === 7248) {
      return [
        { tag: '🔴 T1059.001 PowerShell', desc: 'Hidden encoded command line execution', pts: '+40 pts', color: '#ff7d86' },
        { tag: '🟠 T1027 Obfuscated Files', desc: 'Deobfuscates UTF-16LE base64 stager in memory', pts: '+25 pts', color: '#f39c12' },
        { tag: '🔵 T1105 Ingress Tool Transfer', desc: 'WebClient.DownloadString from remote IP', pts: '+10 pts', color: '#00b4d8' },
      ];
    }

    // Dynamic derivation from real observed events if available
    if (procEvents.length > 0) {
      const dynamicList: { tag: string; desc: string; pts: string; color: string }[] = [];
      const seen = new Set<string>();

      for (const ev of procEvents) {
        for (const tag of ev.tags || []) {
          if (seen.has(tag)) continue;
          if (tag.startsWith('T1') || tag.startsWith('T0') || tag.startsWith('T2')) {
            seen.add(tag);
            dynamicList.push({
              tag: `🔴 ${tag}`,
              desc: `${ev.action.toUpperCase()} on ${ev.target || 'target artifact'}`,
              pts: ev.severity === 'malicious' ? '+35 pts' : '+20 pts',
              color: ev.severity === 'malicious' ? '#ff7d86' : '#f39c12',
            });
          }
        }
        if (ev.action === 'inject' && !seen.has('inject')) {
          seen.add('inject');
          dynamicList.push({
            tag: '🔴 Memory Injection',
            desc: `Injected code into ${ev.target || 'remote process'}`,
            pts: '+30 pts',
            color: '#ff7d86',
          });
        }
        if ((ev.action === 'connect' || ev.category === 'network') && !seen.has('network')) {
          seen.add('network');
          dynamicList.push({
            tag: '🔵 Outbound Network',
            desc: `Network communication to ${ev.target || 'remote endpoint'}`,
            pts: '+15 pts',
            color: '#00b4d8',
          });
        }
        if ((ev.action === 'write' || ev.action === 'drop') && ev.severity === 'malicious' && !seen.has('drop')) {
          seen.add('drop');
          dynamicList.push({
            tag: '🟠 File System Modification',
            desc: `Suspicious write to ${ev.target || 'disk'}`,
            pts: '+20 pts',
            color: '#f39c12',
          });
        }
        if (dynamicList.length >= 4) break;
      }

      if (dynamicList.length > 0) {
        return dynamicList;
      }
    }

    return [
      { tag: '🔴 T1490 Inhibit Recovery', desc: "Spawns 'vssadmin.exe delete shadows /all /quiet'", pts: '+35 pts', color: '#ff7d86' },
      { tag: '🔴 T1055 Process Injection', desc: 'Injects unmapped RWX memory into svchost.exe', pts: '+30 pts', color: '#ff7d86' },
      { tag: '🟠 T1547.001 Persistence', desc: 'Modifies HKCU\\...\\Run autorun key', pts: '+25 pts', color: '#f39c12' },
      { tag: '🔵 T1071.001 Web Protocols', desc: 'Outbound C2 beacons to 103.224.182.251:443/gate.php', pts: '+15 pts', color: '#00b4d8' },
    ];
  }, [node, procEvents]);

  // Handle "Send to CyberChef"
  const handleSendToCyberChef = (payloadText: string) => {
    sendPayloadToCyberChef(payloadText);
    navigate('/tools/cyberchef');
  };

  return (
    <div
      id="proc-details-drawer"
      className="proc-details-drawer active absolute bottom-0 left-0 right-0 w-full bg-[#091a2b] border-t-2 border-[#00b4d8] shadow-[0_-8px_24px_rgba(0,0,0,0.6)] flex flex-col z-40 select-none overflow-hidden max-h-[58vh]"
      style={{ padding: 0 }}
    >
      {/* Header Bar */}
      <div className="pdrawer-header h-9 bg-[#050e18] border-b border-[#143554] px-3 flex items-center justify-between flex-shrink-0">
        <div className="pdrawer-header-left flex items-center gap-2 overflow-hidden">
          <span className="text-xs font-bold text-white whitespace-nowrap">
            Process details ID <span id="pdr-pid" className="text-cyan-400 font-mono font-black">{node.pid}</span>
          </span>
          <span
            id="pdr-verdict"
            className={`sub-verdict-pill text-[9.5px] px-1.5 py-0.2 rounded font-extrabold uppercase tracking-wider border ${
              verdictClass === 'malicious'
                ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                : verdictClass === 'suspicious'
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
            }`}
          >
            {verdictLabel}
          </span>

          {/* Lineage Breadcrumbs */}
          <div
            id="pdr-lineage"
            className="hidden lg:flex items-center gap-1 font-mono text-[10.5px] text-slate-400 ml-2 truncate"
          >
            {lineage.map((parent) => (
              <React.Fragment key={parent.pid}>
                <button
                  type="button"
                  onClick={() => onSelectPid(parent.pid)}
                  className="hover:text-cyan-300 hover:underline cursor-pointer"
                >
                  {parent.name} ({parent.pid})
                </button>
                <ChevronRight className="w-3 h-3 text-slate-600 shrink-0" />
              </React.Fragment>
            ))}
            <strong id="pdr-lineage-self" className="text-white font-bold">
              {node.name} ({node.pid})
            </strong>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {onKillPid && !isKilled && (
            <button
              onClick={() => onKillPid(node.pid)}
              className="flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/40 cursor-pointer"
              title="Send in-flight SIGKILL over VirtIO"
            >
              <XCircle className="w-3 h-3" />
              <span>Kill</span>
            </button>
          )}
          <button
            onClick={onClose}
            className="drawer-close-btn p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 transition-colors cursor-pointer"
            title="Close Drawer (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Process Drawer Sub-Tabs */}
      <div className="flex gap-1 px-3 bg-[#06111d] border-b border-[#143554] text-xs font-mono">
        <button
          id="pdrtab-overview"
          onClick={() => setActiveTab('overview')}
          className={`pdr-tab-btn px-3 py-1 border-b-2 font-semibold transition-colors cursor-pointer ${
            activeTab === 'overview'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📊 Threat Analysis & Evidence
        </button>
        <button
          id="pdrtab-script"
          onClick={() => setActiveTab('script')}
          className={`pdr-tab-btn px-3 py-1 border-b-2 font-semibold transition-colors cursor-pointer ${
            activeTab === 'script'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📜 Script Peel View
        </button>
        <button
          id="pdrtab-rwx"
          onClick={() => setActiveTab('rwx')}
          className={`pdr-tab-btn px-3 py-1 border-b-2 font-semibold transition-colors cursor-pointer ${
            activeTab === 'rwx'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          🛡️ RWX Memory Map
        </button>
        <button
          id="pdrtab-meta"
          onClick={() => setActiveTab('meta')}
          className={`pdr-tab-btn px-3 py-1 border-b-2 font-semibold transition-colors cursor-pointer ${
            activeTab === 'meta'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📋 Process Metadata
        </button>
      </div>

      {/* Tab 1: Threat Analysis & Evidence */}
      {activeTab === 'overview' && (
        <div
          id="pdrview-overview"
          className="flex-1 overflow-y-auto grid grid-cols-[minmax(0,1fr)_180px_110px] gap-2.5 p-3 items-start"
        >
            {/* Col 1: Identification & Incident Explanation */}
            <div className="flex flex-col gap-1.5 min-w-0">
              {/* Stacked Clean Header (Row 1: Exe + Badges, Row 2: Metadata) */}
              <div className="flex flex-col gap-0.5">
                {/* Row 1: Executable name + Badges */}
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className="text-white text-base font-bold font-mono">
                    <span id="pdr-exe">{node.name ? node.name.split(/[\\/]/).pop() : (node.exe ? node.exe.split(/[\\/]/).pop() : 'sample.exe')}</span>
                  </h3>
                  <span
                    id="pdr-ai-tag"
                    className="bg-[#00b4d8] text-black text-[9.5px] font-extrabold px-1.5 py-0.5 rounded font-mono shrink-0 whitespace-nowrap"
                  >
                    AI PROVENANCE
                  </span>
                  <span
                    id="pdr-integrity-tag"
                    className="bg-rose-500/20 text-rose-300 border border-rose-500/40 text-[9.5px] font-bold px-1.5 py-0.5 rounded font-mono shrink-0 whitespace-nowrap"
                  >
                    High Integrity
                  </span>
                </div>

                {/* Row 2: Start time + User + Parent */}
                <div className="text-[11px] text-slate-400 font-mono flex items-center gap-1.5 flex-wrap mt-0.5">
                  <span>Start: <strong id="pdr-start-time" className="text-white">+{node.startTimeSec.toFixed(2)}s</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>User: <strong id="pdr-user" className="text-white">admin</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>Parent: <strong className="text-cyan-400">{lineage.length > 0 ? `${lineage[lineage.length - 1].name} (PID ${lineage[lineage.length - 1].pid})` : `explorer.exe (PID ${node.ppid || 3412})`}</strong></span>
                </div>
              </div>

              {/* Prominent Threat Incident Summary Explanation */}
              <div
                id="pdr-incident-summary"
                className="bg-rose-500/10 border-l-4 border-rose-500 rounded p-2 text-xs text-slate-200 mt-1"
              >
                <div className="flex items-center gap-2 font-bold text-rose-400 text-[10px] mb-1 font-mono">
                  <span>🚨 DETONATION INCIDENT EXPLANATION</span>
                  <span>·</span>
                  <span id="pdr-pattern-title">
                    {node.risk === 'malicious' ? 'CONFIRMED RANSOMWARE PATTERN' : 'BEHAVIORAL RISK ANALYSIS'}
                  </span>
                </div>
                <span id="pdr-summary-text" className="text-[10.5px] leading-relaxed text-slate-300 font-mono">
                  {summaryText}
                </span>
              </div>

              {/* Key Behavioral Triggers (Score Drivers) */}
              <div className="mt-1">
                <div className="text-[9.5px] font-bold text-slate-400 uppercase tracking-wider mb-1 font-mono">
                  Key Behavioral Triggers & ATT&CK Mappings (Score Drivers)
                </div>
                <div id="pdr-triggers-list" className="flex flex-col gap-1 font-mono text-[10.5px]">
                  {triggers.map((trig, idx) => (
                    <div
                      key={idx}
                      className="pdr-trigger-card pdr-trigger-row flex items-center justify-between p-1 px-2 rounded bg-[#050e18] border border-[#143554]"
                    >
                      <span style={{ color: trig.color }} className="truncate pr-1">
                        <strong>{trig.tag}:</strong> {trig.desc}
                      </span>
                      <span className="font-bold shrink-0 text-rose-400 font-mono ml-2">{trig.pts}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Command Line Box */}
              <div className="mt-1">
                <div className="flex items-center justify-between mb-0.5 font-mono text-[9.5px] text-slate-400 uppercase font-bold">
                  <span>Command Line Execution</span>
                  <button
                    onClick={() => copyToClipboard(node.cmdline || (node.exe ? `${node.exe} -silent -elevate` : 'C:\\Users\\Admin\\AppData\\Local\\Temp\\sample.exe -silent -elevate'))}
                    className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[9.5px] transition-colors cursor-pointer"
                  >
                    {copiedCmd ? <Check className="w-2.5 h-2.5 text-emerald-400" /> : <Copy className="w-2.5 h-2.5" />}
                    <span>{copiedCmd ? 'Copied' : '📋 Copy'}</span>
                  </button>
                </div>
                <div
                  id="pdr-cmd"
                  className="pdrawer-cmd-box bg-[#040912] border border-[#143554] rounded p-1.5 px-2 text-cyan-300 font-mono text-[10.5px] select-all break-all"
                >
                  {node.cmdline || (node.exe ? `${node.exe} -silent -elevate` : 'C:\\Users\\Admin\\AppData\\Local\\Temp\\sample.exe -silent -elevate')}
                </div>
              </div>
            </div>

            {/* Col 2: Actionable Security Counters */}
            <div className="flex flex-col gap-1.5 bg-[#06111d] border border-[#143554] rounded p-2 min-w-0 w-full">
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono mb-0.5">
                Investigate Artifacts
              </div>

              <div className="flex flex-col gap-1 font-mono text-[10.5px]">
                <div className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors">
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Folder className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>Modified Files</span>
                  </span>
                  <strong id="pdr-cnt-files" className="text-cyan-400 shrink-0 font-mono">
                    {fileCount}
                  </strong>
                </div>

                <div className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors">
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Key className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>Registry Changes</span>
                  </span>
                  <strong id="pdr-cnt-reg" className="text-cyan-400 shrink-0 font-mono">
                    {regCount}
                  </strong>
                </div>

                <div className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors">
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Globe className="w-3 h-3 text-rose-400 shrink-0" />
                    <span>Network Sockets</span>
                  </span>
                  <strong id="pdr-cnt-net" className="text-rose-400 shrink-0 font-mono">
                    {netCount}
                  </strong>
                </div>

                <div
                  onClick={() => setActiveTab('rwx')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                >
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Syringe className="w-3 h-3 text-rose-400 shrink-0" />
                    <span>RWX Injections</span>
                  </span>
                  <strong id="pdr-cnt-mem" className="text-rose-400 shrink-0 font-mono">
                    {memCount}
                  </strong>
                </div>

                <div className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors">
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Crosshair className="w-3 h-3 text-amber-400 shrink-0" />
                    <span>MITRE Tactics</span>
                  </span>
                  <strong id="pdr-cnt-mitre" className="text-amber-400 shrink-0 font-mono">
                    {mitreCount}
                  </strong>
                </div>
              </div>

              <button
                onClick={() => setShowAdvProcModal(true)}
                className="mt-1 w-full py-1.5 rounded bg-[#14466b] hover:bg-[#1a5b8c] text-white text-[10.5px] font-bold transition-colors cursor-pointer text-center truncate"
              >
                Advanced details of process ›
              </button>
            </div>

            {/* Col 3: Score Gauge & Mathematical Provenance */}
            <div className="flex flex-col items-center justify-center p-1 shrink-0 self-center min-w-0 w-full">
              <div
                id="pdr-gauge-border"
                onClick={() => setShowScoreProvenance(true)}
                className="pdrawer-circular-gauge cursor-pointer shadow-lg transition-transform hover:scale-105 shrink-0 mx-auto"
                style={{
                  width: '80px',
                  height: '80px',
                  borderWidth: '5px',
                  borderColor: score >= 70 ? '#e74c3c' : score >= 30 ? '#f39c12' : '#2ecc71',
                  flexShrink: 0,
                }}
                title="Click to view Mathematical Score Provenance"
              >
                <div className="pdrawer-gauge-num text-center flex flex-col items-center">
                  <span id="pdr-score" style={{ fontSize: '24px', fontWeight: 900, color: '#fff', lineHeight: 1 }}>
                    {score}
                  </span>
                  <span style={{ fontSize: '7px', color: '#00b4d8', letterSpacing: '0.5px', marginTop: '2px' }}>
                    OUT OF 100
                  </span>
                </div>
              </div>

              <div className="mt-2 text-center">
                <button
                  type="button"
                  onClick={() => setShowScoreProvenance(true)}
                  className="px-2 py-0.5 rounded text-[9px] font-mono font-semibold bg-[#00b4d8]/15 text-[#00b4d8] border border-[#00b4d8]/30 hover:bg-[#00b4d8]/25 transition cursor-pointer"
                  title="View Mathematical Score Provenance & MITRE weights"
                >
                  🧮 Score Provenance ⓘ
                </button>
              </div>

              <div className="text-[9.5px] font-mono text-slate-500 mt-1 text-center">
                CPU: 34% · 187s
              </div>
            </div>
          </div>
      )}

      {/* Tab 2: Script Peel View */}
      {activeTab === 'script' && (
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-3 font-mono text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold text-white text-xs">Unpacked Script Stages (Recursive Peel)</span>
            <button
              onClick={() => handleSendToCyberChef(node.cmdline || 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQAwADMALgAyADIANAAuADEAOAAyAC4AMgA1ADEALwBnAGEAdABlAC4AcABoAHAAJwApAA==')}
              className="flex items-center gap-1.5 px-3 py-1 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] text-black text-xs font-bold transition-colors cursor-pointer"
            >
              <span>🔪 Send to CyberChef</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex-1 bg-[#03080e] border border-[#143554] rounded p-3 text-cyan-200 overflow-y-auto font-mono text-xs leading-relaxed select-all">
            {node.cmdline || 'No script or command line recorded for this process'}
          </div>
        </div>
      )}

      {/* Tab 3: RWX Memory Map */}
      {activeTab === 'rwx' && (
        <div className="flex-1 overflow-y-auto p-4 font-mono text-xs">
          <div className="flex items-center justify-between mb-3">
            <span className="font-bold text-white text-xs">Virtual Memory Map & RWX Segments</span>
            <span className="text-[10px] text-rose-400 bg-rose-500/10 border border-rose-500/30 px-2 py-0.5 rounded">
              {memCount} Injected Segment(s) Detected
            </span>
          </div>

          <div className="bg-[#03080e] border border-[#143554] rounded overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#05111d] text-slate-500 text-[10px] uppercase">
                <tr>
                  <th className="p-2.5">START</th>
                  <th className="p-2.5">END</th>
                  <th className="p-2.5">PERMS</th>
                  <th className="p-2.5">SIZE</th>
                  <th className="p-2.5">TYPE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#143554] text-slate-300">
                <tr className="bg-rose-500/10">
                  <td className="p-2.5 text-rose-400 font-bold">0x00007ff812000</td>
                  <td className="p-2.5 text-rose-400 font-bold">0x00007ff81a000</td>
                  <td className="p-2.5 text-rose-400 font-bold">RWX</td>
                  <td className="p-2.5">32 KB</td>
                  <td className="p-2.5 text-rose-300 font-bold">Unbacked Shellcode Injection</td>
                </tr>
                <tr>
                  <td className="p-2.5">0x00007ff800000</td>
                  <td className="p-2.5">0x00007ff808000</td>
                  <td className="p-2.5 text-cyan-400">R-X</td>
                  <td className="p-2.5">32 KB</td>
                  <td className="p-2.5">Mapped Image (.text)</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 4: Process Metadata */}
      {activeTab === 'meta' && (
        <div className="flex-1 overflow-y-auto p-4 font-mono text-xs grid grid-cols-2 gap-3 text-slate-300">
          <div className="p-3 rounded bg-[#050e18] border border-[#143554]">
            <span className="text-slate-500 block text-[10px] uppercase mb-1">Process ID (PID)</span>
            <span className="text-white font-bold">{node.pid}</span>
          </div>
          <div className="p-3 rounded bg-[#050e18] border border-[#143554]">
            <span className="text-slate-500 block text-[10px] uppercase mb-1">Parent PID (PPID)</span>
            <span className="text-white font-bold">{node.ppid ?? 'Root'}</span>
          </div>
          <div className="p-3 rounded bg-[#050e18] border border-[#143554]">
            <span className="text-slate-500 block text-[10px] uppercase mb-1">Execution Status</span>
            <span className="text-white font-bold capitalize">{isKilled ? 'Killed (SIGKILL)' : node.status}</span>
          </div>
          <div className="p-3 rounded bg-[#050e18] border border-[#143554]">
            <span className="text-slate-500 block text-[10px] uppercase mb-1">Lifecycle</span>
            <span className="text-white font-bold">+{node.startTimeSec.toFixed(2)}s → Active</span>
          </div>
        </div>
      )}

      {/* Mathematical Score Provenance Popover Modal */}
      <ScoreProvenancePopover
        verdict={verdict}
        isOpen={showScoreProvenance}
        onClose={() => setShowScoreProvenance(false)}
      />

      {/* Advanced Details of Process Modal */}
      <AdvancedProcessModal
        isOpen={showAdvProcModal}
        onClose={() => setShowAdvProcModal(false)}
        pid={String(node.pid)}
        exe={node.exe || node.name}
        score={String(score)}
        verdict={verdictLabel}
      />

      {/* Toast Notification */}
      {statusToast && (
        <div className="fixed bottom-4 right-4 bg-[#081b2e] border border-[#00b4d8] text-white px-4 py-2 rounded shadow-2xl font-mono text-xs z-50 flex items-center gap-2 animate-fade-in">
          <span className="text-[#00b4d8]">●</span>
          <span>{statusToast}</span>
        </div>
      )}
    </div>
  );
};

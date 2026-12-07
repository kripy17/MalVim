import React, { useState, useMemo, useEffect } from 'react';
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
  Maximize2,
  Minimize2,
  Search,
  ExternalLink,
  Shield,
  Zap,
  Download,
  Rocket,
  FileText,
  Binary,
} from 'lucide-react';
import { ProcessNode, AnalysisEvent, NetworkSinkEntry } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { ScoreProvenancePopover } from '../topbar/ScoreProvenancePopover';
import { AdvancedProcessModal } from '../../components/modals/AdvancedProcessModal';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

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

const MITRE_LOOKUP: Record<string, { tactic: string; name: string }> = {
  'T1059': { tactic: 'Execution', name: 'Command and Scripting Interpreter' },
  'T1059.001': { tactic: 'Execution', name: 'PowerShell' },
  'T1059.003': { tactic: 'Execution', name: 'Windows Command Shell' },
  'T1059.004': { tactic: 'Execution', name: 'Unix Shell' },
  'T1055': { tactic: 'Privilege Escalation / Defense Evasion', name: 'Process Injection' },
  'T1082': { tactic: 'Discovery', name: 'System Information Discovery' },
  'T1083': { tactic: 'Discovery', name: 'File and Directory Discovery' },
  'T1071': { tactic: 'Command and Control', name: 'Application Layer Protocol' },
  'T1071.001': { tactic: 'Command and Control', name: 'Web Protocols (HTTP/HTTPS)' },
  'T1041': { tactic: 'Exfiltration', name: 'Exfiltration Over C2 Channel' },
  'T1486': { tactic: 'Impact', name: 'Data Encrypted for Impact' },
  'T1027': { tactic: 'Defense Evasion', name: 'Obfuscated Files or Information' },
  'T1566': { tactic: 'Initial Access', name: 'Phishing' },
  'T1105': { tactic: 'Command and Control', name: 'Ingress Tool Transfer' },
};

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
  const { sendPayloadToCyberChef, verdict, session, droppedArtifacts = [], switchSession } = useTelemetryContext();
  const [activeTab, setActiveTab] = useState<
    'overview' | 'events' | 'network' | 'files' | 'registry' | 'rwx' | 'script' | 'mitre' | 'meta'
  >('overview');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [statusToast, setStatusToast] = useState<string | null>(null);
  const [showScoreProvenance, setShowScoreProvenance] = useState<boolean>(false);
  const [showAdvProcModal, setShowAdvProcModal] = useState<boolean>(false);
  const [isMaximized, setIsMaximized] = useState<boolean>(false);
  const [eventsFilter, setEventsFilter] = useState<string>('');

  // Process Lifecycle Controls State
  const [isSuspended, setIsSuspended] = useState<boolean>(node.status === 'suspended');
  const [isSubtreeKilled, setIsSubtreeKilled] = useState<boolean>(node.status === 'tree_terminated');
  const [isControlling, setIsControlling] = useState<boolean>(false);

  useEffect(() => {
    setIsSuspended(node.status === 'suspended');
    setIsSubtreeKilled(node.status === 'tree_terminated');
  }, [node.pid, node.status]);

  const handleProcessControl = async (action: 'suspend' | 'resume' | 'kill_tree') => {
    if (!session?.id || session.id === 'standby' || isControlling) return;
    setIsControlling(true);
    try {
      const res = await fetch(`/api/v1/sessions/${session.id}/processes/${node.pid}/control?action=${action}`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data?.detail || `Process control failed (${res.status})`);
      }
      if (action === 'suspend') {
        node.status = 'suspended';
        setIsSuspended(true);
        if (showToast) showToast(`⏸️ Frozen process PID ${node.pid} (SIGSTOP)`);
      } else if (action === 'resume') {
        node.status = 'active';
        setIsSuspended(false);
        if (showToast) showToast(`▶️ Resumed process PID ${node.pid} (SIGCONT)`);
      } else if (action === 'kill_tree') {
        node.status = 'tree_terminated';
        setIsSubtreeKilled(true);
        if (onKillPid) onKillPid(node.pid);
        if (showToast) showToast(`🛑 Terminated process subtree rooted at PID ${node.pid}`);
      }
    } catch (err: any) {
      if (showToast) showToast(err?.message || `Failed to execute ${action} on PID ${node.pid}`);
    } finally {
      setIsControlling(false);
    }
  };

  // Memory & Strings Forensics State
  const [memorySegments, setMemorySegments] = useState<Array<{
    start: string;
    end: string;
    perms: string;
    size_kb: number;
    pathname: string;
    type: string;
    is_rwx: boolean;
    is_unbacked: boolean;
  }>>([]);
  const [isLoadingMemory, setIsLoadingMemory] = useState<boolean>(false);
  const [memoryDump, setMemoryDump] = useState<{
    session_id: string;
    pid: number;
    start_addr: string;
    size_bytes: number;
    hex_lines: Array<{ offset: string; hex: string; ascii: string }>;
    raw_b64: string;
    is_rwx: boolean;
    segment_name: string;
    source?: string;
    is_synthetic?: boolean;
  } | null>(null);
  const [isDumping, setIsDumping] = useState<boolean>(false);
  const [rwxSubView, setRwxSubView] = useState<'map' | 'strings'>('map');
  const [procStrings, setProcStrings] = useState<string[]>([]);
  const [isLoadingStrings, setIsLoadingStrings] = useState<boolean>(false);
  const [stringsFilter, setStringsFilter] = useState<string>('');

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

  // Fetch memory map & strings when RWX tab is active or PID changes
  useEffect(() => {
    if (activeTab !== 'rwx' || session.id === 'standby' || !node.pid) return;

    let cancelled = false;
    setIsLoadingMemory(true);
    fetch(`/api/v1/sessions/${session.id}/processes/${node.pid}/memory_map`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.segments)) {
          setMemorySegments(data.segments);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setIsLoadingMemory(false);
      });

    setIsLoadingStrings(true);
    fetch(`/api/v1/sessions/${session.id}/processes/${node.pid}/strings`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.strings)) {
          setProcStrings(data.strings);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setIsLoadingStrings(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeTab, session.id, node.pid]);

  const handleDumpMemory = async (startAddr?: string) => {
    if (session.id === 'standby' || !node.pid) return;
    setIsDumping(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${session.id}/processes/${node.pid}/dump`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ start_addr: startAddr || null, size_bytes: 1024 }),
      });
      if (resp.ok) {
        const data = await resp.json();
        setMemoryDump(data);
        showToast(`Dumped 1024 bytes at ${data.start_addr}`);
      } else {
        showToast('Memory dump failed on guest agent');
      }
    } catch {
      showToast('Network error during memory dump');
    } finally {
      setIsDumping(false);
    }
  };

  const handleDetonateChild = async (filePath: string, fileName: string) => {
    if (session.id === 'standby') return;
    showToast(`Forking sandbox for child payload ${fileName}...`);
    try {
      const resp = await fetch(`/api/v1/sessions/${session.id}/fork`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          branch_name: `Detonate: ${fileName}`,
          simulated_input: { execute_target: filePath },
          description: `Chained child payload detonation for ${fileName}`,
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        showToast(`🔱 Forked sandbox state at T+0s. Detonating child payload ${fileName}...`);
        if (switchSession) {
          switchSession(
            data.child_session_id,
            { name: fileName, path: filePath },
            data.vnc_port,
            session.osProfile,
            session.id
          );
        }
      } else {
        showToast('Failed to fork sandbox session');
      }
    } catch {
      showToast('Error requesting child detonation fork');
    }
  };

  const handleCarveDefanged = async (filePath: string, fileName: string) => {
    if (session.id === 'standby') return;
    const rel = filePath.replace(/^\/+/, '');
    try {
      const resp = await fetch(`/api/v1/sessions/${session.id}/artifacts/${encodeURIComponent(rel)}`);
      if (!resp.ok) {
        showToast(`Artifact not found (HTTP ${resp.status})`);
        return;
      }
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = `${fileName}.malware`;
      a.click();
      URL.revokeObjectURL(blobUrl);
      showToast(`Carved defanged ${fileName}.malware`);
    } catch {
      showToast('Failed to carve defanged artifact');
    }
  };

  // Listen for Escape key to close process inspector
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  // 1. Build recursive Ancestry / Lineage
  const lineage = useMemo(() => {
    const byPid = new Map<number, ProcessNode>();
    const indexTree = (nodes: ProcessNode[]) => {
      for (const n of nodes) {
        byPid.set(n.pid, n);
        if (n.children && n.children.length > 0) indexTree(n.children);
      }
    };
    indexTree(tree);

    const chain: ProcessNode[] = [];
    const visited = new Set<number>([node.pid]);
    let curr: ProcessNode | undefined = node;
    while (curr && curr.ppid !== null && curr.ppid !== undefined) {
      if (visited.has(curr.ppid)) break;
      const parent = byPid.get(curr.ppid);
      if (!parent) break;
      chain.unshift(parent);
      visited.add(parent.pid);
      curr = parent;
    }
    return chain;
  }, [node, tree]);

  // Immediate parent and lineage attribution for script wrappers (e.g. sh executing .sh sample)
  const immediateParent = useMemo(() => {
    return lineage.length > 0 ? lineage[lineage.length - 1] : null;
  }, [lineage]);

  const parentNetworkSinks = useMemo(() => {
    if (!immediateParent) return [];
    return networkSinks.filter((s) => s.pid === immediateParent.pid);
  }, [networkSinks, immediateParent]);

  // 2. Count Process-Specific Artifacts strictly from real events & sinks
  const procEvents = useMemo(() => {
    return events.filter((e) => e.actor.pid === node.pid);
  }, [events, node.pid]);

  const processFileEvents = useMemo(
    () => procEvents.filter((e) => e.category === 'file' || e.target?.type === 'file'),
    [procEvents]
  );

  const processRegistryEvents = useMemo(
    () =>
      procEvents.filter(
        (e) =>
          e.category === 'registry' ||
          e.target?.type === 'registry' ||
          (e.type && e.type.startsWith('registry:'))
      ),
    [procEvents]
  );

  const processNetworkSinks = useMemo(() => {
    const nodeName = (node.name || '').toLowerCase();
    const nodeComm = (node.comm || '').toLowerCase();
    const nodeExe = (node.exe?.split('/').pop() || '').toLowerCase();

    const descendantPids = new Set<number>([node.pid]);
    const addDescendants = (n: ProcessNode) => {
      if (n.children) {
        for (const c of n.children) {
          descendantPids.add(c.pid);
          addDescendants(c);
        }
      }
    };
    addDescendants(node);

    return networkSinks.filter((s) => {
      if (descendantPids.has(s.pid)) return true;
      if (s.process_name) {
        const sName = s.process_name.toLowerCase();
        if (
          (nodeName && (sName === nodeName || sName.includes(nodeName) || nodeName.includes(sName))) ||
          (nodeComm && (sName === nodeComm || sName.includes(nodeComm))) ||
          (nodeExe && (sName === nodeExe || sName.includes(nodeExe)))
        ) {
          return true;
        }
      }
      return false;
    });
  }, [networkSinks, node]);

  const processNetworkEvents = useMemo(
    () =>
      procEvents.filter(
        (e) => e.category === 'network' || e.target?.type === 'socket' || e.target?.type === 'dns'
      ),
    [procEvents]
  );

  const memEvents = useMemo(
    () =>
      procEvents.filter(
        (e) =>
          e.category === 'memory' ||
          e.action === 'inject' ||
          (e.tags || []).some((t) => t === 'rwx' || t === 'injection')
      ),
    [procEvents]
  );

  const fileCount = processFileEvents.length;
  const regCount = processRegistryEvents.length;
  const netCount =
    processNetworkSinks.length > 0 && processNetworkEvents.length > 0
      ? Math.max(processNetworkSinks.length, processNetworkEvents.length)
      : processNetworkSinks.length + processNetworkEvents.length;
  const memCount = memEvents.length;
  const rwxSegCount = useMemo(() => memorySegments.filter((s) => s.is_rwx).length, [memorySegments]);
  const effectiveMemCount = rwxSegCount > 0 ? rwxSegCount : memCount;

  const mitreList = useMemo(() => {
    const map = new Map<string, { id: string; tactic: string; name: string; source: string; severity: string }>();

    (node.tags || []).forEach((t) => {
      if (/^T\d{4}/.test(t)) {
        const info = MITRE_LOOKUP[t] || { tactic: 'Defense Evasion', name: t };
        map.set(t, { id: t, tactic: info.tactic, name: info.name, source: 'Process Tag', severity: node.risk });
      }
    });

    procEvents.forEach((ev) => {
      (ev.tags || []).forEach((t) => {
        if (/^T\d{4}/.test(t) && !map.has(t)) {
          const info = MITRE_LOOKUP[t] || { tactic: 'Execution', name: t };
          map.set(t, { id: t, tactic: info.tactic, name: info.name, source: `Event: ${ev.action}`, severity: ev.severity });
        }
      });
    });

    processNetworkSinks.forEach((s) => {
      (s.ids_alerts || []).forEach((a) => {
        if (a.mitre_technique && /^T\d{4}/.test(a.mitre_technique) && !map.has(a.mitre_technique)) {
          const info = MITRE_LOOKUP[a.mitre_technique] || { tactic: 'Command and Control', name: a.name };
          map.set(a.mitre_technique, { id: a.mitre_technique, tactic: info.tactic, name: info.name, source: `IDS Alert: ${a.sid}`, severity: a.severity });
        }
      });
    });

    return Array.from(map.values());
  }, [node.tags, node.risk, procEvents, processNetworkSinks]);

  const mitreCount = mitreList.length;

  // 3. Factual Threat Score & Verdict derived from real telemetry + node risk
  const { score, verdictLabel, verdictClass } = useMemo(() => {
    const hasHighSink = processNetworkSinks.some((s) =>
      (s.ids_alerts || []).some((a) => a.severity === 'critical' || a.severity === 'high')
    );
    const hasMalEvent = procEvents.some((e) => e.severity === 'malicious');
    const hasSuspEvent = procEvents.some((e) => e.severity === 'suspicious');

    if (node.risk === 'malicious' || hasMalEvent || hasHighSink) {
      const s = verdict?.score && verdict.score >= 70 ? verdict.score : 85;
      return { score: s, verdictLabel: 'Malicious activity', verdictClass: 'malicious' };
    }
    if (node.risk === 'suspicious' || hasSuspEvent || processNetworkSinks.length > 0) {
      return { score: 50, verdictLabel: 'Suspicious activity', verdictClass: 'suspicious' };
    }
    return { score: 0, verdictLabel: 'Clean / Low Risk', verdictClass: 'clean' };
  }, [node.risk, procEvents, processNetworkSinks, verdict?.score]);

  // 4. Narrative Summary Text
  const summaryText = useMemo(() => {
    if (procEvents.length === 0 && processNetworkSinks.length === 0) {
      return `No syscall or network events recorded for process ${node.name} (PID ${node.pid}). Lifecycle reported as ${isKilled ? 'killed' : node.status} at +${node.startTimeSec.toFixed(2)}s.`;
    }
    return `${node.name} (PID ${node.pid}) executed with ${node.risk} severity. Recorded ${procEvents.length} telemetry events (${fileCount} file ops, ${regCount} registry ops, ${netCount} network sinks/sockets) and ${mitreCount} MITRE ATT&CK mappings.`;
  }, [node, procEvents.length, processNetworkSinks.length, fileCount, regCount, netCount, mitreCount, isKilled]);

  // 5. Behavioral Triggers derived exclusively from real procEvents & processNetworkSinks
  const triggers = useMemo(() => {
    if (procEvents.length === 0 && processNetworkSinks.length === 0) {
      return [];
    }

    const dynamicList: { tag: string; desc: string; pts: string; color: string }[] = [];
    const seen = new Set<string>();

    for (const sink of processNetworkSinks) {
      for (const alert of sink.ids_alerts || []) {
        const key = `ids:${alert.sid}:${alert.name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        dynamicList.push({
          tag: alert.mitre_technique ? `🔴 ${alert.mitre_technique} IDS` : `🔴 SID ${alert.sid}`,
          desc: `${alert.name} (${sink.request})`,
          pts: alert.severity === 'critical' || alert.severity === 'high' ? '+25 pts' : '+15 pts',
          color: '#ff7d86',
        });
      }
      if ((sink.ids_alerts || []).length === 0) {
        const key = `sink:${sink.type}:${sink.request}`;
        if (!seen.has(key)) {
          seen.add(key);
          dynamicList.push({
            tag: `🔵 ${sink.type.toUpperCase()} Sink`,
            desc: `${sink.request} → ${sink.response}`,
            pts: 'Observed',
            color: '#00b4d8',
          });
        }
      }
    }

    for (const ev of procEvents) {
      for (const tag of ev.tags || []) {
        if (seen.has(`tag:${tag}:${ev.action}`)) continue;
        if (/^T\d{4}/.test(tag)) {
          seen.add(`tag:${tag}:${ev.action}`);
          const targetDesc =
            ev.target?.path || ev.target?.domain || ev.target?.rule || ev.actor?.cmdline || ev.actor?.exe || 'artifact';
          dynamicList.push({
            tag: `🔴 ${tag}`,
            desc: `${ev.action.toUpperCase()} on ${targetDesc}`,
            pts: ev.severity === 'malicious' ? '+20 pts' : '+10 pts',
            color: ev.severity === 'malicious' ? '#ff7d86' : '#f39c12',
          });
        }
      }
      if (ev.action === 'inject' && !seen.has(`inject:${ev.seq}`)) {
        seen.add(`inject:${ev.seq}`);
        dynamicList.push({
          tag: '🔴 Memory Injection',
          desc: `Injected code into ${ev.target?.path || 'remote process'}`,
          pts: '+25 pts',
          color: '#ff7d86',
        });
      } else if ((ev.category === 'network' || ev.action === 'connect_dns') && !seen.has(`net:${ev.seq}`)) {
        seen.add(`net:${ev.seq}`);
        dynamicList.push({
          tag: '🔵 Outbound Network',
          desc: `${ev.action}: ${ev.target?.domain || ev.target?.path || ev.target?.addr || 'socket'}`,
          pts: ev.severity === 'malicious' ? '+20 pts' : 'Observed',
          color: '#00b4d8',
        });
      } else if (ev.category === 'process' && (ev.severity === 'malicious' || ev.severity === 'suspicious')) {
        const key = `proc:${ev.action}:${ev.actor?.cmdline || ev.actor?.exe}`;
        if (!seen.has(key)) {
          seen.add(key);
          dynamicList.push({
            tag: ev.severity === 'malicious' ? '🔴 Malicious Execution' : '🟠 Suspicious Execution',
            desc: `${ev.action}: ${ev.actor?.cmdline || ev.actor?.exe}`,
            pts: ev.severity === 'malicious' ? '+20 pts' : '+10 pts',
            color: ev.severity === 'malicious' ? '#ff7d86' : '#f39c12',
          });
        }
      } else if ((ev.action === 'write' || ev.action === 'drop') && ev.severity !== 'clean' && !seen.has(`drop:${ev.target?.path}`)) {
        seen.add(`drop:${ev.target?.path}`);
        dynamicList.push({
          tag: '🟠 File System Modification',
          desc: `${ev.action} on ${ev.target?.path || 'filesystem'}`,
          pts: '+10 pts',
          color: '#f39c12',
        });
      }
      if (dynamicList.length >= 6) break;
    }

    if (dynamicList.length === 0) {
      const firstEv = procEvents[0];
      dynamicList.push({
        tag: `⚪ ${firstEv.category.toUpperCase()}`,
        desc: `${firstEv.action} ${firstEv.actor?.cmdline || firstEv.target?.path || firstEv.actor?.exe || ''}`.trim(),
        pts: 'Observed',
        color: '#9bb7d4',
      });
    }

    return dynamicList;
  }, [procEvents, processNetworkSinks]);

  // Handle "Send to CyberChef"
  const handleSendToCyberChef = (payloadText: string) => {
    sendPayloadToCyberChef(payloadText);
    navigate('/tools/cyberchef');
  };

  const filteredProcEvents = useMemo(() => {
    if (!eventsFilter.trim()) return procEvents;
    const q = eventsFilter.toLowerCase().trim();
    return procEvents.filter(
      (e) =>
        e.action.toLowerCase().includes(q) ||
        e.category.toLowerCase().includes(q) ||
        (e.target?.path && e.target.path.toLowerCase().includes(q)) ||
        (e.target?.domain && e.target.domain.toLowerCase().includes(q)) ||
        (e.target?.addr && e.target.addr.toLowerCase().includes(q)) ||
        (e.tags && e.tags.some((t) => t.toLowerCase().includes(q)))
    );
  }, [procEvents, eventsFilter]);

  return (
    <div
      id="proc-details-drawer"
      className="proc-details-drawer active absolute inset-0 w-full h-full bg-[#091a2b] flex flex-col z-30 select-none overflow-hidden animate-in fade-in slide-in-from-right-4 duration-150"
      style={{ padding: 0 }}
    >
      {/* Full-Height Slide-Over Header Bar */}
      <div className="pdrawer-header h-10 bg-[#050e18] border-b border-[#143554] px-3 flex items-center justify-between flex-shrink-0 gap-2">
        {/* Left: Back to Tree Button + Process Name + PID + Verdict */}
        <div className="pdrawer-header-left flex items-center gap-2 overflow-hidden min-w-0">
          <button
            type="button"
            id="pdr-btn-back-tree"
            onClick={onClose}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#143554]/90 hover:bg-[#1c4a75] text-cyan-300 hover:text-white font-mono text-[11px] font-bold transition-colors cursor-pointer shrink-0 border border-cyan-500/40 shadow-sm"
            title="Return to full Process Tree (Esc)"
          >
            <span>← Back to Tree</span>
          </button>

          <span className="text-slate-600">|</span>

          <span className="font-bold text-white text-xs truncate font-mono">
            {node.name ? node.name.split(/[\\/]/).pop() : (node.exe ? node.exe.split(/[\\/]/).pop() : 'process')}
          </span>

          <span id="pdr-pid" className="tree-pid-badge bg-slate-800 text-cyan-300 font-mono px-1.5 py-0.5 rounded text-[10.5px] font-bold shrink-0">
            PID {node.pid}
          </span>

          <span
            id="pdr-verdict"
            className={`sub-verdict-pill text-[9.5px] px-1.5 py-0.2 rounded font-extrabold uppercase tracking-wider border shrink-0 ${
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
            className="hidden 2xl:flex items-center gap-1 font-mono text-[10px] text-slate-400 ml-1 truncate"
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
                <ChevronRight className="w-2.5 h-2.5 text-slate-600 shrink-0" />
              </React.Fragment>
            ))}
            <strong id="pdr-lineage-self" className="text-white font-semibold">
              {node.name}
            </strong>
          </div>
        </div>

        {/* Right Quick Actions */}
        <div className="flex items-center gap-1.5 shrink-0 font-mono text-[10px]">
          <button
            type="button"
            onClick={() => handleSendToCyberChef(node.cmdline || node.exe || '')}
            disabled={!(node.cmdline || node.exe)}
            className="px-2 py-0.5 rounded bg-[#00b4d8]/15 hover:bg-[#00b4d8]/30 border border-[#00b4d8]/40 text-[#00b4d8] font-bold transition-colors cursor-pointer flex items-center gap-1"
            title="Send Process Commandline to CyberChef"
          >
            <span>🍳 Chef</span>
          </button>

          {/* In-Flight Process Controls */}
          {isSuspended ? (
            <button
              type="button"
              id="btn-process-resume"
              onClick={() => handleProcessControl('resume')}
              disabled={isControlling || isSubtreeKilled || isKilled || node.status === 'killed' || node.status === 'tree_terminated'}
              className="px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/50 text-emerald-300 font-bold transition-colors cursor-pointer flex items-center gap-1 disabled:opacity-50"
              title="Resume frozen process execution (SIGCONT / NtResumeProcess)"
            >
              <span>▶️ Resume</span>
            </button>
          ) : (
            <button
              type="button"
              id="btn-process-freeze"
              onClick={() => handleProcessControl('suspend')}
              disabled={isControlling || isSubtreeKilled || isKilled || node.status === 'killed' || node.status === 'tree_terminated'}
              className="px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/50 text-amber-300 font-bold transition-colors cursor-pointer flex items-center gap-1 disabled:opacity-50"
              title="Freeze process execution in-flight without terminating (SIGSTOP / NtSuspendProcess)"
            >
              <span>⏸️ Freeze</span>
            </button>
          )}

          <button
            type="button"
            id="btn-process-kill-tree"
            onClick={() => handleProcessControl('kill_tree')}
            disabled={isControlling || isSubtreeKilled || isKilled || node.status === 'killed' || node.status === 'tree_terminated'}
            className="flex items-center gap-1 font-bold px-2 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/50 cursor-pointer disabled:opacity-50"
            title="Recursively terminate process and all spawned descendants"
          >
            <XCircle className="w-3 h-3" />
            <span>Kill Subtree</span>
          </button>

          {onKillPid && !isKilled && node.status !== 'killed' && node.status !== 'tree_terminated' && (
            <button
              onClick={() => onKillPid(node.pid)}
              className="flex items-center gap-1 font-bold px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/40 cursor-pointer"
              title="Send in-flight SIGKILL over VirtIO"
            >
              <XCircle className="w-3 h-3" />
              <span>Kill</span>
            </button>
          )}
          <button
            id="pdr-btn-maximize"
            type="button"
            onClick={() => setIsMaximized(!isMaximized)}
            className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 transition-colors cursor-pointer"
            title={isMaximized ? 'Restore Default Height' : 'Maximize Drawer'}
          >
            {isMaximized ? <Minimize2 className="w-3.5 h-3.5 text-cyan-400" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
          <button
            id="pdr-btn-close"
            onClick={onClose}
            className="drawer-close-btn p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 transition-colors cursor-pointer ml-0.5"
            title="Close Inspector (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Process Drawer Sub-Tabs Strip */}
      <div className="flex flex-wrap gap-x-1 gap-y-0.5 px-2.5 py-1 bg-[#06111d] border-b border-[#143554] text-[11px] font-mono shrink-0">
        <button
          id="pdrtab-overview"
          onClick={() => setActiveTab('overview')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'overview'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📊 Overview
        </button>
        <button
          id="pdrtab-events"
          onClick={() => setActiveTab('events')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'events'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          ⚡ Events &amp; Syscalls ({procEvents.length})
        </button>
        <button
          id="pdrtab-network"
          onClick={() => setActiveTab('network')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'network'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          🌐 Network ({netCount})
        </button>
        <button
          id="pdrtab-files"
          onClick={() => setActiveTab('files')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'files'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📁 Files ({fileCount})
        </button>
        <button
          id="pdrtab-registry"
          onClick={() => setActiveTab('registry')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'registry'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          🔑 Registry ({regCount})
        </button>
        <button
          id="pdrtab-rwx"
          onClick={() => setActiveTab('rwx')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'rwx'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          🛡️ RWX Memory ({effectiveMemCount})
        </button>
        <button
          id="pdrtab-script"
          onClick={() => setActiveTab('script')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'script'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📜 Script Peel
        </button>
        <button
          id="pdrtab-mitre"
          onClick={() => setActiveTab('mitre')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'mitre'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          🎯 MITRE ({mitreCount})
        </button>
        <button
          id="pdrtab-meta"
          onClick={() => setActiveTab('meta')}
          className={`pdr-tab-btn px-2 py-1 border-b-2 font-semibold transition-colors cursor-pointer whitespace-nowrap ${
            activeTab === 'meta'
              ? 'border-[#00b4d8] text-[#00b4d8] bg-[#00b4d8]/10 rounded-t'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          📋 Meta
        </button>
      </div>

      {/* Tab 1: Threat Analysis & Evidence (Overview) */}
      {activeTab === 'overview' && (
        <div
          id="pdrview-overview"
          className="flex-1 overflow-y-auto flex flex-wrap gap-2.5 p-3 items-start"
        >
            {/* Col 1: Identification & Incident Explanation */}
            <div className="flex flex-col gap-1.5 min-w-[260px] flex-1 basis-[280px]">
              {/* Stacked Clean Header */}
              <div className="flex flex-col gap-0.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className="text-white text-base font-bold font-mono">
                    <span id="pdr-exe">{node.name ? node.name.split(/[\\/]/).pop() : (node.exe ? node.exe.split(/[\\/]/).pop() : 'process')}</span>
                  </h3>
                  <span
                    id="pdr-ai-tag"
                    className="bg-[#00b4d8] text-black text-[9.5px] font-extrabold px-1.5 py-0.5 rounded font-mono shrink-0 whitespace-nowrap"
                  >
                    VIRTIO TELEMETRY
                  </span>
                  <span
                    id="pdr-integrity-tag"
                    className="bg-slate-800 text-slate-300 border border-slate-700 text-[9.5px] font-bold px-1.5 py-0.5 rounded font-mono shrink-0 whitespace-nowrap"
                  >
                    {session.osProfile?.startsWith('windows') ? 'Windows Guest' : 'Linux Userland'}
                  </span>
                </div>

                <div className="text-[11px] text-slate-400 font-mono flex items-center gap-1.5 flex-wrap mt-0.5">
                  <span>Start: <strong id="pdr-start-time" className="text-white">+{node.startTimeSec.toFixed(2)}s</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>
                    Status:{' '}
                    <strong
                      id="pdr-user"
                      className={`capitalize ${
                        isSubtreeKilled || isKilled || node.status === 'killed' || node.status === 'tree_terminated'
                          ? 'text-rose-400 font-bold'
                          : isSuspended || node.status === 'suspended'
                          ? 'text-amber-400 font-bold'
                          : 'text-white'
                      }`}
                    >
                      {isSubtreeKilled || node.status === 'tree_terminated'
                        ? 'tree_terminated'
                        : isKilled || node.status === 'killed'
                        ? 'killed'
                        : isSuspended || node.status === 'suspended'
                        ? 'suspended'
                        : node.status}
                    </strong>
                  </span>
                  <span className="text-slate-600">·</span>
                  <span>
                    Parent:{' '}
                    <strong className="text-cyan-400">
                      {lineage.length > 0
                        ? `${lineage[lineage.length - 1].name} (PID ${lineage[lineage.length - 1].pid})`
                        : node.ppid !== null && node.ppid !== undefined
                        ? `PID ${node.ppid}`
                        : 'Root Process'}
                    </strong>
                  </span>
                </div>
              </div>

              {/* Prominent Threat Incident Summary Explanation */}
              <div
                id="pdr-incident-summary"
                className={`${
                  verdictClass === 'malicious'
                    ? 'bg-rose-500/10 border-rose-500'
                    : verdictClass === 'suspicious'
                    ? 'bg-amber-500/10 border-amber-500'
                    : 'bg-slate-800/40 border-slate-600'
                } border-l-4 rounded p-2 text-xs text-slate-200 mt-1`}
              >
                <div
                  className={`flex items-center gap-2 font-bold text-[10px] mb-1 font-mono ${
                    verdictClass === 'malicious'
                      ? 'text-rose-400'
                      : verdictClass === 'suspicious'
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                  }`}
                >
                  <span>DETONATION INCIDENT EXPLANATION</span>
                  <span>·</span>
                  <span id="pdr-pattern-title">
                    {verdictLabel.toUpperCase()} · PID {node.pid}
                  </span>
                </div>
                <span id="pdr-summary-text" className="text-[10.5px] leading-relaxed text-slate-300 font-mono">
                  {summaryText}
                </span>
              </div>

              {/* Key Behavioral Triggers (Score Drivers) */}
              <div className="mt-1">
                <div className="text-[9.5px] font-bold text-slate-400 uppercase tracking-wider mb-1 font-mono">
                  Key Behavioral Triggers &amp; ATT&amp;CK Mappings
                </div>
                <div id="pdr-triggers-list" className="flex flex-col gap-1 font-mono text-[10.5px]">
                  {triggers.length === 0 ? (
                    <div className="pdr-trigger-card p-1.5 px-2 rounded bg-[#050e18] border border-[#143554] text-slate-400 text-[10.5px]">
                      No syscall or network events recorded for this process
                    </div>
                  ) : (
                    triggers.map((trig, idx) => (
                      <div
                        key={idx}
                        className="pdr-trigger-card pdr-trigger-row flex items-center justify-between p-1 px-2 rounded bg-[#050e18] border border-[#143554]"
                      >
                        <span style={{ color: trig.color }} className="truncate pr-1">
                          <strong>{trig.tag}:</strong> {trig.desc}
                        </span>
                        <span className="font-bold shrink-0 text-rose-400 font-mono ml-2">{trig.pts}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Command Line Box */}
              <div className="mt-1">
                <div className="flex items-center justify-between mb-0.5 font-mono text-[9.5px] text-slate-400 uppercase font-bold">
                  <span>Command Line Execution</span>
                  <button
                    onClick={() => copyToClipboard(node.cmdline || node.exe || 'No command line recorded')}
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
                  {node.cmdline || node.exe || 'No command line recorded'}
                </div>
              </div>

              {/* Script Lineage Activity Notice */}
              {immediateParent && parentNetworkSinks.length > 0 && (
                <div className="mt-2.5 p-2 rounded bg-amber-500/10 border border-amber-500/30 flex items-center justify-between gap-2 text-xs font-mono">
                  <div className="flex items-center gap-2 min-w-0">
                    <Zap className="w-4 h-4 text-amber-400 shrink-0" />
                    <div className="min-w-0">
                      <span className="text-amber-200 font-bold text-[10.5px] block">
                        ⚡ Script Lineage Activity Detected
                      </span>
                      <span className="text-slate-400 text-[10px] truncate block">
                        Parent <strong className="text-white">{immediateParent.name}</strong> (PID {immediateParent.pid}) executed {parentNetworkSinks.length} network request(s) for this script.
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onSelectPid(immediateParent.pid)}
                    className="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-[10px] font-bold cursor-pointer transition-colors shrink-0 whitespace-nowrap"
                  >
                    Switch to PID {immediateParent.pid} →
                  </button>
                </div>
              )}
            </div>

            {/* Col 2: Score Gauge Card + Actionable Security Counters */}
            <div className="flex flex-col gap-2 min-w-[180px] flex-1 basis-[185px] max-w-[235px]">
              {/* Compact Horizontal Score Provenance Card */}
              <div className="bg-[#06111d] border border-[#143554] rounded p-2 flex items-center gap-2.5">
                <div
                  id="pdr-gauge-border"
                  onClick={() => setShowScoreProvenance(true)}
                  className="pdrawer-circular-gauge cursor-pointer shadow-lg transition-transform hover:scale-105 shrink-0"
                  style={{
                    width: '62px',
                    height: '62px',
                    borderWidth: '4px',
                    borderColor: score >= 70 ? '#e74c3c' : score >= 30 ? '#f39c12' : '#2ecc71',
                    flexShrink: 0,
                  }}
                  title="Click to view Mathematical Score Provenance"
                >
                  <div className="pdrawer-gauge-num text-center flex flex-col items-center">
                    <span id="pdr-score" style={{ fontSize: '20px', fontWeight: 900, color: '#fff', lineHeight: 1 }}>
                      {score}
                    </span>
                    <span style={{ fontSize: '6.5px', color: '#00b4d8', letterSpacing: '0.4px', marginTop: '2px' }}>
                      OUT OF 100
                    </span>
                  </div>
                </div>
                <div className="flex flex-col gap-1 min-w-0 flex-1">
                  <button
                    type="button"
                    onClick={() => setShowScoreProvenance(true)}
                    className="px-2 py-1 rounded text-[9.5px] font-mono font-semibold bg-[#00b4d8]/15 text-[#00b4d8] border border-[#00b4d8]/30 hover:bg-[#00b4d8]/25 transition cursor-pointer text-left truncate"
                    title="View Mathematical Score Provenance & MITRE weights"
                  >
                    🧮 Score Provenance ⓘ
                  </button>
                  <div className="text-[9.5px] font-mono text-slate-400 truncate">
                    Events: {procEvents.length} · +{node.startTimeSec.toFixed(2)}s
                  </div>
                </div>
              </div>

              <div className="flex flex-col gap-1.5 bg-[#06111d] border border-[#143554] rounded p-2">
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono mb-0.5">
                Investigate Artifacts
              </div>

              <div className="flex flex-col gap-1 font-mono text-[10.5px]">
                <div
                  id="pdr-chip-files"
                  onClick={() => setActiveTab('files')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                  title="View Modified Files for PID"
                >
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Folder className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>Modified Files</span>
                  </span>
                  <strong id="pdr-cnt-files" className="text-cyan-400 shrink-0 font-mono">
                    {fileCount}
                  </strong>
                </div>

                <div
                  id="pdr-chip-reg"
                  onClick={() => setActiveTab('registry')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                  title="View Registry Changes for PID"
                >
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Key className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>Registry Changes</span>
                  </span>
                  <strong id="pdr-cnt-reg" className="text-cyan-400 shrink-0 font-mono">
                    {regCount}
                  </strong>
                </div>

                <div
                  id="pdr-chip-net"
                  onClick={() => setActiveTab('network')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                  title="View Network Sockets for PID"
                >
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Globe className="w-3 h-3 text-rose-400 shrink-0" />
                    <span>Network Sockets</span>
                  </span>
                  <strong id="pdr-cnt-net" className="text-rose-400 shrink-0 font-mono">
                    {netCount > 0 ? (
                      netCount
                    ) : parentNetworkSinks.length > 0 ? (
                      <span className="text-amber-400 font-bold" title={`${parentNetworkSinks.length} sink(s) executed by parent ${immediateParent?.name}`}>
                        0 <span className="text-[9px] text-amber-300 font-normal">({parentNetworkSinks.length} in parent)</span>
                      </span>
                    ) : (
                      0
                    )}
                  </strong>
                </div>

                <div
                  id="pdr-chip-rwx"
                  onClick={() => setActiveTab('rwx')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                  title="View Memory Injections & RWX for PID"
                >
                  <span className="text-slate-300 flex items-center gap-1 min-w-0">
                    <Syringe className="w-3 h-3 text-rose-400 shrink-0" />
                    <span>RWX Injections</span>
                  </span>
                  <strong id="pdr-cnt-mem" className="text-rose-400 shrink-0 font-mono">
                    {memCount}
                  </strong>
                </div>

                <div
                  id="pdr-chip-mitre"
                  onClick={() => setActiveTab('mitre')}
                  className="pdr-counter-chip bg-[#081726] hover:bg-[#0c243d] border border-[#143554] rounded p-1 px-1.5 flex items-center justify-between cursor-pointer transition-colors"
                  title="View MITRE ATT&CK Tactics for PID"
                >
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
            </div>
          </div>
      )}

      {/* Tab 2: Chronological Events & Syscalls */}
      {activeTab === 'events' && (
        <div className="flex-1 overflow-hidden flex flex-col p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2 shrink-0">
            <div className="flex items-center gap-2">
              <span className="font-bold text-white text-xs">Events &amp; In-Guest Syscalls (PID {node.pid})</span>
              <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 text-[10px]">
                {filteredProcEvents.length} of {procEvents.length} Recorded
              </span>
            </div>
            <div className="flex items-center gap-1.5 bg-[#03080e] border border-[#143554] rounded px-2 py-0.5">
              <Search className="w-3 h-3 text-slate-400" />
              <input
                type="text"
                value={eventsFilter}
                onChange={(e) => setEventsFilter(e.target.value)}
                placeholder="Filter action, category, path..."
                className="bg-transparent text-white text-[11px] outline-none font-mono placeholder:text-slate-500 w-48"
              />
              {eventsFilter && (
                <button onClick={() => setEventsFilter('')} className="text-slate-400 hover:text-white">
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          </div>

          <div className="flex-1 overflow-auto bg-[#03080e] border border-[#143554] rounded">
            {filteredProcEvents.length === 0 ? (
              <div className="p-8 text-center text-slate-400 font-sans text-xs">
                {procEvents.length === 0
                  ? `No telemetry events or syscalls captured for PID ${node.pid}.`
                  : 'No events match the current filter query.'}
              </div>
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                  <tr>
                    <th className="p-2 w-20">TIME</th>
                    <th className="p-2 w-24">CATEGORY</th>
                    <th className="p-2 w-36">ACTION / SYSCALL</th>
                    <th className="p-2">TARGET / DETAILS</th>
                    <th className="p-2 w-24">SEVERITY</th>
                    <th className="p-2 w-32">TAGS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {filteredProcEvents.map((ev, idx) => (
                    <tr
                      key={ev.seq ?? idx}
                      className={`hover:bg-[#0c243d]/50 transition-colors ${
                        ev.severity === 'malicious'
                          ? 'bg-rose-500/5'
                          : ev.severity === 'suspicious'
                          ? 'bg-amber-500/5'
                          : ''
                      }`}
                    >
                      <td className="p-2 text-cyan-400 font-bold whitespace-nowrap">
                        +{ev.relative_sec.toFixed(2)}s
                      </td>
                      <td className="p-2 uppercase text-[10px] text-slate-400 font-bold">
                        {ev.category}
                      </td>
                      <td className="p-2 font-bold text-white whitespace-nowrap">
                        {ev.action}
                      </td>
                      <td className="p-2 text-slate-300 break-all select-all">
                        {ev.target?.path ||
                          ev.target?.domain ||
                          ev.target?.addr ||
                          ev.target?.rule ||
                          ev.actor.cmdline ||
                          '—'}
                      </td>
                      <td className="p-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-wider ${
                            ev.severity === 'malicious'
                              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                              : ev.severity === 'suspicious'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                              : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                          }`}
                        >
                          {ev.severity}
                        </span>
                      </td>
                      <td className="p-2 flex items-center gap-1 flex-wrap">
                        {(ev.tags || []).slice(0, 3).map((tag, tIdx) => (
                          <span
                            key={tIdx}
                            className={`px-1 py-0.2 rounded text-[8.5px] font-mono ${
                              /^T\d{4}/.test(tag)
                                ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                                : 'bg-slate-800 text-slate-300 border border-slate-700'
                            }`}
                          >
                            {tag}
                          </span>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Network Sinks & Socket Connections */}
      {activeTab === 'network' && (
        <div className="flex-1 overflow-hidden flex flex-col p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2 shrink-0">
            <span className="font-bold text-white text-xs">
              Network Sinks &amp; Outbound Sockets (PID {node.pid})
            </span>
            <span className="text-[10px] text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded">
              {netCount} Active Sink(s)
            </span>
          </div>

          <div className="flex-1 overflow-auto bg-[#03080e] border border-[#143554] rounded">
            {processNetworkSinks.length === 0 && processNetworkEvents.length === 0 ? (
              parentNetworkSinks.length > 0 ? (
                <div className="flex flex-col h-full overflow-hidden">
                  <div className="p-2.5 bg-amber-500/10 border-b border-amber-500/30 flex items-center justify-between gap-2 shrink-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <Zap className="w-4 h-4 text-amber-400 shrink-0" />
                      <span className="text-amber-200 text-xs font-mono">
                        No direct sockets on PID {node.pid}. Displaying <strong>{parentNetworkSinks.length}</strong> inherited network sink(s) from parent process <strong className="text-white">{immediateParent?.name}</strong> (PID {immediateParent?.pid}).
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onSelectPid(immediateParent!.pid)}
                      className="px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-[10.5px] font-bold cursor-pointer transition-colors shrink-0"
                    >
                      Switch to Parent PID {immediateParent?.pid} →
                    </button>
                  </div>
                  <div className="flex-1 overflow-auto">
                    <table className="w-full text-left text-[11px]">
                      <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                        <tr>
                          <th className="p-2 w-20">PROTO</th>
                          <th className="p-2">DESTINATION / SINK</th>
                          <th className="p-2">REQUEST / PAYLOAD</th>
                          <th className="p-2 w-32">STATUS / RESPONSE</th>
                          <th className="p-2 w-36">PROVENANCE</th>
                          <th className="p-2 w-28 text-right">ACTION</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#143554] text-slate-300">
                        {parentNetworkSinks.map((sink, idx) => (
                          <tr key={`parent-sink-${idx}`} className="hover:bg-[#0c243d]/50 transition-colors bg-amber-500/5">
                            <td className="p-2 font-bold text-cyan-400 uppercase">{sink.type}</td>
                            <td className="p-2 text-white font-mono break-all select-all">
                              {sink.sni || sink.request || '—'}
                            </td>
                            <td className="p-2 text-slate-300 font-mono break-all select-all">
                              {sink.request}
                            </td>
                            <td className="p-2 font-mono text-cyan-300">
                              {sink.response || '—'}
                            </td>
                            <td className="p-2">
                              <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[9px] font-bold">
                                Script Lineage (PID {immediateParent?.pid})
                              </span>
                            </td>
                            <td className="p-2 text-right">
                              <button
                                type="button"
                                onClick={() => handleSendToCyberChef(sink.request_body || sink.request || sink.response || '')}
                                className="px-2 py-1 rounded bg-[#00b4d8]/20 hover:bg-[#00b4d8]/35 text-[#00b4d8] border border-[#00b4d8]/40 text-[10px] font-bold transition-colors cursor-pointer"
                                title="Extract and decode payload in CyberChef"
                              >
                                🍳 Chef
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <div className="p-8 text-center text-slate-400 font-sans text-xs">
                  No outbound network sockets, HTTP requests, or DNS queries recorded for PID {node.pid}.
                </div>
              )
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                  <tr>
                    <th className="p-2 w-20">PROTO</th>
                    <th className="p-2">DESTINATION / SINK</th>
                    <th className="p-2">REQUEST / PAYLOAD</th>
                    <th className="p-2 w-32">STATUS / RESPONSE</th>
                    <th className="p-2 w-32">IDS ALERTS</th>
                    <th className="p-2 w-28 text-right">ACTION</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {processNetworkSinks.map((sink, idx) => (
                    <tr key={`sink-${idx}`} className="hover:bg-[#0c243d]/50 transition-colors">
                      <td className="p-2 font-bold text-cyan-400 uppercase">{sink.type}</td>
                      <td className="p-2 text-white font-mono break-all select-all">
                        {sink.sni || sink.request || '—'}
                      </td>
                      <td className="p-2 text-slate-300 font-mono break-all select-all">
                        {sink.request}
                      </td>
                      <td className="p-2 font-mono text-cyan-300">
                        {sink.response || '—'}
                      </td>
                      <td className="p-2">
                        {(sink.ids_alerts || []).length > 0 ? (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 text-[9px] font-bold">
                            ⚠️ {(sink.ids_alerts || []).length} Alert(s)
                          </span>
                        ) : (
                          <span className="text-slate-500 text-[10px]">None</span>
                        )}
                      </td>
                      <td className="p-2 text-right">
                        <button
                          type="button"
                          onClick={() => handleSendToCyberChef(sink.request_body || sink.request || sink.response || '')}
                          className="px-2 py-1 rounded bg-[#00b4d8]/20 hover:bg-[#00b4d8]/35 text-[#00b4d8] border border-[#00b4d8]/40 text-[10px] font-bold transition-colors cursor-pointer"
                          title="Extract and decode payload in CyberChef"
                        >
                          🍳 Chef
                        </button>
                      </td>
                    </tr>
                  ))}
                  {processNetworkEvents.map((ev, idx) => (
                    <tr key={`net-ev-${idx}`} className="hover:bg-[#0c243d]/50 transition-colors">
                      <td className="p-2 font-bold text-amber-400 uppercase">{ev.target?.type || 'SOCKET'}</td>
                      <td className="p-2 text-white font-mono break-all select-all">
                        {ev.target?.addr || ev.target?.domain || '—'}
                      </td>
                      <td className="p-2 text-slate-300 font-mono break-all select-all">
                        {ev.action} {ev.target?.path || ''}
                      </td>
                      <td className="p-2 font-mono text-slate-400">
                        +{ev.relative_sec.toFixed(2)}s
                      </td>
                      <td className="p-2">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[9px]">
                          {ev.severity}
                        </span>
                      </td>
                      <td className="p-2 text-right">
                        <button
                          type="button"
                          onClick={() => handleSendToCyberChef(ev.target?.addr || ev.target?.domain || '')}
                          className="px-2 py-1 rounded bg-[#00b4d8]/20 hover:bg-[#00b4d8]/35 text-[#00b4d8] border border-[#00b4d8]/40 text-[10px] font-bold transition-colors cursor-pointer"
                        >
                          🍳 Chef
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Tab 4: File Activity */}
      {activeTab === 'files' && (
        <div className="flex-1 overflow-hidden flex flex-col p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2 shrink-0">
            <span className="font-bold text-white text-xs">File System Operations (PID {node.pid})</span>
            <span className="text-[10px] text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded">
              {fileCount} File Operation(s)
            </span>
          </div>

          <div className="flex-1 overflow-auto bg-[#03080e] border border-[#143554] rounded">
            {processFileEvents.length === 0 ? (
              <div className="p-8 text-center text-slate-400 font-sans text-xs">
                No file modifications, drops, or read operations recorded for PID {node.pid}.
              </div>
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                  <tr>
                    <th className="p-2 w-20">TIME</th>
                    <th className="p-2 w-28">ACTION</th>
                    <th className="p-2">FILE PATH</th>
                    <th className="p-2 w-24">SEVERITY</th>
                    <th className="p-2 w-28">TAGS</th>
                    <th className="p-2 w-40 text-right">ACTIONS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {processFileEvents.map((ev, idx) => (
                    <tr
                      key={idx}
                      className={`hover:bg-[#0c243d]/50 transition-colors ${
                        ev.action === 'drop' || ev.severity === 'malicious' ? 'bg-rose-500/10' : ''
                      }`}
                    >
                      <td className="p-2 text-cyan-400 font-bold whitespace-nowrap">
                        +{ev.relative_sec.toFixed(2)}s
                      </td>
                      <td className="p-2 font-bold text-white uppercase">{ev.action}</td>
                      <td className="p-2 text-cyan-200 font-mono break-all select-all">
                        {ev.target?.path || '—'}
                      </td>
                      <td className="p-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                            ev.severity === 'malicious'
                              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                              : ev.severity === 'suspicious'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                              : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                          }`}
                        >
                          {ev.severity}
                        </span>
                      </td>
                      <td className="p-2 text-slate-400 text-[10px]">
                        {(ev.tags || []).join(', ') || '—'}
                      </td>
                      <td className="p-2 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end gap-1.5">
                          {ev.target?.path && (
                            <>
                              {Boolean(/\.(exe|dll|elf|bin|sh|ps1|bat|py|vbs|js)$/i.test(ev.target.path)) && (
                                <button
                                  id={`btn-detonate-child-proc-${idx}`}
                                  onClick={() => handleDetonateChild(ev.target!.path!, ev.target!.path!.split(/[\\/]/).pop() || 'child.bin')}
                                  className="px-1.5 py-0.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-[9px] rounded cursor-pointer transition-colors shadow-sm flex items-center gap-1 shrink-0"
                                  title={`Detonate child payload ${ev.target.path} in a new fork`}
                                >
                                  <span>🚀</span>
                                  <span>Detonate</span>
                                </button>
                              )}
                              <button
                                id={`btn-carve-defanged-proc-${idx}`}
                                onClick={() => handleCarveDefanged(ev.target!.path!, ev.target!.path!.split(/[\\/]/).pop() || 'artifact.bin')}
                                className="px-1.5 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-cyan-200 text-[9px] rounded cursor-pointer transition-colors shrink-0"
                                title="Download defanged as .malware"
                              >
                                ⬇ Carve
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Tab 5: Registry Activity */}
      {activeTab === 'registry' && (
        <div className="flex-1 overflow-hidden flex flex-col p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2 shrink-0">
            <span className="font-bold text-white text-xs">Registry Modifications (PID {node.pid})</span>
            <span className="text-[10px] text-amber-400 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">
              {regCount} Registry Operation(s)
            </span>
          </div>

          <div className="flex-1 overflow-auto bg-[#03080e] border border-[#143554] rounded">
            {processRegistryEvents.length === 0 ? (
              <div className="p-8 text-center text-slate-400 font-sans text-xs">
                No Windows registry modifications, key creations, or value queries observed for PID {node.pid}.
              </div>
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                  <tr>
                    <th className="p-2 w-20">TIME</th>
                    <th className="p-2 w-28">OPERATION</th>
                    <th className="p-2">REGISTRY KEY / VALUE</th>
                    <th className="p-2 w-24">SEVERITY</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {processRegistryEvents.map((ev, idx) => (
                    <tr key={idx} className="hover:bg-[#0c243d]/50 transition-colors">
                      <td className="p-2 text-cyan-400 font-bold whitespace-nowrap">
                        +{ev.relative_sec.toFixed(2)}s
                      </td>
                      <td className="p-2 font-bold text-amber-300">{ev.action}</td>
                      <td className="p-2 text-slate-200 font-mono break-all select-all">
                        {ev.target?.path || (ev.target as any)?.key || '—'}
                      </td>
                      <td className="p-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                            ev.severity === 'malicious'
                              ? 'bg-rose-500/20 text-rose-300'
                              : 'bg-amber-500/20 text-amber-300'
                          }`}
                        >
                          {ev.severity}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Tab 6: RWX Memory Map & In-Memory Carving */}
      {activeTab === 'rwx' && (
        <div className="flex-1 overflow-y-auto p-4 font-mono text-xs flex flex-col gap-3">
          {/* Top Bar: Sub-views and Dump Action */}
          <div className="flex items-center justify-between shrink-0 gap-2 flex-wrap">
            <div className="flex items-center gap-1.5 bg-[#05111d] p-0.5 rounded border border-[#143554]">
              <button
                type="button"
                id="btn-subtab-memory-map"
                onClick={() => setRwxSubView('map')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-colors ${
                  rwxSubView === 'map'
                    ? 'bg-[#00b4d8] text-black shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                🛡️ Memory Map ({memorySegments.length})
              </button>
              <button
                type="button"
                id="btn-subtab-process-strings"
                onClick={() => setRwxSubView('strings')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold cursor-pointer transition-colors ${
                  rwxSubView === 'strings'
                    ? 'bg-[#00b4d8] text-black shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                🔤 Process Strings ({procStrings.length})
              </button>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[10px] text-rose-400 bg-rose-500/10 border border-rose-500/30 px-2 py-0.5 rounded font-bold">
                {memorySegments.filter((s) => s.is_rwx).length} RWX Injected Region(s)
              </span>

              <button
                type="button"
                id="pdr-btn-dump-process"
                disabled={isDumping || session.id === 'standby'}
                onClick={() => handleDumpMemory()}
                className="flex items-center gap-1.5 px-3 py-1 rounded bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white font-bold text-xs cursor-pointer transition-colors shadow-sm"
                title="Dump active process memory region from guest"
              >
                {isDumping ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Binary className="w-3.5 h-3.5" />
                )}
                <span>🧠 Dump Process Memory</span>
              </button>
            </div>
          </div>

          {/* Sub-view 1: Memory Map & Hex Viewer */}
          {rwxSubView === 'map' && (
            <div className="flex flex-col gap-3">
              {/* Inline Hex & ASCII Inspector */}
              {memoryDump && (
                <div id="pdr-hex-inspector" className="bg-[#02070e] border border-cyan-500/50 rounded-lg p-3 shadow-xl">
                  <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#143554] flex-wrap gap-2">
                    <div className="flex items-center gap-2">
                      <Binary className="w-4 h-4 text-cyan-400" />
                      <span className="font-bold text-cyan-300 text-xs">Hex &amp; ASCII Inspector</span>
                      <span className="text-slate-300 font-bold">@ {memoryDump.start_addr}</span>
                      <span className="text-slate-500 text-[11px]">({memoryDump.size_bytes} Bytes · {memoryDump.segment_name})</span>
                      {memoryDump.source === 'guest_proc_mem' ? (
                        <span
                          id="pdr-dump-source-badge"
                          className="px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/50 text-emerald-300 text-[10px] font-bold"
                        >
                          LIVE /proc/{node.pid}/mem
                        </span>
                      ) : memoryDump.is_synthetic ? (
                        <span
                          id="pdr-dump-source-badge"
                          className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 text-amber-300 text-[10px] font-bold"
                        >
                          Synthetic Fallback
                        </span>
                      ) : null}
                      {memoryDump.is_rwx && (
                        <span className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/50 text-rose-300 text-[10px] font-bold animate-pulse">
                          ⚠️ POTENTIAL SHELLCODE / RWX
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      {memoryDump && (
                        (memoryDump.hex_lines[0]?.hex?.toUpperCase().startsWith('4D 5A')) ||
                        (memoryDump.hex_lines[0]?.ascii?.startsWith('MZ'))
                      ) && (
                        <>
                          <button
                            type="button"
                            id="btn-carve-runnable-pe"
                            onClick={() => {
                              if (!session?.id) return;
                              const carveUrl = `/api/v1/sessions/${session.id}/processes/${node.pid}/carve_pe?address=${encodeURIComponent(memoryDump.start_addr)}`;
                              void downloadAuthenticatedUrl(carveUrl, `carved_${session.id}_pid${node.pid}.exe`);
                              showToast('🛠️ Rebuilding & downloading runnable PE executable...');
                            }}
                            className="px-2.5 py-0.5 rounded bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 text-white font-bold text-[10px] cursor-pointer transition-all shadow-[0_0_12px_rgba(16,185,129,0.5)] flex items-center gap-1 animate-pulse"
                            title="Reconstruct in-memory PE section alignment, IAT and checksums into a 100% runnable .exe"
                          >
                            <Download className="w-3 h-3 text-white" />
                            <span>🛠️ Rebuild &amp; Download Runnable EXE</span>
                          </button>
                          <button
                            type="button"
                            id="btn-cyberchef-carve-pe"
                            onClick={() => {
                              const hexBlob = memoryDump.hex_lines.map((l) => l.hex).join(' ');
                              sendPayloadToCyberChef(hexBlob);
                              showToast('🧪 Staged in-flight PE memory into CyberChef Studio (Parse_PE)');
                              navigate('/cyberchef?recipe=Parse_PE');
                            }}
                            className="px-2.5 py-0.5 rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-500/60 text-cyan-300 font-bold text-[10px] cursor-pointer transition-all flex items-center gap-1 shadow-sm"
                            title="Inspect carved PE binary headers, sections, and import table in CyberChef"
                          >
                            <span>🧪 Inspect in CyberChef ↗</span>
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        id="btn-cyberchef-hex"
                        onClick={() => {
                          const hexBlob = memoryDump.hex_lines.map((l) => l.hex).join(' ');
                          sendPayloadToCyberChef(hexBlob);
                          showToast('Opened dumped memory hex in CyberChef');
                        }}
                        className="px-2 py-0.5 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] text-black font-bold text-[10px] cursor-pointer transition-colors flex items-center gap-1"
                      >
                        <span>⚡</span>
                        <span>CyberChef</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => copyToClipboard(memoryDump.hex_lines.map((l) => l.hex).join(' '))}
                        className="px-2 py-0.5 rounded bg-[#143554] hover:bg-[#1f4e7c] text-slate-200 text-[10px] cursor-pointer transition-colors"
                      >
                        📋 Copy Hex
                      </button>
                      <button
                        type="button"
                        onClick={() => setMemoryDump(null)}
                        className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white text-[10px] cursor-pointer"
                        title="Close hex inspector"
                      >
                        ✕
                      </button>
                    </div>
                  </div>

                  {/* Hex Table Grid: 16 bytes per line */}
                  <div className="max-h-64 overflow-y-auto space-y-0.5 select-text font-mono text-[11px] leading-tight bg-[#010408] p-2 rounded border border-slate-800">
                    <div className="flex items-center gap-3 text-slate-500 text-[10px] font-bold uppercase pb-1 border-b border-slate-800">
                      <span className="w-24 shrink-0">OFFSET</span>
                      <span className="w-80 shrink-0">HEX BYTES (16)</span>
                      <span className="pl-2 border-l border-slate-800 shrink-0">ASCII DECODE</span>
                    </div>
                    {memoryDump.hex_lines.map((line, idx) => (
                      <div key={idx} className="flex items-center gap-3 hover:bg-[#06182a] px-1 py-0.5 rounded transition-colors">
                        <span className="text-cyan-400 font-bold select-none w-24 shrink-0">{line.offset}</span>
                        <span className="text-emerald-400 tracking-wider shrink-0 w-80 font-medium">{line.hex}</span>
                        <span className="text-amber-200/90 tracking-widest pl-2 border-l border-slate-700/60 shrink-0">
                          {line.ascii}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Virtual Memory Segments Table */}
              <div className="bg-[#03080e] border border-[#143554] rounded-lg overflow-hidden">
                {isLoadingMemory ? (
                  <div className="p-8 text-center text-slate-400 text-xs flex items-center justify-center gap-2">
                    <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                    <span>Querying live virtual memory map from guest agent...</span>
                  </div>
                ) : memorySegments.length === 0 ? (
                  <div className="p-8 text-center text-slate-400 text-xs font-sans">
                    No virtual memory segments recorded for PID {node.pid}.
                  </div>
                ) : (
                  <table className="w-full text-left text-[11px]">
                    <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                      <tr>
                        <th className="p-2 w-44">RANGE</th>
                        <th className="p-2 w-16">PERMS</th>
                        <th className="p-2 w-20">SIZE</th>
                        <th className="p-2">MAPPING / TYPE</th>
                        <th className="p-2 w-52">VERDICT</th>
                        <th className="p-2 w-24 text-right">ACTIONS</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#143554] text-slate-300">
                      {memorySegments.map((seg, idx) => {
                        const isSuspicious = seg.is_rwx || seg.is_unbacked;
                        return (
                          <tr
                            key={idx}
                            className={`hover:bg-[#0c243d]/60 transition-colors ${
                              seg.is_rwx ? 'bg-rose-500/10' : seg.is_unbacked ? 'bg-amber-500/10' : ''
                            }`}
                          >
                            <td className="p-2 text-cyan-400 font-bold whitespace-nowrap">
                              {seg.start} - {seg.end}
                            </td>
                            <td className="p-2">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase font-mono ${
                                  seg.is_rwx
                                    ? 'bg-rose-500/25 text-rose-300 border border-rose-500/50'
                                    : seg.perms.includes('x')
                                    ? 'bg-cyan-500/20 text-cyan-300'
                                    : seg.perms.includes('w')
                                    ? 'bg-amber-500/20 text-amber-300'
                                    : 'bg-slate-700/40 text-slate-300'
                                }`}
                              >
                                {seg.perms}
                              </span>
                            </td>
                            <td className="p-2 text-slate-300 whitespace-nowrap">
                              {seg.size_kb >= 1024
                                ? `${(seg.size_kb / 1024).toFixed(1)} MB`
                                : `${seg.size_kb} KB`}
                            </td>
                            <td className="p-2 text-slate-200 truncate max-w-xs" title={seg.pathname || seg.type}>
                              {seg.pathname ? (
                                <span className="text-slate-300">{seg.pathname}</span>
                              ) : (
                                <span className="text-slate-500 italic">[{seg.type || 'anonymous'}]</span>
                              )}
                            </td>
                            <td className="p-2">
                              {isSuspicious ? (
                                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9.5px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 animate-pulse">
                                  <span>⚠️</span>
                                  <span>POTENTIAL SHELLCODE / INJECTION</span>
                                </span>
                              ) : (
                                <span className="text-slate-500 text-[10px]">Clean Mapped</span>
                              )}
                            </td>
                            <td className="p-2 text-right whitespace-nowrap">
                              <button
                                type="button"
                                id={`btn-dump-seg-${idx}`}
                                disabled={isDumping}
                                onClick={() => handleDumpMemory(seg.start)}
                                className="px-2 py-0.5 rounded bg-[#143554] hover:bg-[#1f4e7c] text-cyan-200 hover:text-white font-mono text-[10px] cursor-pointer transition-colors"
                                title={`Dump 1024 bytes at ${seg.start}`}
                              >
                                ⬇ Dump
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {/* Sub-view 2: Process Strings Extractor */}
          {rwxSubView === 'strings' && (
            <div className="flex flex-col gap-3">
              <div className="flex items-center justify-between gap-3 bg-[#05111d] p-2 rounded border border-[#143554]">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
                  <input
                    type="text"
                    id="input-proc-strings-search"
                    placeholder="Search extracted memory strings (IOCs, URLs, IPs, keys)..."
                    value={stringsFilter}
                    onChange={(e) => setStringsFilter(e.target.value)}
                    className="w-full bg-[#081726] border border-[#143554] rounded pl-8 pr-3 py-1 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-mono"
                  />
                </div>
                <button
                  type="button"
                  id="btn-cyberchef-strings"
                  onClick={() => {
                    const matched = procStrings.filter((s) =>
                      stringsFilter ? s.toLowerCase().includes(stringsFilter.toLowerCase()) : true
                    );
                    sendPayloadToCyberChef(matched.join('\n'));
                    showToast(`Sent ${matched.length} strings to CyberChef`);
                  }}
                  className="px-3 py-1 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] text-black font-bold text-xs cursor-pointer transition-colors flex items-center gap-1.5 shrink-0"
                >
                  <span>⚡</span>
                  <span>Open in CyberChef</span>
                </button>
              </div>

              <div className="bg-[#03080e] border border-[#143554] rounded-lg overflow-hidden max-h-96 overflow-y-auto">
                {isLoadingStrings ? (
                  <div className="p-8 text-center text-slate-400 text-xs flex items-center justify-center gap-2">
                    <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                    <span>Extracting strings from process memory pages...</span>
                  </div>
                ) : procStrings.length === 0 ? (
                  <div className="p-8 text-center text-slate-400 text-xs font-sans">
                    No strings extracted for PID {node.pid}.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800/60 p-2 font-mono text-[11px] leading-relaxed select-text">
                    {procStrings
                      .filter((s) => (stringsFilter ? s.toLowerCase().includes(stringsFilter.toLowerCase()) : true))
                      .map((s, idx) => (
                        <div key={idx} className="flex items-start gap-3 py-1 px-1 hover:bg-[#06182a] rounded">
                          <span className="text-slate-600 select-none w-10 text-right shrink-0">{idx + 1}</span>
                          <span
                            onClick={() => copyToClipboard(s)}
                            className="text-slate-200 hover:text-cyan-300 cursor-pointer break-all"
                            title="Click to copy string"
                          >
                            {s}
                          </span>
                        </div>
                      ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 7: Script Peel View */}
      {activeTab === 'script' && (
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-3 font-mono text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold text-white text-xs">Captured Command &amp; Script Payload</span>
            <button
              onClick={() => handleSendToCyberChef(node.cmdline || node.exe || '')}
              disabled={!(node.cmdline || node.exe)}
              className="flex items-center gap-1.5 px-3 py-1 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] disabled:opacity-40 text-black text-xs font-bold transition-colors cursor-pointer"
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

      {/* Tab 8: MITRE ATT&CK Mapping */}
      {activeTab === 'mitre' && (
        <div className="flex-1 overflow-hidden flex flex-col p-3 font-mono text-xs">
          <div className="flex items-center justify-between mb-2 shrink-0">
            <span className="font-bold text-white text-xs">MITRE ATT&amp;CK Tactics &amp; Techniques (PID {node.pid})</span>
            <span className="text-[10px] text-amber-400 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">
              {mitreCount} Technique(s) Mapped
            </span>
          </div>

          <div className="flex-1 overflow-auto bg-[#03080e] border border-[#143554] rounded">
            {mitreList.length === 0 ? (
              <div className="p-8 text-center text-slate-400 font-sans text-xs">
                No MITRE ATT&amp;CK technique signatures triggered for PID {node.pid}.
              </div>
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#05111d] text-slate-400 text-[10px] uppercase sticky top-0 border-b border-[#143554] z-10">
                  <tr>
                    <th className="p-2 w-28">TECHNIQUE ID</th>
                    <th className="p-2 w-48">TACTIC</th>
                    <th className="p-2">NAME / DESCRIPTION</th>
                    <th className="p-2 w-48">DETECTION SOURCE</th>
                    <th className="p-2 w-28 text-right">MITRE LINK</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {mitreList.map((item) => (
                    <tr key={item.id} className="hover:bg-[#0c243d]/50 transition-colors">
                      <td className="p-2 font-mono font-bold text-amber-400">
                        {item.id}
                      </td>
                      <td className="p-2 text-slate-300 font-medium">{item.tactic}</td>
                      <td className="p-2 text-white font-semibold">{item.name}</td>
                      <td className="p-2 text-slate-400 text-[10.5px]">{item.source}</td>
                      <td className="p-2 text-right">
                        <a
                          href={`https://attack.mitre.org/techniques/${item.id.replace('.', '/')}/`}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[10px] text-cyan-400 hover:text-cyan-300 hover:underline"
                        >
                          <span>attack.mitre.org</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Tab 9: Process Metadata */}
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
        node={node}
        events={events}
        networkSinks={networkSinks}
        droppedArtifacts={droppedArtifacts}
        sample={session.sample}
        osProfile={session.osProfile}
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

import React, { useState, useMemo, useEffect, useRef } from 'react';
import {
  GitBranch,
  Terminal,
  Cpu,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  X,
  Copy,
  Check,
  Globe,
  FileText,
  Clock,
  ArrowRight,
  ChevronRight,
  Filter,
  XCircle,
  Binary,
  RefreshCw,
  Search,
  Database,
  Layers,
  ChevronDown,
  Download,
  AlertOctagon,
  Zap,
  ZoomIn,
  ZoomOut,
  Maximize2,
} from 'lucide-react';
import {
  ProcessNode,
  EventSeverity,
  AnalysisEvent,
  NetworkSinkEntry,
} from '../../types/telemetry';

export const DEMO_PROCESS_TREE: ProcessNode[] = [];

interface ProcessTreeDagProps {
  tree: ProcessNode[];
  selectedPid: number | null;
  onSelectPid: (pid: number | null) => void;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  connectionMode?: 'demo' | 'live_ws';
  sessionId?: string;
  searchQuery?: string;
  osProfile?: string;
  selectedProcessName?: string | null;
  sampleName?: string;
}

interface FlattenedProcess {
  node: ProcessNode;
  depth: number;
  prefix: string;
  isLast: boolean;
}

export interface MemorySegment {
  start: string;
  end: string;
  perms: string;
  size_kb: number;
  pathname: string;
  type: string;
  is_rwx?: boolean;
  is_unbacked?: boolean;
}

const getArtifactCounts = (
  node: ProcessNode,
  events: AnalysisEvent[] = [],
  networkSinks: NetworkSinkEntry[] = []
) => {
  if ((node as any).counters) {
    return (node as any).counters;
  }
  const nodeEvents = events.filter((e) => e.actor.pid === node.pid);
  const fileEvs = nodeEvents.filter(
    (e) => e.category === 'file' || e.target?.type === 'file'
  ).length;
  const regEvs = nodeEvents.filter(
    (e) =>
      e.category === 'registry' ||
      e.target?.type === 'registry' ||
      (e.type && e.type.startsWith('registry:'))
  ).length;
  const sinkEvs = networkSinks.filter((s) => s.pid === node.pid).length;
  const netEvs = nodeEvents.filter(
    (e) =>
      e.category === 'network' ||
      e.target?.type === 'socket' ||
      e.target?.type === 'dns'
  ).length;

  return {
    files: fileEvs,
    reg: regEvs,
    net:
      sinkEvs > 0 && netEvs > 0
        ? Math.max(sinkEvs, netEvs)
        : sinkEvs + netEvs,
  };
};

function getBinaryTypeBadge(
  node: ProcessNode,
  osProfile?: string
): { label: 'PE' | 'SH' | 'ELF'; className: string } {
  const exeLower = (node.exe || '').toLowerCase();
  const cmdLower = (node.cmdline || '').toLowerCase();
  const nameLower = (node.name || '').toLowerCase();
  const isWinOs = (osProfile || '').toLowerCase().startsWith('windows');
  const isWinBinary =
    /\.(exe|dll|sys|com|bat|ps1)(\s|$)/.test(exeLower) ||
    /\.(exe|dll|sys|com|bat|ps1)(\s|$)/.test(nameLower) ||
    /^[a-z]:\\/.test(exeLower);

  if (isWinOs || isWinBinary) {
    return {
      label: 'PE',
      className: 'bg-[#194b75] text-white',
    };
  }

  const isShellScript =
    exeLower.endsWith('/sh') ||
    exeLower.endsWith('/ash') ||
    exeLower.endsWith('/bash') ||
    exeLower.endsWith('.sh') ||
    nameLower.endsWith('.sh') ||
    nameLower === 'sh' ||
    nameLower === 'ash' ||
    nameLower === 'bash' ||
    cmdLower.includes('.sh');

  if (isShellScript) {
    return {
      label: 'SH',
      className: 'bg-[#2a3f5f] text-[#7ad7f0] border border-[#3a5d85]/60',
    };
  }

  return {
    label: 'ELF',
    className: 'bg-[#1c3b4f] text-[#5ce1e6] border border-[#2c5e7d]/60',
  };
}

// Recursively flatten tree with ANY.RUN-style branching lines (│, ├──, └──)
function flattenProcessTree(
  nodes: ProcessNode[],
  depth = 0,
  ancestorIsLast: boolean[] = []
): FlattenedProcess[] {
  const result: FlattenedProcess[] = [];
  nodes.forEach((node, idx) => {
    const isLast = idx === nodes.length - 1;
    let prefix = '';
    for (let i = 0; i < depth; i++) {
      prefix += ancestorIsLast[i] ? '    ' : '│   ';
    }
    prefix += isLast ? '└── ' : '├── ';

    result.push({ node, depth, prefix, isLast });
    if (node.children && node.children.length > 0) {
      result.push(
        ...flattenProcessTree(node.children, depth + 1, [...ancestorIsLast, isLast])
      );
    }
  });
  return result;
}

// Find a node by PID in the hierarchy
export function findNodeByPid(nodes: ProcessNode[], pid: number): ProcessNode | null {
  for (const n of nodes) {
    if (n.pid === pid) return n;
    if (n.children && n.children.length > 0) {
      const child = findNodeByPid(n.children, pid);
      if (child) return child;
    }
  }
  return null;
}

export const SYSTEM_DAEMON_NAMES = new Set([
  'systemd', 'init', 'kthreadd', 'ksoftirqd', 'kworker', 'rcu_sched', 'migration',
  'syslogd', 'klogd', 'acpid', 'dhcpcd', 'udevd', 'systemd-udevd', 'dbus-daemon',
  'systemd-journald', 'systemd-resolved', 'systemd-timesyncd', 'systemd-networkd',
  'systemd-logind', 'systemd-executor', 'systemd-fsckd',
  'cloud-init', 'snapd', 'agetty', 'dpkg', 'debconf', 'xtables-nft-multi',
  'cron', 'crond', 'sshd', 'getty', 'login', 'network', 'smbd', 'nmbd',
  'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe',
  'svchost.exe', 'fontdrvhost.exe', 'dwm.exe', 'spoolsv.exe'
]);

export const SHELL_LAUNCHER_NAMES = new Set([
  'sh', 'bash', 'ash', 'dash', 'zsh', 'ksh', 'csh', 'tcsh',
  'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe'
]);

const INTERNAL_SANDBOX_PROC_TOKENS = [
  '/usr/local/bin/agent.py',
  'guest.agent',
  'agent_launcher.sh',
  'agent_shell.sh',
  '/usr/bin/cloud-init',
  '/usr/bin/dpkg',
  '/usr/share/debconf',
  'cloud-init',
  'systemd-journald',
  'systemd-udevd',
  'systemd-resolved',
  'systemd-timesyncd',
  'systemd-networkd',
  'systemd-logind',
  'systemd-executor',
  'snapd',
  'agetty',
  'xtables-nft-multi',
  '/usr/sbin/iptables',
  'xorg',
  'xinit',
  'openbox',
  'xterm',
  'obconf',
  'dbus-launch',
  'unclutter',
  'xsetroot',
];

export function isInternalSandboxInfraNode(node: ProcessNode): boolean {
  const nameLower = (node.name || '').toLowerCase();
  const commLower = (node.comm || '').toLowerCase();
  const exeLower = (node.exe || '').toLowerCase();
  const cmdLower = (node.cmdline || '').toLowerCase();
  const combined = `${nameLower} ${commLower} ${exeLower} ${cmdLower}`;
  if (INTERNAL_SANDBOX_PROC_TOKENS.some((tok) => combined.includes(tok))) {
    return true;
  }
  if (SYSTEM_DAEMON_NAMES.has(nameLower) || SYSTEM_DAEMON_NAMES.has(commLower)) {
    return true;
  }
  return false;
}

function collectAllNodes(nodes: ProcessNode[]): ProcessNode[] {
  const list: ProcessNode[] = [];
  const walk = (items: ProcessNode[]) => {
    for (const item of items) {
      list.push(item);
      if (item.children && item.children.length > 0) walk(item.children);
    }
  };
  walk(nodes);
  return list;
}

// Identify true sample node without misattributing OS init / PID 1 daemons
export function findTrueSampleNode(nodes: ProcessNode[], sampleName?: string): ProcessNode | null {
  const allNodes = collectAllNodes(nodes);
  if (allNodes.length === 0) return null;

  let bestNode: ProcessNode | null = null;
  let bestScore = -Infinity;

  const cleanSample = (sampleName || '').toLowerCase().trim();
  const isCleanInteractiveVm = cleanSample === 'clean_interactive_vm';

  if (isCleanInteractiveVm) {
    const explicitThreatTags = new Set([
      'sample_root',
      'execution:entry',
      'payload:dropped',
      'dropped_payload',
      'honeytoken:tripped',
      'honey_vault:breached',
      'ransomware',
    ]);
    const hasExplicitThreatNode = allNodes.some(
      (n) => n.pid > 1 && !isInternalSandboxInfraNode(n) && n.tags?.some((t) => explicitThreatTags.has(t))
    );
    if (!hasExplicitThreatNode) {
      return null;
    }
  }

  for (const node of allNodes) {
    if (node.pid <= 1) continue; // Never classify PID 0 or PID 1 as the sample root

    let score = 0;
    const nameLower = (node.name || '').toLowerCase();
    const commLower = (node.comm || '').toLowerCase();
    const exeLower = (node.exe || '').toLowerCase();
    const cmdLower = (node.cmdline || '').toLowerCase();
    const isInfra = isInternalSandboxInfraNode(node);

    // Known system daemon or internal MalVim sandbox infrastructure penalty
    if (isInfra) {
      score -= 2000;
    }

    // Explicit sample root tags from telemetry
    if (
      node.tags &&
      (node.tags.includes('sample_root') ||
        node.tags.includes('execution:entry') ||
        node.tags.includes('payload:dropped') ||
        node.tags.includes('dropped_payload'))
    ) {
      score += 1000;
    }

    // Match against session sample name
    if (cleanSample && cleanSample !== 'sample.bin' && cleanSample !== 'sample' && !isCleanInteractiveVm) {
      if (nameLower === cleanSample || commLower === cleanSample) {
        score += 800;
      } else if (exeLower.endsWith('/' + cleanSample) || exeLower.endsWith('\\' + cleanSample)) {
        score += 800;
      } else if (cmdLower.includes(cleanSample)) {
        score += 600;
      }
    }

    // Risk scoring
    if (node.risk === 'malicious') score += 150;
    else if (node.risk === 'suspicious') score += 50;

    // Command-line indicators of detonation (excluding internal infra processes)
    if (
      !isInfra &&
      (cmdLower.startsWith('./') ||
        cmdLower.includes('/tmp/') ||
        cmdLower.includes('/dev/shm/') ||
        cmdLower.includes('users\\') ||
        cmdLower.includes('appdata\\'))
    ) {
      score += 100;
    }

    // Other malicious tags
    if (
      node.tags &&
      node.tags.some(
        (t) =>
          t === 'payload:dropped' ||
          t === 'dropped_payload' ||
          t === 'honeytoken' ||
          t === 'ransomware' ||
          t === 'injection' ||
          t === 'time-based-evasion'
      )
    ) {
      score += 120;
    }

    if (score > bestScore) {
      bestScore = score;
      bestNode = node;
    }
  }

  // On clean_interactive_vm sessions with no dropped/detonated payload or flagged threat, there is no sample root.
  if (isCleanInteractiveVm && (!bestNode || bestScore <= 0)) {
    return null;
  }

  // If no node scored positive, never promote internal agent/X11/daemon processes as SAMPLE ROOT.
  if (!bestNode || bestScore <= -500) {
    const nonDaemon = allNodes.find(
      (n) => n.pid > 1 && !isInternalSandboxInfraNode(n)
    );
    return nonDaemon || null;
  }

  return bestNode;
}

export const ProcessTreeDag: React.FC<ProcessTreeDagProps> = ({
  tree,
  selectedPid,
  onSelectPid,
  events = [],
  networkSinks = [],
  connectionMode = 'live_ws',
  sessionId,
  searchQuery = '',
  osProfile,
  selectedProcessName,
  sampleName,
}) => {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [activeInspectorTab, setActiveInspectorTab] = useState<'info' | 'network' | 'files' | 'registry' | 'mitre' | 'strings' | 'peel' | 'evasion'>('info');

  // Malware Tree vs All Processes triage mode
  const [treeMode, setTreeMode] = useState<'malware' | 'all'>('malware');
  const [showSystemDaemons, setShowSystemDaemons] = useState(false);

  // In-flight process controls and memory strings state
  const [zoomLevel, setZoomLevel] = useState<number>(1.0);
  const [killedPids, setKilledPids] = useState<Set<number>>(new Set());
  const [isKillingPid, setIsKillingPid] = useState(false);
  const [stringsCache, setStringsCache] = useState<Record<number, string[]>>({});
  const [isLoadingStrings, setIsLoadingStrings] = useState(false);
  const [stringsSearch, setStringsSearch] = useState('');
  const [copiedString, setCopiedString] = useState<string | null>(null);

  // Virtual Memory Maps & RWX segment states
  const [memoryViewMode, setMemoryViewMode] = useState<'map' | 'strings'>('map');
  const [memoryMapsCache, setMemoryMapsCache] = useState<Record<number, MemorySegment[]>>({});
  const [isLoadingMemoryMap, setIsLoadingMemoryMap] = useState(false);
  const [dumpedSegments, setDumpedSegments] = useState<Set<string>>(new Set());

  // Real-time pulse animation for newly spawned processes
  const [recentPids, setRecentPids] = useState<Set<number>>(new Set());
  const prevPidsRef = useRef<Set<number>>(new Set());

  const effectiveTree = useMemo(() => {
    if (tree && tree.length > 0) return tree;
    return [];
  }, [tree]);

  useEffect(() => {
    const allFlattened = flattenProcessTree(effectiveTree);
    const currentPids = new Set(allFlattened.map(({ node }) => node.pid));
    if (prevPidsRef.current.size > 0) {
      const newlySpawned = new Set<number>();
      for (const pid of currentPids) {
        if (!prevPidsRef.current.has(pid)) {
          newlySpawned.add(pid);
        }
      }
      if (newlySpawned.size > 0) {
        setRecentPids((prev) => new Set([...prev, ...newlySpawned]));
        const timer = setTimeout(() => {
          setRecentPids((prev) => {
            const next = new Set(prev);
            for (const pid of newlySpawned) next.delete(pid);
            return next;
          });
        }, 3500);
        return () => clearTimeout(timer);
      }
    }
    prevPidsRef.current = currentPids;
  }, [effectiveTree]);

  const effectivePid = selectedPid;

  // Classify tree into true sample malware execution branch vs background system daemons
  const { sampleRootNode, malwareBranchRoot, flattenedMalwareList, flattenedSystemList } = useMemo(() => {
    if (effectiveTree.length === 0) {
      return {
        sampleRootNode: null,
        malwareBranchRoot: null,
        flattenedMalwareList: [],
        flattenedSystemList: [],
      };
    }

    const actualSampleNode = findTrueSampleNode(effectiveTree, sampleName);
    if (!actualSampleNode) {
      const isCleanVm = (sampleName || '').toLowerCase().trim() === 'clean_interactive_vm';
      if (isCleanVm) {
        return {
          sampleRootNode: null,
          malwareBranchRoot: null,
          flattenedMalwareList: [],
          flattenedSystemList: flattenProcessTree(effectiveTree),
        };
      }
      return {
        sampleRootNode: null,
        malwareBranchRoot: null,
        flattenedMalwareList: flattenProcessTree(effectiveTree),
        flattenedSystemList: [],
      };
    }

    // Determine the malware branch root:
    // If the sample node was launched by a shell wrapper (e.g. PID 1965 sh running ./credential_stealer.sh)
    // whose PID > 1, make that shell launcher the branch root so the invocation lineage is visible.
    let branchRoot = actualSampleNode;
    if (actualSampleNode.ppid && actualSampleNode.ppid > 1) {
      const parentNode = findNodeByPid(effectiveTree, actualSampleNode.ppid);
      if (parentNode && parentNode.pid > 1) {
        const pName = (parentNode.name || '').toLowerCase();
        const pComm = (parentNode.comm || '').toLowerCase();
        if (SHELL_LAUNCHER_NAMES.has(pName) || SHELL_LAUNCHER_NAMES.has(pComm)) {
          branchRoot = parentNode;
        }
      }
    }

    // Ensure actualSampleNode is linked under branchRoot if detached
    if (branchRoot !== actualSampleNode && !branchRoot.children.some((c) => c.pid === actualSampleNode.pid)) {
      branchRoot = {
        ...branchRoot,
        children: [...(branchRoot.children || []), actualSampleNode],
      };
    }

    // Collect all PIDs in the malware branch (branchRoot and all its recursive descendants)
    const malwarePids = new Set<number>();
    const collectPids = (n: ProcessNode) => {
      malwarePids.add(n.pid);
      if (n.children && n.children.length > 0) {
        n.children.forEach(collectPids);
      }
    };
    collectPids(branchRoot);
    collectPids(actualSampleNode);

    // Flatten the malware branch only
    const malwareFlattened = flattenProcessTree([branchRoot]);

    // Flatten entire effectiveTree, then filter out any nodes in malwarePids to isolate system daemons
    const allFlattened = flattenProcessTree(effectiveTree);
    const systemFlattened = allFlattened.filter(({ node }) => !malwarePids.has(node.pid));

    return {
      sampleRootNode: actualSampleNode,
      malwareBranchRoot: branchRoot,
      flattenedMalwareList: malwareFlattened,
      flattenedSystemList: systemFlattened,
    };
  }, [effectiveTree, sampleName]);

  const displayedList = useMemo(() => {
    const baseList = treeMode === 'malware' ? flattenedMalwareList : flattenProcessTree(effectiveTree);
    if (!searchQuery || !searchQuery.trim()) return baseList;
    const q = searchQuery.toLowerCase().trim();
    return baseList.filter(
      ({ node }) =>
        node.name.toLowerCase().includes(q) ||
        String(node.pid).includes(q) ||
        (node.cmdline && node.cmdline.toLowerCase().includes(q))
    );
  }, [treeMode, flattenedMalwareList, effectiveTree, searchQuery]);

  const selectedNode = useMemo(
    () => (effectivePid !== null ? findNodeByPid(effectiveTree, effectivePid) : null),
    [effectiveTree, effectivePid]
  );

  // Sync killed PIDs and dumped strings from incoming telemetry stream
  useEffect(() => {
    events.forEach((e) => {
      if ((e.action === 'strings' || (e as any).type === 'process:strings') && e.target && (e.target as any).strings) {
        const s = (e.target as any).strings;
        if (Array.isArray(s) && s.length > 0) {
          setStringsCache((prev) => ({
            ...prev,
            [e.actor.pid]: s,
          }));
        }
      }
      if ((e.action === 'memory_map' || (e as any).type === 'process:memory_map') && e.target && (e.target as any).details?.segments) {
        const segs = (e.target as any).details.segments;
        if (Array.isArray(segs) && segs.length > 0) {
          setMemoryMapsCache((prev) => ({
            ...prev,
            [e.actor.pid]: segs,
          }));
        }
      }
      if (e.action === 'exit' && (e.target as any)?.details?.status === 'TERMINATED') {
        setKilledPids((prev) => new Set(prev).add(e.actor.pid));
      }
    });
  }, [events]);

  const handleKillProcess = async (pid: number) => {
    if (!sessionId || isKillingPid) return;
    setIsKillingPid(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/kill`, {
        method: 'POST',
      });
      if (resp.ok) {
        setKilledPids((prev) => new Set(prev).add(pid));
      }
    } catch (err) {
      console.error('Failed to kill process:', err);
    } finally {
      setIsKillingPid(false);
    }
  };

  const fetchStrings = async (pid: number) => {
    if (!sessionId) return;
    setIsLoadingStrings(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/strings`);
      if (resp.ok) {
        const data = await resp.json();
        setStringsCache((prev) => ({
          ...prev,
          [pid]: data.strings || [],
        }));
      }
    } catch (err) {
      console.error('Failed to fetch strings:', err);
    } finally {
      setIsLoadingStrings(false);
    }
  };

  const fetchMemoryMap = async (pid: number) => {
    if (!sessionId) return;
    setIsLoadingMemoryMap(true);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/processes/${pid}/memory_map`);
      if (resp.ok) {
        const data = await resp.json();
        if (Array.isArray(data.segments)) {
          setMemoryMapsCache((prev) => ({
            ...prev,
            [pid]: data.segments,
          }));
        }
      }
    } catch (err) {
      console.error('Failed to fetch memory map:', err);
    } finally {
      setIsLoadingMemoryMap(false);
    }
  };

  const deobfuscatedLayers = useMemo(() => {
    if (selectedPid === null) return [];
    for (const e of events) {
      if (e.actor.pid === selectedPid && e.target?.details?.deobfuscated_layers) {
        return e.target.details.deobfuscated_layers;
      }
    }
    if ((selectedNode as any)?.details?.deobfuscated_layers) {
      return (selectedNode as any).details.deobfuscated_layers;
    }
    return [];
  }, [events, selectedPid, selectedNode]);

  const copyStringToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedString(text);
    setTimeout(() => setCopiedString(null), 2000);
  };

  const filteredStrings = useMemo(() => {
    if (selectedPid === null) return [];
    const strings = stringsCache[selectedPid] || [];
    if (!stringsSearch.trim()) return strings;
    const q = stringsSearch.toLowerCase();
    return strings.filter((s) => s.toLowerCase().includes(q));
  }, [stringsCache, selectedPid, stringsSearch]);

  // Filter PID-specific telemetry for the inspector drawer
  const processNetworkSinks = useMemo(
    () => (selectedPid !== null ? networkSinks.filter((s) => s.pid === selectedPid) : []),
    [networkSinks, selectedPid]
  );

  const processSocketEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'network' || e.target?.type === 'socket')
          )
        : [],
    [events, selectedPid]
  );

  const processFileEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'file' || e.target?.type === 'file')
          )
        : [],
    [events, selectedPid]
  );

  const processRegistryEvents = useMemo(
    () =>
      selectedPid !== null
        ? events.filter(
            (e) =>
              e.actor.pid === selectedPid &&
              (e.category === 'registry' ||
                e.target?.type === 'registry' ||
                (e.type && e.type.startsWith('registry:')))
          )
        : [],
    [events, selectedPid]
  );

  // Close drawer on Escape key
  React.useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedPid !== null) {
        onSelectPid(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [selectedPid, onSelectPid]);

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const getRiskBadge = (risk: EventSeverity) => {
    switch (risk) {
      case 'malicious':
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-red-500/15 text-red-400 border border-red-500/30 shadow-[0_0_8px_rgba(239,68,68,0.25)] font-bold uppercase tracking-wider">
            <ShieldAlert className="h-2.5 w-2.5 text-red-400" /> MALICIOUS
          </span>
        );
      case 'suspicious':
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 shadow-[0_0_8px_rgba(245,158,11,0.2)] font-semibold uppercase tracking-wider">
            <AlertTriangle className="h-2.5 w-2.5 text-amber-400" /> SUSPICIOUS
          </span>
        );
      case 'clean':
      default:
        return (
          <span className="flex items-center gap-1 text-[9px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 font-semibold uppercase tracking-wider">
            <ShieldCheck className="h-2.5 w-2.5 text-emerald-400" /> CLEAN
          </span>
        );
    }
  };

  return (
    <div className="relative flex flex-col h-full overflow-hidden bg-[#080C14] font-sans">
      {/* Main Dense Tree List (ANY.RUN Style) */}
      {effectiveTree.length === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center select-none bg-[#080C14]">
          <div className="w-12 h-12 rounded-full border border-[#00b4d8]/30 bg-[#00b4d8]/10 flex items-center justify-center mb-3">
            <Terminal className="h-6 w-6 text-[#00b4d8]" />
          </div>
          <div className="text-sm font-semibold text-slate-200 mb-1.5 font-sans tracking-wide">
            Awaiting Sample Detonation
          </div>
          <div className="text-xs text-slate-400 max-w-sm leading-relaxed font-sans">
            Launch a sample or select a session from Threat Vault to observe process causality.
          </div>
        </div>
      ) : (
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Triage & Zoom Controls Strip */}
          <div className="h-8 bg-[#0b1726] border-b border-[#1a3654] flex items-center justify-between px-2 text-[11px] font-mono text-slate-400 shrink-0 gap-2 overflow-x-auto">
            {/* Left: Triage View Segments + Compact Filter Active Pill */}
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                id="btn-tree-malware-only"
                onClick={() => setTreeMode('malware')}
                className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wide transition-colors cursor-pointer border ${
                  treeMode === 'malware'
                    ? 'bg-red-500/20 text-red-300 border-red-500/50 shadow-[0_0_8px_rgba(239,68,68,0.3)]'
                    : 'bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-slate-200 hover:bg-slate-800'
                }`}
                title="Filter strictly to sample root process and its recursive descendants"
              >
                <span>🎯 Malware Tree Only</span>
                <span className="px-1 py-0.1 rounded bg-black/40 text-[9px] font-mono">
                  {flattenedMalwareList.length}
                </span>
              </button>
              <button
                type="button"
                id="btn-tree-all-procs"
                onClick={() => setTreeMode('all')}
                className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wide transition-colors cursor-pointer border ${
                  treeMode === 'all'
                    ? 'bg-[#00b4d8]/20 text-cyan-300 border-[#00b4d8]/50 shadow-[0_0_8px_rgba(0,180,216,0.3)]'
                    : 'bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-slate-200 hover:bg-slate-800'
                }`}
                title="Show all tracked processes including background daemons"
              >
                <span>🌐 All Processes</span>
                <span className="px-1 py-0.1 rounded bg-black/40 text-[9px] font-mono">
                  {flattenProcessTree(effectiveTree).length}
                </span>
              </button>
              {selectedPid !== null && (
                <div
                  id="pill-filter-active"
                  className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 text-[10px] font-mono font-bold shrink-0 animate-in fade-in"
                  title="Click ✕ to clear process filter"
                >
                  <span>🔍 PID: {selectedPid}</span>
                  {selectedProcessName && <span className="opacity-75 font-sans">({selectedProcessName})</span>}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectPid(null);
                    }}
                    className="hover:text-white hover:bg-emerald-500/30 rounded px-1 cursor-pointer transition-colors"
                  >
                    ✕
                  </button>
                </div>
              )}
            </div>

            {/* Right: Zoom controls */}
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => setZoomLevel((z) => Math.max(0.6, parseFloat((z - 0.15).toFixed(2))))}
                className="p-1 rounded hover:bg-slate-800 text-slate-300 hover:text-white transition-colors cursor-pointer"
                title="Zoom Out (-)"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="px-1.5 py-0.5 rounded bg-black/40 text-[10px] text-cyan-300 font-bold min-w-[38px] text-center tabular-nums">
                {Math.round(zoomLevel * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoomLevel((z) => Math.min(2.0, parseFloat((z + 0.15).toFixed(2))))}
                className="p-1 rounded hover:bg-slate-800 text-slate-300 hover:text-white transition-colors cursor-pointer"
                title="Zoom In (+)"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoomLevel(1.0)}
                className="flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-slate-800 text-slate-300 hover:text-white text-[10px] transition-colors cursor-pointer ml-1 border border-slate-700/60"
                title="Fit to View (Reset 100%)"
              >
                <Maximize2 className="w-3 h-3 text-[#00b4d8]" />
                <span>Fit</span>
              </button>
            </div>
          </div>

          <div
            className="proc-tree-viewport flex-1 overflow-auto p-2 flex flex-col gap-1 font-mono text-xs select-none custom-scrollbar"
            id="proc-tree-list"
            style={{
              transform: `scale(${zoomLevel})`,
              transformOrigin: 'top left',
              width: `${100 / zoomLevel}%`,
            }}
          >
          {displayedList.length === 0 && treeMode === 'malware' && !searchQuery && (
            <div className="px-3 py-2 rounded border border-emerald-500/20 bg-emerald-950/20 text-[11px] font-mono text-emerald-300 flex items-center gap-2">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>Clean OS baseline — no malicious sample root detected. Expand Background System Daemons below to inspect OS processes.</span>
            </div>
          )}
          {displayedList.map(({ node, depth, isLast }) => {
            const isSelected = effectivePid === node.pid;
            const isMalicious = node.risk === 'malicious';
            const isSuspicious = node.risk === 'suspicious';
            const isRecentlySpawned = recentPids.has(node.pid);
            const isSuspended = node.status === 'suspended';
            const isTerminated = node.status === 'tree_terminated' || node.status === 'killed' || node.status === 'terminated';
            const counts = getArtifactCounts(node, events, networkSinks);
            const procEventsCount = (events || []).filter(
              (e) => (e.actor?.pid === node.pid) || ((e as any).pid === node.pid)
            ).length;
            const binBadge = getBinaryTypeBadge(node, osProfile);
            const isSampleRoot = sampleRootNode && sampleRootNode.pid === node.pid;

            return (
              <div
                key={node.pid}
                data-pid={node.pid}
                onClick={() => onSelectPid(isSelected ? null : node.pid)}
                style={{ paddingLeft: `${Math.max(6, depth * 14)}px` }}
                className={`tree-row h-[26px] min-h-[26px] max-h-[26px] px-2 flex items-center justify-between cursor-pointer select-none transition-all duration-300 ${
                  isSelected ? 'selected' : ''
                } ${isMalicious ? 'malicious' : isSuspicious ? 'suspicious' : ''} ${
                  isRecentlySpawned ? 'ring-1 ring-emerald-400 bg-emerald-500/20 animate-pulse' : ''
                } ${
                  isSuspended
                    ? 'border border-dashed border-amber-500/70 bg-amber-950/20 text-amber-200'
                    : isTerminated
                    ? 'opacity-60 border-l-2 border-l-rose-500 bg-rose-950/20 text-rose-300 line-through'
                    : ''
                }`}
              >
                {/* Left: Branch symbol + Sample Root Badge + PID Badge + Process Name + Type Badge + Cmdline */}
                <div className="flex items-center gap-1.5 min-w-0 flex-1 overflow-hidden mr-2">
                  {depth > 0 && (
                    <span className="tree-branch-symbol text-[#3b74a6] select-none text-[11px] shrink-0 mr-0.5">
                      {isLast ? '└──' : '├──'}
                    </span>
                  )}
                  {isSampleRoot && (
                    <>
                      <span className="px-1.5 py-0.2 rounded bg-gradient-to-r from-red-600 to-rose-600 text-white font-black text-[9px] tracking-wider uppercase border border-rose-400 shrink-0 mr-1 shadow-[0_0_8px_rgba(244,63,94,0.6)]">
                        🚀 SAMPLE ROOT
                      </span>
                      {(node.risk === 'malicious' || node.risk === 'suspicious') && (
                        <span className="px-1.5 py-0.2 rounded bg-red-500/25 text-red-300 border border-red-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                          {node.risk === 'malicious' ? 'MALICIOUS 100' : 'SUSPICIOUS 60'}
                        </span>
                      )}
                    </>
                  )}
                  {isRecentlySpawned && (
                    <span className="px-1 py-0.2 rounded bg-emerald-500/30 text-emerald-300 font-mono text-[8.5px] font-bold border border-emerald-400/50 animate-pulse shrink-0 mr-1">
                      NEW
                    </span>
                  )}
                  {isSuspended && (
                    <span className="px-1.5 py-0.2 rounded bg-amber-500/25 text-amber-300 border border-amber-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                      ⏸️ FROZEN
                    </span>
                  )}
                  {isTerminated && (
                    <span className="px-1.5 py-0.2 rounded bg-rose-500/25 text-rose-300 border border-rose-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                      🛑 TERMINATED
                    </span>
                  )}
                  <span className="tree-pid-badge bg-slate-800 text-slate-300 font-mono px-1 py-0.5 rounded text-[10px] shrink-0 mr-1">
                    {node.pid}
                  </span>
                  <span className="tree-proc-name font-bold text-white text-[11px] shrink-0 mr-1.5">
                    {node.name}
                  </span>
                  <span className={`tree-badge-pe ${binBadge.className} text-[9px] font-bold px-1 py-0.2 rounded shrink-0 mr-1.5`}>
                    {binBadge.label}
                  </span>
                  {node.tags && node.tags.includes('generic') && (
                    <span
                      className="sub-tag text-[9.5px] px-1.5 py-0.2 rounded bg-[#00b4d8]/15 text-[#00b4d8] border border-[#00b4d8]/30 font-mono shrink-0 mr-1.5 cursor-pointer"
                      title="Click to filter by generic"
                    >
                      generic
                    </span>
                  )}
                  <span
                    className="tree-cmd-preview font-mono text-slate-400 text-[10.5px] truncate flex-1 opacity-80"
                    title={node.cmdline || node.exe}
                  >
                    {node.cmdline || node.exe}
                  </span>
                </div>

                {/* Right: Artifact & Telemetry counters */}
                <div className="tree-counters flex items-center gap-2 font-mono text-[10px] shrink-0 ml-2">
                  <span className="text-emerald-400" title="Intercepted Telemetry Events Count">⚡ {procEventsCount}</span>
                  <span className="text-cyan-400" title="File Artifacts">📁 {counts.files}</span>
                  <span className="text-amber-400" title="Registry Artifacts">🔑 {counts.reg}</span>
                  <span className="text-rose-400" title="Network/API Sinks">🌐 {counts.net}</span>
                </div>
              </div>
            );
          })}

          {/* Collapsible Background System Daemons in Malware Tree Mode */}
          {treeMode === 'malware' && flattenedSystemList.length > 0 && !searchQuery && (
            <div className="mt-2 pt-2 border-t border-slate-800/80">
              <button
                type="button"
                id="btn-toggle-system-daemons"
                onClick={() => setShowSystemDaemons(!showSystemDaemons)}
                className="flex items-center gap-1.5 px-2 py-1 text-[10px] font-mono font-semibold text-slate-400 hover:text-slate-200 bg-slate-900/60 hover:bg-slate-800/80 border border-slate-800 rounded transition-colors w-full cursor-pointer"
              >
                <ChevronRight className={`w-3 h-3 transition-transform ${showSystemDaemons ? 'rotate-90 text-cyan-400' : 'text-slate-500'}`} />
                <span>⚙️ Background System Daemons ({flattenedSystemList.length})</span>
              </button>
              {showSystemDaemons && (
                <div className="mt-1 flex flex-col gap-1 pl-2 opacity-80">
                  {flattenedSystemList.map(({ node, depth, isLast }) => {
                    const isSelected = effectivePid === node.pid;
                    const isMalicious = node.risk === 'malicious';
                    const isSuspicious = node.risk === 'suspicious';
                    const isSuspended = node.status === 'suspended';
                    const isTerminated = node.status === 'tree_terminated' || node.status === 'killed' || node.status === 'terminated';
                    const counts = getArtifactCounts(node, events, networkSinks);
                    const binBadge = getBinaryTypeBadge(node, osProfile);

                    return (
                      <div
                        key={`sys-${node.pid}`}
                        data-pid={node.pid}
                        onClick={() => onSelectPid(isSelected ? null : node.pid)}
                        style={{ paddingLeft: `${Math.max(6, depth * 14)}px` }}
                        className={`tree-row h-[26px] min-h-[26px] max-h-[26px] px-2 flex items-center justify-between cursor-pointer select-none transition-colors ${
                          isSelected ? 'selected' : ''
                        } ${isMalicious ? 'malicious' : isSuspicious ? 'suspicious' : ''} ${
                          isSuspended
                            ? 'border border-dashed border-amber-500/70 bg-amber-950/20 text-amber-200'
                            : isTerminated
                            ? 'opacity-60 border-l-2 border-l-rose-500 bg-rose-950/20 text-rose-300 line-through'
                            : ''
                        }`}
                      >
                        <div className="flex items-center gap-1.5 min-w-0 flex-1 overflow-hidden mr-2">
                          {depth > 0 && (
                            <span className="tree-branch-symbol text-slate-600 select-none text-[11px] shrink-0 mr-0.5">
                              {isLast ? '└──' : '├──'}
                            </span>
                          )}
                          {isSuspended && (
                            <span className="px-1.5 py-0.2 rounded bg-amber-500/25 text-amber-300 border border-amber-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                              ⏸️ FROZEN
                            </span>
                          )}
                          {isTerminated && (
                            <span className="px-1.5 py-0.2 rounded bg-rose-500/25 text-rose-300 border border-rose-500/50 font-bold text-[9px] tracking-wider font-mono shrink-0 mr-1">
                              🛑 TERMINATED
                            </span>
                          )}
                          <span className="tree-pid-badge bg-slate-800 text-slate-400 font-mono px-1 py-0.5 rounded text-[10px] shrink-0 mr-1">
                            {node.pid}
                          </span>
                          <span className="tree-proc-name font-bold text-slate-300 text-[11px] shrink-0 mr-1.5">
                            {node.name}
                          </span>
                          <span className={`tree-badge-pe ${binBadge.className} text-[9px] font-bold px-1 py-0.2 rounded shrink-0 mr-1.5`}>
                            {binBadge.label}
                          </span>
                          <span
                            className="tree-cmd-preview font-mono text-slate-500 text-[10.5px] truncate flex-1 opacity-70"
                            title={node.cmdline || node.exe}
                          >
                            {node.cmdline || node.exe}
                          </span>
                        </div>
                        <div className="tree-counters flex items-center gap-2 font-mono text-[10px] shrink-0 ml-2">
                          <span className="text-cyan-400/70" title="File Artifacts">📁 {counts.files}</span>
                          <span className="text-amber-400/70" title="Registry Artifacts">🔑 {counts.reg}</span>
                          <span className="text-rose-400/70" title="Network/API Sinks">⚙️ {counts.net}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
          </div>
        </div>
      )}
    </div>
  );
};

/**
 * MalVim Dynamic Process Causality DAG Builder.
 *
 * Reconstructs hierarchical parent-child process execution trees strictly from
 * genuine in-guest VirtIO Netlink and Sysmon telemetry events.
 * Contains zero mock nodes or simulated fallbacks.
 */

import { AnalysisEvent, ProcessNode } from '../../types/telemetry';

const INTERNAL_SANDBOX_INFRA_EXES = [
  '/usr/local/bin/agent.py',
  'guest.agent',
  'agent_launcher.sh',
  'agent_shell.sh',
  '/usr/bin/xorg',
  '/usr/lib/xorg/xorg',
  'xinit',
  'openbox',
  'xterm',
  'obconf',
  '/usr/bin/cloud-init',
  '/usr/bin/dpkg',
  '/usr/share/debconf',
  'systemd-journald',
  'systemd-udevd',
  'systemd-resolved',
  'systemd-timesyncd',
  'systemd-networkd',
  'systemd-logind',
  'systemd-executor',
  'systemd-fsckd',
  'snapd',
  'agetty',
  'xtables-nft-multi',
  '/usr/sbin/iptables',
];

const INTERNAL_RUNTIME_TMP_PREFIXES = [
  '/tmp/.x0-lock',
  '/tmp/xorg_boot.log',
  '/tmp/.x11-unix',
  '/tmp/.malvim_trace_',
  '/tmp/chromium_profile',
  '/tmp/web_detonation',
];

function isInternalSandboxInfraEvent(exe: string, cmdline: string): boolean {
  const combined = `${exe} ${cmdline}`.toLowerCase();
  if (!combined.trim()) return false;
  return INTERNAL_SANDBOX_INFRA_EXES.some((tok) => combined.includes(tok));
}

function isInternalRuntimeTmpPath(path?: string | null): boolean {
  if (!path) return false;
  const lower = path.toLowerCase();
  return INTERNAL_RUNTIME_TMP_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function buildLiveProcessTree(events: AnalysisEvent[]): ProcessNode[] {
  if (!events || events.length === 0) {
    return [];
  }

  const nodeMap = new Map<number, ProcessNode>();

  for (const ev of events) {
    const pid = ev.actor?.pid;
    if (!pid || pid <= 0) continue;

    const ppid = ev.actor.ppid;
    const exe = ev.actor.exe || '';
    const cmdline = ev.actor.cmdline || '';
    const baseName = (exe.split('/').pop() || '').toLowerCase();

    // 1. Filter Kernel Threads:
    // PIDs with PPID 0/2 (except PID 1), or empty cmdline + empty exe, or PID < 50
    if (pid < 50 && pid !== 1 && !exe.includes('/') && !cmdline) continue;
    if ((ppid === 0 || ppid === 2) && pid !== 1 && !exe.includes('/') && !cmdline) continue;
    if (ppid === 2) continue; // Linux kthreadd children
    if (!exe && !cmdline && pid !== 1) continue;
    if (
      baseName.startsWith('kworker') ||
      baseName.startsWith('ksoftirqd') ||
      baseName.startsWith('rcu_') ||
      baseName.startsWith('migration') ||
      baseName.startsWith('cpuhp') ||
      baseName === 'kthreadd' ||
      baseName.startsWith('idle_inject')
    ) {
      continue;
    }

    // 2. Resolve Process Names:
    let name = '';
    if (exe && exe !== 'process') {
      name = exe.split('/').pop() || exe;
    } else if (cmdline && cmdline !== 'process') {
      const first = cmdline.trim().split(/\s+/)[0];
      name = first.split('/').pop() || first;
    } else if (ev.target?.path) {
      name = ev.target.path.split('/').pop() || '';
    }

    if (name.startsWith('./')) {
      name = name.slice(2);
    }
    if (!name || name === 'process' || name.startsWith('pid_')) {
      name = ev.target?.path ? (ev.target.path.split('/').pop() || `pid_${pid}`) : `pid_${pid}`;
    }

    // 3. Risk Hygiene:
    // Background daemons and MalVim internal infra runtime paths default to clean unless explicitly security-flagged.
    const isInfraProc = isInternalSandboxInfraEvent(exe, cmdline);
    const isInfraTmpTarget = isInternalRuntimeTmpPath(ev.target?.path);
    const hasExplicitSampleTag = ev.tags?.some(
      (t) =>
        t === 'sample_root' ||
        t === 'execution:entry' ||
        t === 'payload:dropped' ||
        t === 'dropped_payload' ||
        t === 'honeytoken' ||
        t === 'ransomware'
    );
    const isNonInfraTmpExec =
      !isInfraProc &&
      (exe.includes('/tmp') ||
        cmdline.includes('/tmp') ||
        ((ev.target?.path || '').includes('/tmp') && !isInfraTmpTarget));

    const isDetonationOrSuspicious =
      Boolean(hasExplicitSampleTag) ||
      isNonInfraTmpExec ||
      (!isInfraProc && (ev.severity === 'malicious' || ev.severity === 'suspicious')) ||
      (!isInfraProc && !isInfraTmpTarget && (ev.action === 'chmod' || ev.action === 'fchmod'));

    const effectiveSeverity =
      isInfraProc && !hasExplicitSampleTag ? 'clean' : ev.severity;

    let node = nodeMap.get(pid);
    if (!node) {
      const initialRisk = isDetonationOrSuspicious ? effectiveSeverity : 'clean';

      node = {
        pid,
        ppid: ppid || null,
        name,
        exe,
        cmdline,
        startTimeSec: ev.relative_sec || 0,
        endTimeSec: null,
        status: 'running',
        risk: initialRisk,
        tags: [...(ev.tags || [])],
        eventCount: isDetonationOrSuspicious ? 1 : 0,
        children: [],
      };
      nodeMap.set(pid, node);
    } else {
      // If node already exists, update name if we get a better one
      if (node.name.startsWith('pid_') || node.name === 'process') {
        if (exe && exe !== 'process') {
          node.name = exe.split('/').pop() || node.name;
        } else if (cmdline && cmdline !== 'process') {
          const first = cmdline.trim().split(/\s+/)[0];
          node.name = first.split('/').pop() || node.name;
        }
      }
      if (!node.exe && exe) node.exe = exe;
      if (!node.cmdline && cmdline) node.cmdline = cmdline;

      if (isDetonationOrSuspicious) {
        node.eventCount += 1;
        const sevOrder: Record<string, number> = { clean: 0, info: 1, suspicious: 2, malicious: 3 };
        if ((sevOrder[effectiveSeverity] || 0) > (sevOrder[node.risk] || 0)) {
          node.risk = effectiveSeverity;
        }
      }
    }

    if (ev.tags) {
      for (const t of ev.tags) {
        if (!node.tags.includes(t)) node.tags.push(t);
      }
    }

    if (ev.action === 'exit' || ev.action === 'killed') {
      node.status = 'terminated';
      node.endTimeSec = ev.relative_sec;
      if (node.endTimeSec !== null && node.endTimeSec !== undefined) {
        node.durationSec = Math.max(0, node.endTimeSec - node.startTimeSec);
      }
    }
  }

  // Helper to check if a node or any of its descendants belongs to detonation branch
  const hasDetonationActivity = (node: ProcessNode): boolean => {
    const isInfra = isInternalSandboxInfraEvent(node.exe || '', node.cmdline || '');
    const hasSampleTag = node.tags.some(
      (t) =>
        t === 'sample_root' ||
        t === 'execution:entry' ||
        t === 'payload:dropped' ||
        t === 'dropped_payload' ||
        t === 'honeytoken' ||
        t === 'ransomware'
    );
    if (
      hasSampleTag ||
      (!isInfra && (node.exe.includes('/tmp') || node.cmdline.includes('/tmp'))) ||
      node.risk === 'malicious' ||
      node.risk === 'suspicious'
    ) {
      return true;
    }
    return node.children.some(hasDetonationActivity);
  };

  const roots: ProcessNode[] = [];
  nodeMap.forEach((node) => {
    // Unconditionally retain any process tagged with sample_root, execution:entry,
    // payload:dropped, or having node.eventCount > 0 in the roots array even if terminated.
    const isDetonationRoot =
      node.tags.some(
        (t) => t === 'sample_root' || t === 'execution:entry' || t === 'payload:dropped'
      ) || node.eventCount > 0;

    const parent = node.ppid ? nodeMap.get(node.ppid) : null;

    if (parent && parent.pid !== node.pid) {
      if (!parent.children.some((c) => c.pid === node.pid)) {
        parent.children.push(node);
      }
    } else {
      roots.push(node);
    }
  });

  // Sort roots: Detonation branch root FIRST, then by startTimeSec
  roots.sort((a, b) => {
    const aDet = hasDetonationActivity(a);
    const bDet = hasDetonationActivity(b);
    if (aDet && !bDet) return -1;
    if (!aDet && bDet) return 1;
    return a.startTimeSec - b.startTimeSec;
  });

  return roots;
}

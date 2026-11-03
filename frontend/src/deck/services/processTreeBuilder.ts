/**
 * MalVim Dynamic Process Causality DAG Builder.
 *
 * Reconstructs hierarchical parent-child process execution trees strictly from
 * genuine in-guest VirtIO Netlink and Sysmon telemetry events.
 * Contains zero mock nodes or simulated fallbacks.
 */

import { AnalysisEvent, ProcessNode } from '../../types/telemetry';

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
    // Background daemons default to clean (0 ev). Only flag if suspicious activity
    const isDetonationOrSuspicious =
      exe.includes('/tmp') ||
      cmdline.includes('/tmp') ||
      (ev.target?.path && ev.target.path.includes('/tmp')) ||
      ev.tags?.some((t) => t === 'sample_root' || t === 'execution:entry' || t === 'payload:dropped') ||
      ev.severity === 'malicious' ||
      ev.severity === 'suspicious' ||
      ev.action === 'chmod' ||
      ev.action === 'fchmod';

    let node = nodeMap.get(pid);
    if (!node) {
      const initialRisk = isDetonationOrSuspicious ? ev.severity : 'clean';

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
        if ((sevOrder[ev.severity] || 0) > (sevOrder[node.risk] || 0)) {
          node.risk = ev.severity;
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
    if (
      node.exe.includes('/tmp') ||
      node.cmdline.includes('/tmp') ||
      node.risk === 'malicious' ||
      node.risk === 'suspicious' ||
      node.tags.some((t) => t === 'sample_root' || t === 'execution:entry' || t === 'payload:dropped')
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

    const isSampleEntry = node.tags.some((t) => t === 'sample_root' || t === 'execution:entry');

    const parent = node.ppid ? nodeMap.get(node.ppid) : null;
    const parentIsDetonation = parent ? hasDetonationActivity(parent) : false;

    if (!isSampleEntry && parent && parent.pid !== node.pid && (!isDetonationRoot || parentIsDetonation)) {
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

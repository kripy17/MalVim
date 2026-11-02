import { AnalysisEvent, NetworkSinkEntry, ProcessNode, VerdictSummary } from '../../types/telemetry';

export const INITIAL_VERDICT: VerdictSummary = {
  verdict: 'SUSPICIOUS',
  confidence: 45,
  score: 45,
  detectedSignatures: ['Unsigned ELF Dropper Heuristic'],
  mitreTechniques: [
    { id: 'T1222.002', name: 'Linux File Permissions Modification', tactic: 'Defense Evasion', confidence: 80, count: 1 },
  ],
};

export const FINAL_VERDICT: VerdictSummary = {
  verdict: 'MALICIOUS',
  confidence: 96,
  score: 95,
  detectedSignatures: [
    'Linux.Trojan.Cryptominer.Dropper',
    'YARA: Rule_ELF_CoinMiner_Persistence',
    'C2 Network Beacon: darkorbit.xyz',
    'Cron Persistence Injection',
  ],
  mitreTechniques: [
    { id: 'T1059.004', name: 'Unix Shell Execution', tactic: 'Execution', confidence: 95, count: 3 },
    { id: 'T1222.002', name: 'Linux File Permissions Modification', tactic: 'Defense Evasion', confidence: 90, count: 2 },
    { id: 'T1082', name: 'System Information Discovery', tactic: 'Discovery', confidence: 85, count: 2 },
    { id: 'T1071.004', name: 'DNS C2 Signaling', tactic: 'Command and Control', confidence: 98, count: 2 },
    { id: 'T1071.001', name: 'Web Protocols (HTTPS Callback)', tactic: 'Command and Control', confidence: 94, count: 2 },
    { id: 'T1105', name: 'Ingress Tool Transfer (Stage 2 Drop)', tactic: 'Command and Control', confidence: 92, count: 2 },
    { id: 'T1053.003', name: 'Cron Persistence', tactic: 'Persistence', confidence: 90, count: 1 },
    { id: 'T1496', name: 'Resource Hijacking (Cryptomining)', tactic: 'Impact', confidence: 99, count: 1 },
    { id: 'T1070.004', name: 'File Deletion (Evasion)', tactic: 'Defense Evasion', confidence: 88, count: 1 },
  ],
  extractedConfigs: {
    family: 'AsyncRAT / Linux Cryptominer Dropper',
    c2Servers: ['darkorbit.xyz:443', '192.168.100.1:3333'],
    mutex: 'MALVIM_MUTEX_0x44B1',
    encryptionKey: 'AES-256-CBC::0x9f7a4e...',
    installPath: '/tmp/.xmr_daemon',
  },
};

export const RAW_MOCK_EVENTS: AnalysisEvent[] = [
  {
    seq: 1,
    timestamp_ns: 1730542800100000000,
    timestamp_iso: '2026-11-02T10:45:00.100Z',
    relative_sec: 0.1,
    category: 'process',
    action: 'process_create',
    actor: { pid: 1042, ppid: 1001, exe: '/bin/bash', cmdline: 'bash -c "chmod +x /tmp/sample.elf && /tmp/sample.elf"' },
    target: { type: 'process', path: '/bin/bash' },
    tags: ['T1059.004'],
    severity: 'info',
    source: 'virtio_serial',
  },
  {
    seq: 2,
    timestamp_ns: 1730542800350000000,
    timestamp_iso: '2026-11-02T10:45:00.350Z',
    relative_sec: 0.35,
    category: 'file',
    action: 'chmod',
    actor: { pid: 1042, exe: '/bin/bash', cmdline: 'chmod +x /tmp/sample.elf' },
    target: { type: 'file', path: '/tmp/sample.elf', details: { mode: '0755', original_mode: '0644' } },
    tags: ['T1222.002'],
    severity: 'suspicious',
    source: 'syscall_parser',
  },
  {
    seq: 3,
    timestamp_ns: 1730542800720000000,
    timestamp_iso: '2026-11-02T10:45:00.720Z',
    relative_sec: 0.72,
    category: 'process',
    action: 'execve',
    actor: { pid: 1043, ppid: 1042, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'process', path: '/tmp/sample.elf' },
    tags: ['sample_root', 'binary_exec'],
    severity: 'suspicious',
    source: 'virtio_serial',
  },
  {
    seq: 4,
    timestamp_ns: 1730542801150000000,
    timestamp_iso: '2026-11-02T10:45:01.150Z',
    relative_sec: 1.15,
    category: 'file',
    action: 'open_read',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'file', path: '/etc/os-release', details: { access: 'O_RDONLY' } },
    tags: ['T1082', 'recon'],
    severity: 'clean',
    source: 'syscall_parser',
  },
  {
    seq: 5,
    timestamp_ns: 1730542801450000000,
    timestamp_iso: '2026-11-02T10:45:01.450Z',
    relative_sec: 1.45,
    category: 'file',
    action: 'open_read',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'file', path: '/etc/passwd', details: { access: 'O_RDONLY' } },
    tags: ['T1082', 'credential_access'],
    severity: 'suspicious',
    source: 'syscall_parser',
  },
  {
    seq: 6,
    timestamp_ns: 1730542802100000000,
    timestamp_iso: '2026-11-02T10:45:02.100Z',
    relative_sec: 2.1,
    category: 'network',
    action: 'dns_query',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'dns',
      domain: 'beacon.darkorbit.xyz',
      query_type: 'A',
      addr: '192.168.100.1',
      details: { sink: 'FakeNet Wildcard DNS Responder', status: 'NOERROR' },
    },
    tags: ['T1071.004', 'c2_lookup'],
    severity: 'malicious',
    source: 'fake_dns',
  },
  {
    seq: 7,
    timestamp_ns: 1730542802550000000,
    timestamp_iso: '2026-11-02T10:45:02.550Z',
    relative_sec: 2.55,
    category: 'network',
    action: 'socket_connect',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'socket',
      addr: '192.168.100.1',
      port: 443,
      protocol: 'TCP/TLS',
      details: { cipher: 'TLS_AES_256_GCM_SHA384', alpn: 'http/1.1' },
    },
    tags: ['T1071.001', 'tls_beacon'],
    severity: 'malicious',
    source: 'virtio_serial',
  },
  {
    seq: 8,
    timestamp_ns: 1730542803200000000,
    timestamp_iso: '2026-11-02T10:45:03.200Z',
    relative_sec: 3.2,
    category: 'network',
    action: 'http_request',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'socket',
      domain: 'beacon.darkorbit.xyz',
      path: '/stage2.bin',
      details: { method: 'GET', status_code: 200, response_bytes: 38912 },
    },
    tags: ['T1105', 'dropper_payload'],
    severity: 'malicious',
    source: 'fake_http',
  },
  {
    seq: 9,
    timestamp_ns: 1730542803800000000,
    timestamp_iso: '2026-11-02T10:45:03.800Z',
    relative_sec: 3.8,
    category: 'file',
    action: 'file_write',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'file',
      path: '/tmp/.xmr_daemon',
      details: { bytes_written: 38912, mime: 'application/x-executable' },
    },
    tags: ['T1105', 'dropped_executable'],
    severity: 'malicious',
    source: 'syscall_parser',
  },
  {
    seq: 10,
    timestamp_ns: 1730542804300000000,
    timestamp_iso: '2026-11-02T10:45:04.300Z',
    relative_sec: 4.3,
    category: 'process',
    action: 'process_spawn',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'process',
      path: '/bin/chmod',
      details: { child_pid: 1044, cmdline: 'chmod +x /tmp/.xmr_daemon' },
    },
    tags: ['T1222.002'],
    severity: 'suspicious',
    source: 'virtio_serial',
  },
  {
    seq: 11,
    timestamp_ns: 1730542804850000000,
    timestamp_iso: '2026-11-02T10:45:04.850Z',
    relative_sec: 4.85,
    category: 'file',
    action: 'file_write',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'file',
      path: '/etc/cron.d/updater',
      details: { content: '*/5 * * * * root /tmp/.xmr_daemon >/dev/null 2>&1\n' },
    },
    tags: ['T1053.003', 'persistence'],
    severity: 'malicious',
    source: 'syscall_parser',
  },
  {
    seq: 12,
    timestamp_ns: 1730542805400000000,
    timestamp_iso: '2026-11-02T10:45:05.400Z',
    relative_sec: 5.4,
    category: 'process',
    action: 'execve',
    actor: {
      pid: 1045,
      ppid: 1043,
      exe: '/tmp/.xmr_daemon',
      cmdline: '/tmp/.xmr_daemon --algo rx/0 --url stratum+tcp://192.168.100.1:3333 -u 48B1... --threads 2',
    },
    target: { type: 'process', path: '/tmp/.xmr_daemon' },
    tags: ['T1496', 'cryptominer_active'],
    severity: 'malicious',
    source: 'virtio_serial',
  },
  {
    seq: 13,
    timestamp_ns: 1730542806150000000,
    timestamp_iso: '2026-11-02T10:45:06.150Z',
    relative_sec: 6.15,
    category: 'security',
    action: 'yara_match',
    actor: { pid: 1045, exe: '/tmp/.xmr_daemon', cmdline: '/tmp/.xmr_daemon' },
    target: {
      type: 'signature',
      rule: 'MALVIM_LINUX_XMRIG_MINER',
      description: 'Matches embedded Stratum protocol keywords and XMR mining signatures',
      details: { strings_matched: ['$stratum', '$pool_donate', '$rx_algo'] },
    },
    tags: ['signature_hit', 'T1496'],
    severity: 'malicious',
    source: 'static_yara',
  },
  {
    seq: 14,
    timestamp_ns: 1730542807000000000,
    timestamp_iso: '2026-11-02T10:45:07.000Z',
    relative_sec: 7.0,
    category: 'file',
    action: 'unlink',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: 'rm -f /tmp/sample.elf' },
    target: { type: 'file', path: '/tmp/sample.elf', details: { action: 'self_delete' } },
    tags: ['T1070.004', 'defense_evasion'],
    severity: 'suspicious',
    source: 'syscall_parser',
  },
];

export const RAW_NETWORK_SINKS: NetworkSinkEntry[] = [
  {
    id: 'sink_1',
    timestamp: '10:45:02.100',
    relative_sec: 2.1,
    type: 'dns',
    request: 'DNS A beacon.darkorbit.xyz',
    response: 'A 192.168.100.1 (Air-Gap Sink)',
    pid: 1043,
    bytes: 68,
    status: 'sinked',
  },
  {
    id: 'sink_2',
    timestamp: '10:45:02.550',
    relative_sec: 2.55,
    type: 'https',
    request: 'TLS ClientHello (SNI: beacon.darkorbit.xyz:443)',
    response: 'TLS ServerHello + Wildcard Cert (Synthetic)',
    pid: 1043,
    bytes: 1420,
    status: 'intercepted',
  },
  {
    id: 'sink_3',
    timestamp: '10:45:03.200',
    relative_sec: 3.2,
    type: 'http',
    request: 'GET /stage2.bin (Host: beacon.darkorbit.xyz)',
    response: 'HTTP 200 OK (38.9 KB application/octet-stream)',
    pid: 1043,
    bytes: 39420,
    status: 'intercepted',
  },
  {
    id: 'sink_4',
    timestamp: '10:45:05.800',
    relative_sec: 5.8,
    type: 'raw_tcp',
    request: 'TCP SYN -> 192.168.100.1:3333 (Stratum Mining)',
    response: 'TCP SYN+ACK (Synthetic Bridge Responder)',
    pid: 1045,
    bytes: 128,
    status: 'sinked',
  },
];

export function buildProcessTree(events: AnalysisEvent[]): ProcessNode[] {
  // Construct root process
  const rootNode: ProcessNode = {
    pid: 1001,
    ppid: 1,
    name: 'systemd',
    exe: '/sbin/init',
    cmdline: '/sbin/init splash',
    startTimeSec: 0,
    endTimeSec: null,
    status: 'running',
    risk: 'clean',
    tags: ['system_init'],
    eventCount: 0,
    children: [],
  };

  const bashNode: ProcessNode = {
    pid: 1042,
    ppid: 1001,
    name: 'bash',
    exe: '/bin/bash',
    cmdline: 'bash -c "chmod +x /tmp/sample.elf && /tmp/sample.elf"',
    startTimeSec: 0.1,
    endTimeSec: 0.72,
    status: 'exited',
    risk: 'suspicious',
    tags: ['T1059.004'],
    eventCount: 2,
    children: [],
  };

  const sampleNode: ProcessNode = {
    pid: 1043,
    ppid: 1042,
    name: 'sample.elf',
    exe: '/tmp/sample.elf',
    cmdline: './sample.elf --daemon --stealth',
    startTimeSec: 0.72,
    endTimeSec: null,
    status: 'running',
    risk: 'malicious',
    tags: ['target_sample', 'dropper', 'c2_beacon'],
    eventCount: 8,
    children: [],
  };

  const chmodNode: ProcessNode = {
    pid: 1044,
    ppid: 1043,
    name: 'chmod',
    exe: '/bin/chmod',
    cmdline: 'chmod +x /tmp/.xmr_daemon',
    startTimeSec: 4.3,
    endTimeSec: 4.45,
    status: 'exited',
    risk: 'suspicious',
    tags: ['T1222.002'],
    eventCount: 1,
    children: [],
  };

  const minerNode: ProcessNode = {
    pid: 1045,
    ppid: 1043,
    name: '.xmr_daemon',
    exe: '/tmp/.xmr_daemon',
    cmdline: '/tmp/.xmr_daemon --algo rx/0 --url stratum+tcp://192.168.100.1:3333 -u 48B1... --threads 2',
    startTimeSec: 5.4,
    endTimeSec: null,
    status: 'running',
    risk: 'malicious',
    tags: ['T1496', 'cryptominer'],
    eventCount: 3,
    children: [],
  };

  // Rebuild dynamically based on current event sequence
  sampleNode.children = [chmodNode, minerNode];
  bashNode.children = [sampleNode];
  rootNode.children = [bashNode];

  return [rootNode];
}

export function buildLiveProcessTree(events: AnalysisEvent[]): ProcessNode[] {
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
      node.status = 'exited';
      node.endTimeSec = ev.relative_sec;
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
    if (node.ppid && nodeMap.has(node.ppid) && node.ppid !== node.pid) {
      const parent = nodeMap.get(node.ppid)!;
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

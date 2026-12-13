import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Globe,
  FileText,
  Terminal,
  Download,
  ShieldAlert,
  ArrowRight,
  Filter,
  Check,
  Copy,
  ExternalLink,
  RefreshCw,
  Zap,
  Lock,
  Unlock,
  Code,
  FileCode,
  Hash,
  X,
  ChevronRight,
  AlertTriangle,
  Layers,
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry, SessionInfo, ProcessNode } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

interface DroppedArtifactInfo {
  path?: string;
  name?: string;
  size_bytes?: number;
  size?: number;
  sha256?: string;
  threat_verdict?: string;
  threat?: string;
}

interface CockpitTelemetryDeckProps {
  events: AnalysisEvent[];
  networkSinks: NetworkSinkEntry[];
  droppedArtifacts?: DroppedArtifactInfo[];
  session: SessionInfo;
  selectedPid?: number | null;
  selectedProcessName?: string | null;
  onSelectPid?: (pid: number | null) => void;
  onOpenCyberChef?: (payload: string) => void;
  processTree?: ProcessNode[];
}

type MainDeckTab = 'net' | 'files' | 'debug';
type NetSubTab = 'http' | 'conn' | 'dns' | 'threats';

export const CockpitTelemetryDeck: React.FC<CockpitTelemetryDeckProps> = ({
  events,
  networkSinks,
  droppedArtifacts = [],
  session,
  selectedPid,
  selectedProcessName,
  onSelectPid,
  onOpenCyberChef,
  processTree,
}) => {
  const { switchSession, sendPayloadToCyberChef } = useTelemetryContext();
  const [activeDeckTab, setActiveDeckTab] = useState<MainDeckTab>('net');
  const [activeNetTab, setActiveNetTab] = useState<NetSubTab>('http');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [selectedSink, setSelectedSink] = useState<NetworkSinkEntry | null>(null);
  const [sinkDrawerTab, setSinkDrawerTab] = useState<'request' | 'response' | 'ids' | 'mock_c2'>('request');
  const [sinkSubTab, setSinkSubTab] = useState<'headers' | 'body' | 'raw'>('headers');
  const [sinkRespSubTab, setSinkRespSubTab] = useState<'headers' | 'body'>('headers');
  const [bodyFormat, setBodyFormat] = useState<'pretty' | 'raw' | 'hex'>('pretty');
  const [mockStatusCode, setMockStatusCode] = useState<number>(200);
  const [mockContentType, setMockContentType] = useState<string>('application/octet-stream');
  const [mockBody, setMockBody] = useState<string>('OK\n');
  const [isSendingMock, setIsSendingMock] = useState<boolean>(false);
  const debugScrollRef = useRef<HTMLDivElement>(null);

  const handleSinkholeIndicator = async (indicator?: string) => {
    const target =
      indicator ||
      (selectedSink
        ? selectedSink.headers?.['host'] ||
          selectedSink.headers?.['Host'] ||
          selectedSink.sni ||
          selectedSink.request.split(' ')[1] ||
          selectedSink.request
        : '');
    if (!target) {
      showToast('No target indicator found to sinkhole');
      return;
    }
    try {
      const res = await fetch(`/api/v1/sessions/${session.id}/network/sinkhole`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: target, action: 'sinkhole' }),
      });
      if (res.ok) {
        showToast(`🔀 Sinkholed ${target} into Ghost C2`);
      } else {
        showToast(`Failed to sinkhole ${target}`);
      }
    } catch {
      showToast(`Error sinkholing ${target}`);
    }
  };

  const handleSendMockC2 = async () => {
    if (!selectedSink) return;
    setIsSendingMock(true);
    const hostTarget =
      selectedSink.headers?.['host'] ||
      selectedSink.headers?.['Host'] ||
      selectedSink.sni ||
      selectedSink.request;
    try {
      const res = await fetch(`/api/v1/sessions/${session.id}/network/mock_response`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          stream_id: selectedSink.id,
          body_text: mockBody,
          content_type: mockContentType,
          status_code: mockStatusCode,
          delay_ms: 0,
        }),
      });
      if (res.ok) {
        showToast(`🚀 Sent synthetic mock response to ${hostTarget}`);
      } else {
        showToast('Failed to queue mock response');
      }
    } catch {
      showToast('Error sending mock response');
    } finally {
      setIsSendingMock(false);
    }
  };

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedSink) {
        setSelectedSink(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [selectedSink]);

  useEffect(() => {
    if (selectedSink) {
      if (selectedSink.type === 'dns') {
        setSinkDrawerTab('request');
        setSinkSubTab('body');
      } else if (selectedSink.request_body) {
        setSinkSubTab('body');
      } else {
        setSinkSubTab('headers');
      }
    }
  }, [selectedSink]);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 2500);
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

  // Filter network sinks by selected PID if active (matching direct PID, process tree lineage, or process_name)
  const effectiveNetworkSinks = useMemo(() => {
    if (selectedPid !== null && selectedPid !== undefined) {
      const findNode = (nodes: ProcessNode[]): ProcessNode | null => {
        for (const n of nodes) {
          if (n.pid === selectedPid) return n;
          if (n.children && n.children.length > 0) {
            const found = findNode(n.children);
            if (found) return found;
          }
        }
        return null;
      };
      const selNode = findNode(processTree || []);
      const selName = (selNode?.name || '').toLowerCase();
      const selComm = (selNode?.comm || '').toLowerCase();
      const selExe = (selNode?.exe?.split('/').pop() || '').toLowerCase();

      // Collect descendant PIDs
      const descendantPids = new Set<number>([selectedPid]);
      const addDescendants = (n: ProcessNode) => {
        if (n.children) {
          for (const c of n.children) {
            descendantPids.add(c.pid);
            addDescendants(c);
          }
        }
      };
      if (selNode) addDescendants(selNode);

      return networkSinks.filter((s) => {
        if (descendantPids.has(s.pid)) return true;
        if (s.process_name) {
          const sName = s.process_name.toLowerCase();
          if (
            (selName && (sName === selName || sName.includes(selName) || selName.includes(sName))) ||
            (selComm && (sName === selComm || sName.includes(selComm))) ||
            (selExe && (sName === selExe || sName.includes(selExe)))
          ) {
            return true;
          }
        }
        return false;
      });
    }
    return networkSinks;
  }, [networkSinks, selectedPid, processTree]);

  const pidHasZeroConnections =
    selectedPid !== null && selectedPid !== undefined && effectiveNetworkSinks.length === 0;

  // Detect if parent process in script lineage executed network sinks
  const parentAttribution = useMemo(() => {
    if (!selectedPid) return null;
    let parentPid: number | null = null;
    let parentName = '';

    const findParentInTree = (nodes: ProcessNode[]): ProcessNode | null => {
      for (const n of nodes) {
        if (n.children && n.children.some((c) => c.pid === selectedPid)) {
          return n;
        }
        if (n.children && n.children.length > 0) {
          const res = findParentInTree(n.children);
          if (res) return res;
        }
      }
      return null;
    };

    if (processTree && processTree.length > 0) {
      const pNode = findParentInTree(processTree);
      if (pNode) {
        parentPid = pNode.pid;
        parentName = pNode.name || pNode.comm || `PID ${pNode.pid}`;
      }
    }

    if (parentPid === null) {
      const matchEv = events.find((e) => e.actor.pid === selectedPid);
      if (matchEv?.actor.ppid) {
        parentPid = matchEv.actor.ppid;
        const pEv = events.find((e) => e.actor.pid === parentPid);
        parentName = pEv?.actor.exe || pEv?.actor.cmdline || `PID ${parentPid}`;
      }
    }

    if (parentPid !== null && parentPid !== undefined) {
      const pSinks = networkSinks.filter((s) => s.pid === parentPid);
      if (pSinks.length > 0) {
        return {
          parentPid,
          parentName: parentName || `PID ${parentPid}`,
          sinkCount: pSinks.length,
        };
      }
    }

    return null;
  }, [selectedPid, processTree, events, networkSinks]);

  const normalizeUrl = (s: NetworkSinkEntry): string => {
    let req = s.request || '';
    if (req.includes(' ')) {
      const parts = req.split(' ');
      req = parts[1] || req;
    }
    if (req.startsWith('http://') || req.startsWith('https://')) {
      return req;
    }
    const proto = s.type === 'https' ? 'https' : 'http';
    const host = s.headers?.['host'] || s.sni || '192.168.100.2';
    const path = s.path || (req.startsWith('/') ? req : `/${req}`);
    return `${proto}://${host}${path}`;
  };

  const getMethodBadge = (s: NetworkSinkEntry) => {
    let m = (s.method || '').toUpperCase();
    if (!m) {
      if (s.request.startsWith('POST')) m = 'POST';
      else if (s.request.startsWith('GET')) m = 'GET';
      else if (s.request.startsWith('PUT')) m = 'PUT';
      else if (s.request.startsWith('DELETE')) m = 'DELETE';
      else if (s.type === 'dns') m = 'DNS';
      else if (s.type === 'raw_tcp') m = 'TCP';
      else m = 'HTTP';
    }
    if (m === 'POST') {
      return { label: m, badgeClass: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' };
    }
    if (m === 'GET') {
      return { label: m, badgeClass: 'bg-blue-500/20 text-blue-300 border-blue-500/40' };
    }
    if (m === 'PUT' || m === 'DELETE') {
      return { label: m, badgeClass: 'bg-amber-500/20 text-amber-300 border-amber-500/40' };
    }
    if (m === 'DNS') {
      return { label: m, badgeClass: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40' };
    }
    return { label: m, badgeClass: 'bg-slate-700/50 text-slate-300 border-slate-600/50' };
  };

  const getStatusBadge = (s: NetworkSinkEntry) => {
    const resp = s.response || '';
    if (resp.includes('200') || resp.toLowerCase().includes('ok')) {
      return { label: '200 OK', badgeClass: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' };
    }
    if (resp.includes('404')) {
      return { label: '404 Not Found', badgeClass: 'bg-amber-500/20 text-amber-300 border-amber-500/40' };
    }
    if (resp.includes('500') || resp.includes('502')) {
      return { label: '500 Server Error', badgeClass: 'bg-rose-500/20 text-rose-300 border-rose-500/40' };
    }
    if (s.status === 'sinked') {
      return { label: '200 Sinked', badgeClass: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40' };
    }
    return { label: resp || 'Intercepted', badgeClass: 'bg-slate-700/50 text-slate-300 border-slate-600/50' };
  };

  const generateCurl = (s: NetworkSinkEntry): string => {
    const method = s.method || (s.request.startsWith('POST') ? 'POST' : 'GET');
    const url = normalizeUrl(s);
    let cmd = `curl -X ${method} "${url}"`;
    if (s.headers) {
      for (const [k, v] of Object.entries(s.headers)) {
        if (k.toLowerCase() === 'host') continue;
        cmd += ` \\\n  -H "${k}: ${v}"`;
      }
    }
    if (s.request_body) {
      const escaped = s.request_body.replace(/'/g, "'\\''");
      cmd += ` \\\n  --data '${escaped}'`;
    }
    return cmd;
  };

  const generateRawHttp = (s: NetworkSinkEntry): string => {
    const method = s.method || (s.request.startsWith('POST') ? 'POST' : 'GET');
    let path = s.path;
    if (!path) {
      try {
        const u = new URL(normalizeUrl(s));
        path = u.pathname + u.search;
      } catch {
        path = s.request.split(' ')[1] || '/';
      }
    }
    let raw = `${method} ${path} HTTP/1.1\r\n`;
    if (s.headers) {
      for (const [k, v] of Object.entries(s.headers)) {
        raw += `${k}: ${v}\r\n`;
      }
    }
    raw += '\r\n';
    if (s.request_body) {
      raw += s.request_body;
    }
    return raw;
  };

  const formatHexView = (text: string) => {
    const bytes = new TextEncoder().encode(text);
    const lines: { offset: string; hex: string; ascii: string }[] = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.slice(i, i + 16);
      const offset = `0x${i.toString(16).padStart(4, '0').toUpperCase()}`;
      const hex = Array.from(chunk)
        .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
        .join(' ');
      const ascii = Array.from(chunk)
        .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
        .join('');
      lines.push({ offset, hex, ascii });
    }
    return lines;
  };

  const formatPrettyJson = (raw: string) => {
    try {
      const obj = JSON.parse(raw);
      return JSON.stringify(obj, null, 2);
    } catch {
      return raw;
    }
  };

  const downloadResponseBody = (sink: NetworkSinkEntry) => {
    const payload = sink.response_body || sink.response || '';
    const blob = new Blob([payload], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const isMalware = (sink.threat_score && sink.threat_score > 70) || (sink.ids_alerts && sink.ids_alerts.length > 0);
    const ext = isMalware ? 'malware' : 'bin';
    a.download = `${session.id}_sink_${sink.id || 'payload'}.${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`Downloaded response body as .${ext}`);
  };

  // Extract HTTP requests from actual network sinks
  const httpRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter(
        (s) =>
          !s.request.startsWith('TLS handshake') &&
          !s.request.startsWith('TLS ClientHello') &&
          !(s.response || '').startsWith('ClientHello') &&
          (s.type === 'http' ||
            s.type === 'https' ||
            s.request.startsWith('http') ||
            s.request.startsWith('GET') ||
            s.request.startsWith('POST'))
      )
      .map((s) => {
        const cleanUrl = normalizeUrl(s);
        const method = s.method || (s.request.startsWith('POST') ? 'POST' : s.request.startsWith('HEAD') ? 'HEAD' : 'GET');
        const statusText = s.response || (s.status === 'sinked' ? '200 OK' : 'No Response');
        return {
          sink: s,
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          headers: s.tls_decrypted ? 'TLS/H1' : 'H1',
          method,
          isTls: Boolean(s.tls_decrypted || s.type === 'https' || s.ja3),
          ja3Short: s.ja3 ? `${s.ja3.slice(0, 8)}…` : '',
          status: statusText,
          statusColor: s.status === 'sinked' ? '#2ecc71' : '#e74c3c',
          rep: s.status === 'sinked' ? '✔' : '?',
          pid: s.pid || 0,
          process: s.process_name || session.sample?.name || 'target',
          cn: s.tls_decrypted ? '🔓' : '🌐',
          url: cleanUrl,
          content: `${s.bytes} B`,
          contentColor: s.status === 'sinked' ? '#00d68f' : '#ff7d86',
          payload: s.request_body || s.response_body || s.response || s.request,
        };
      });
  }, [effectiveNetworkSinks, session]);

  // Extract TCP / TLS socket connections from network sinks
  const connRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter(
        (s) =>
          s.type === 'raw_tcp' ||
          s.type === 'https' ||
          s.request.startsWith('TCP ') ||
          s.request.startsWith('TLS ')
      )
      .map((s) => {
        let host = s.sni || '127.0.0.1';
        let port = s.type === 'https' ? '443' : '80';
        const tcpMatch = s.request.match(/(?:TCP CONNECT|TLS (?:ClientHello|handshake) ->)\s+([^\s:(]+)(?::(\d+))?/i);
        if (tcpMatch) {
          host = tcpMatch[1];
          if (tcpMatch[2]) port = tcpMatch[2];
        } else if (s.request.includes('://')) {
          try {
            const urlPart = s.request.replace(/^(GET|POST|PUT|HEAD|DELETE)\s+/i, '').trim();
            const parsed = new URL(urlPart);
            host = parsed.hostname || host;
            port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
          } catch {
            // keep sni fallback
          }
        } else if (s.request.includes(':')) {
          const parts = s.request.split(':');
          host = parts[0] || host;
          port = parts[1] || port;
        }
        const endpoint = `${host}:${port}`;
        return {
          sink: s,
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          proto: s.type === 'https' || s.tls_decrypted ? 'TLS' : 'TCP',
          ip: host,
          port,
          endpoint,
          sniOrJa3: s.ja3 ? `JA3 ${s.ja3.slice(0, 10)}…` : s.sni || s.status || 'sinked',
          process: s.process_name || session.sample?.name || 'target',
          pid: s.pid || 0,
          bytes: `${s.bytes || 0} B`,
        };
      });
  }, [effectiveNetworkSinks, session]);

  // Extract DNS queries from network sinks
  const dnsRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => s.type === 'dns' || s.type === 'dns_tunnel' || s.type === 'doh')
      .map((s) => {
        const reqParts = (s.request || '').trim().split(/\s+/);
        const hasTypePrefix = reqParts.length >= 2 && /^(A|AAAA|TXT|CNAME|MX|NS|PTR|ANY|TYPE_\d+)$/i.test(reqParts[0]);
        const qtype = hasTypePrefix ? reqParts[0].toUpperCase() : 'A';
        const domain = hasTypePrefix ? reqParts.slice(1).join(' ') : s.request;
        return {
          sink: s,
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          query: domain || s.request,
          type: qtype,
          answer: s.response || (s.status === 'sinked' ? '198.51.100.2' : 'NOERROR'),
          status: s.type === 'doh' ? 'BLOCKED' : s.type === 'dns_tunnel' ? 'TUNNEL' : 'SINKED',
          process: s.process_name || session.sample?.name || 'target',
          pid: s.pid || 0,
        };
      });
  }, [effectiveNetworkSinks, session]);

  // Extract Threat alerts from network sinks
  const threatRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => (s.ids_alerts && s.ids_alerts.length > 0) || s.status === 'blocked')
      .map((s) => {
        const alertName = s.ids_alerts?.[0]?.name;
        return {
          sink: s,
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          classification: alertName ? 'MALWARE' : 'SUSPICIOUS',
          pid: s.pid || 0,
          process: s.process_name || session.sample?.name || 'target',
          message: alertName || `Outbound traffic sinked: ${s.request}`,
          alert: s.ids_alerts?.[0],
        };
      });
  }, [effectiveNetworkSinks, session]);

  const formatBytes = (raw?: number): string => {
    if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) return 'N/A';
    if (raw < 1024) return `${raw} B`;
    if (raw < 1024 * 1024) return `${(raw / 1024).toFixed(1)} KB`;
    return `${(raw / (1024 * 1024)).toFixed(2)} MB`;
  };

  const getFileIcon = (fileName: string) => {
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.exe') || lower.endsWith('.dll') || lower.endsWith('.elf') || lower.endsWith('.bin')) return '⚡';
    if (lower.endsWith('.sh') || lower.endsWith('.ps1') || lower.endsWith('.bat') || lower.endsWith('.py') || lower.endsWith('.js')) return '📜';
    if (lower.endsWith('.zip') || lower.endsWith('.tar') || lower.endsWith('.gz') || lower.endsWith('.7z')) return '📦';
    if (lower.endsWith('.txt') || lower.endsWith('.pdf') || lower.endsWith('.docx') || lower.endsWith('.log')) return '📄';
    return '📁';
  };

  // Extract dropped files from archived artifacts and real file events
  const droppedFiles = useMemo(() => {
    const byPath = new Map<
      string,
      {
        icon: string;
        name: string;
        path: string;
        size: string;
        sha256: string;
        threat: string;
        threatColor: string;
      }
    >();

    for (const art of droppedArtifacts) {
      const path = art.path || art.name;
      if (!path) continue;
      const name = art.name || path.split(/[\\/]/).pop() || path;
      const rawThreat = (art.threat_verdict || art.threat || 'info').toLowerCase();
      const rawSize = typeof art.size_bytes === 'number' ? art.size_bytes : art.size;
      byPath.set(path, {
        icon: getFileIcon(name),
        name,
        path,
        size: formatBytes(rawSize),
        sha256: art.sha256 || 'N/A',
        threat: rawThreat.toUpperCase(),
        threatColor: rawThreat === 'malicious' ? '#ff7d86' : rawThreat === 'suspicious' ? '#f39c12' : '#2ecc71',
      });
    }

    events
      .filter((e) => e.category === 'file' && (e.action === 'create' || e.action === 'write') && e.target?.path)
      .forEach((e) => {
        const path = e.target!.path!;
        if (byPath.has(path)) return;
        const name = path.split(/[\\/]/).pop() || path;
        const rawSize = typeof e.target?.details?.size_bytes === 'number'
          ? e.target.details.size_bytes
          : typeof e.target?.details?.size === 'number'
          ? e.target.details.size
          : undefined;
        byPath.set(path, {
          icon: getFileIcon(name),
          name,
          path,
          size: formatBytes(rawSize),
          sha256: String(e.target?.details?.sha256 || e.target?.details?.hash || 'N/A'),
          threat: e.severity === 'malicious' ? 'MALICIOUS' : e.severity === 'suspicious' ? 'SUSPICIOUS' : 'INFO',
          threatColor: e.severity === 'malicious' ? '#ff7d86' : e.severity === 'suspicious' ? '#f39c12' : '#00b4d8',
        });
      });

    return Array.from(byPath.values());
  }, [events, droppedArtifacts]);

  // Auto-scroll debug logs
  useEffect(() => {
    if (activeDeckTab === 'debug' && debugScrollRef.current) {
      debugScrollRef.current.scrollTop = debugScrollRef.current.scrollHeight;
    }
  }, [events, activeDeckTab]);

  return (
    <div className="cockpit-network-panel flex-1 flex bg-[#0c1b2c] border-t-2 border-[#143554] relative overflow-hidden select-none">
      {/* 1. Left Vertical Tab Rail */}
      <div className="net-vertical-rail w-6 bg-[#091522] border-r border-[#143554] flex flex-col items-center pt-2 gap-5 shrink-0">
        <span
          id="nvtab-net"
          onClick={() => setActiveDeckTab('net')}
          className={`net-vert-tab cursor-pointer text-[10px] font-bold tracking-widest transition-colors ${
            activeDeckTab === 'net' ? 'text-[#00b4d8] active' : 'text-[#557899] hover:text-slate-300'
          }`}
          style={{ writingMode: 'vertical-rl', transform: 'rotate(180deg)' }}
        >
          NETWORK
        </span>
        <span
          id="nvtab-files"
          onClick={() => setActiveDeckTab('files')}
          className={`net-vert-tab cursor-pointer text-[10px] font-bold tracking-widest transition-colors ${
            activeDeckTab === 'files' ? 'text-[#00b4d8] active' : 'text-[#557899] hover:text-slate-300'
          }`}
          style={{ writingMode: 'vertical-rl', transform: 'rotate(180deg)' }}
        >
          FILES
        </span>
        <span
          id="nvtab-debug"
          onClick={() => setActiveDeckTab('debug')}
          className={`net-vert-tab cursor-pointer text-[10px] font-bold tracking-widest transition-colors ${
            activeDeckTab === 'debug' ? 'text-[#00b4d8] active' : 'text-[#557899] hover:text-slate-300'
          }`}
          style={{ writingMode: 'vertical-rl', transform: 'rotate(180deg)' }}
        >
          DEBUG
        </span>
      </div>

      {/* 2. Main Deck Content Area */}
      <div className="net-panel-main flex-1 flex flex-col overflow-hidden">
        {/* TAB 1: NETWORK PANEL */}
        {activeDeckTab === 'net' && (
          <div id="deck-net-panel" className="relative flex-1 flex flex-col overflow-hidden">
            {/* Sub-Tabs Bar */}
            <div className="net-tabs-bar min-h-8 py-1 bg-[#0a1b2d] border-b border-[#143554] px-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-1 flex-shrink-0 text-xs min-w-0">
              <div className="flex flex-wrap items-center gap-1 min-w-0">
                <span className="text-[#799ab8] text-[10px] mr-1 shrink-0">▲</span>
                <button
                  id="ntab-http"
                  onClick={() => setActiveNetTab('http')}
                  className={`net-tab-btn flex items-center gap-1.5 px-2 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    activeNetTab === 'http'
                      ? 'border-[#00b4d8] text-white active'
                      : 'border-transparent text-[#799ab8] hover:text-slate-200'
                  }`}
                >
                  <span>HTTP Requests</span>
                  <span className="net-count-pill font-mono text-[10px] bg-white/10 px-1.5 py-0.2 rounded-full">
                    {httpRows.length}
                  </span>
                </button>

                <button
                  id="ntab-conn"
                  onClick={() => setActiveNetTab('conn')}
                  className={`net-tab-btn flex items-center gap-1.5 px-2 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    activeNetTab === 'conn'
                      ? 'border-[#00b4d8] text-white active'
                      : 'border-transparent text-[#799ab8] hover:text-slate-200'
                  }`}
                >
                  <span>Connections</span>
                  <span className="net-count-pill font-mono text-[10px] bg-white/10 px-1.5 py-0.2 rounded-full">
                    {connRows.length}
                  </span>
                </button>

                <button
                  id="ntab-dns"
                  onClick={() => setActiveNetTab('dns')}
                  className={`net-tab-btn flex items-center gap-1.5 px-2 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    activeNetTab === 'dns'
                      ? 'border-[#00b4d8] text-white active'
                      : 'border-transparent text-[#799ab8] hover:text-slate-200'
                  }`}
                >
                  <span>DNS Requests</span>
                  <span className="net-count-pill font-mono text-[10px] bg-white/10 px-1.5 py-0.2 rounded-full">
                    {dnsRows.length}
                  </span>
                </button>

                <button
                  id="ntab-threats"
                  onClick={() => setActiveNetTab('threats')}
                  className={`net-tab-btn flex items-center gap-1.5 px-2 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    activeNetTab === 'threats'
                      ? 'border-rose-500 text-rose-300 active'
                      : 'border-transparent text-[#ff7d86]/80 hover:text-rose-200'
                  }`}
                >
                  <span className="text-[#ff7d86]">Network Threats</span>
                  <span className="net-count-pill font-mono text-[10px] bg-rose-500/20 text-[#ff7d86] px-1.5 py-0.2 rounded-full">
                    {threatRows.length}
                  </span>
                </button>
              </div>

              <div className="flex items-center gap-2 text-[11px] font-mono text-[#799ab8] shrink-0 whitespace-nowrap">
                {selectedPid !== null && selectedPid !== undefined && (
                  <button
                    onClick={() => onSelectPid && onSelectPid(null)}
                    className="flex items-center gap-1 text-[10px] text-cyan-300 bg-cyan-950/60 border border-cyan-700/60 px-1.5 py-0.5 rounded hover:bg-cyan-900 transition cursor-pointer"
                    title="Clear PID Filter"
                  >
                    <span>PID {selectedPid}</span>
                    <span className="text-slate-400 hover:text-white">✕</span>
                  </button>
                )}
                <button
                  id="btn-download-pcap"
                  onClick={() => {
                    void downloadAuthenticatedUrl(`/api/v1/sessions/${session.id}/pcap`, `capture_${session.id}.pcap`)
                      .then(() => showToast('PCAP capture exported'))
                      .catch(() => showToast('PCAP export failed'));
                  }}
                  className="hover:text-cyan-300 cursor-pointer"
                >
                  ⬇ PCAP
                </button>
                <span>·</span>
                <button
                  id="btn-download-sslkeys"
                  onClick={() => {
                    void downloadAuthenticatedUrl(`/api/v1/sessions/${session.id}/sslkeys`, `sslkeys_${session.id}.log`)
                      .then(() => showToast('SSL Keylog file exported (pre-master secret)'))
                      .catch(() => showToast('SSL Keylog export failed'));
                  }}
                  className="hover:text-cyan-300 cursor-pointer flex items-center gap-1"
                  title="Download Wireshark SSLKEYLOGFILE master secrets"
                >
                  🔑 TLS Keys
                </button>
              </div>
            </div>

            {/* If selected PID has 0 network activity across all protocols */}
            {pidHasZeroConnections ? (
              <div className="flex-1 flex flex-col items-center justify-center p-8 text-center font-mono select-none bg-[#07121e]/80">
                <div
                  className={`w-10 h-10 rounded-full border flex items-center justify-center mb-3 ${
                    parentAttribution
                      ? 'bg-amber-500/10 border-amber-500/40 text-amber-400'
                      : 'bg-slate-800/80 border-[#143554] text-slate-400'
                  }`}
                >
                  {parentAttribution ? (
                    <Zap className="w-5 h-5 text-amber-400" />
                  ) : (
                    <Globe className="w-5 h-5 text-cyan-400/80" />
                  )}
                </div>
                <div className="text-sm font-semibold text-slate-200 mb-1">
                  No direct network sockets for PID {selectedPid} ({selectedProcessName || 'Process'}).
                </div>
                <div className="text-xs text-slate-400 max-w-md mb-4 font-sans">
                  {parentAttribution ? (
                    <span className="text-amber-200/90 font-mono">
                      ⚡ Script Lineage: Parent process <strong className="text-white">{parentAttribution.parentName}</strong> (PID {parentAttribution.parentPid}) performed <strong>{parentAttribution.sinkCount}</strong> network request(s) on behalf of this script.
                    </span>
                  ) : (
                    'This process executed locally without generating intercepted DNS queries, HTTP flows, or socket connections.'
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {parentAttribution && onSelectPid && (
                    <button
                      type="button"
                      onClick={() => onSelectPid(parentAttribution.parentPid)}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 text-xs font-bold font-mono transition cursor-pointer shadow-sm"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      <span>Switch to Parent PID {parentAttribution.parentPid} ({parentAttribution.sinkCount} Sinks) →</span>
                    </button>
                  )}
                  {onSelectPid && (
                    <button
                      id="btn-view-all-session-connections"
                      onClick={() => onSelectPid(null)}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#00b4d8]/15 hover:bg-[#00b4d8]/25 text-[#00b4d8] border border-[#00b4d8]/30 text-xs font-bold font-mono transition cursor-pointer shadow-sm"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>View All ({networkSinks.length})</span>
                    </button>
                  )}
                </div>
              </div>
            ) : (
              /* Dense Network Tables */
              <div className="net-table-container flex-1 overflow-y-auto">
              {activeNetTab === 'http' && (
                <table className="net-dense-table w-full text-left font-mono text-[10.5px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[9.5px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="px-2 py-1.5 w-16">Time</th>
                      <th className="px-2 py-1.5 w-14">Method</th>
                      <th className="px-2 py-1.5 w-24">Status</th>
                      <th className="px-2 py-1.5">URL / Target</th>
                      <th className="px-2 py-1.5 w-28">Process</th>
                      <th className="px-2 py-1.5 text-center w-14">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {httpRows.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      httpRows.map((row, i) => (
                        <tr
                          key={i}
                          onClick={() => setSelectedSink(row.sink)}
                          className={`transition-colors cursor-pointer ${
                            selectedSink?.id === row.sink.id
                              ? 'bg-[#18395f] border-l-2 border-[#00b4d8]'
                              : 'hover:bg-[#142a42]'
                          }`}
                        >
                          <td className="px-2 py-1 text-slate-400 whitespace-nowrap">{row.timeshift}</td>
                          <td className="px-2 py-1 whitespace-nowrap">
                            <span className="text-slate-200 font-semibold">{row.method}</span>
                            {row.isTls && (
                              <span
                                className="ml-1 px-1 py-0.5 rounded bg-emerald-950/70 border border-emerald-500/40 text-emerald-300 text-[9px] font-bold"
                                title={row.sink.ja3 ? `TLS Decrypted · JA3 ${row.sink.ja3}` : 'TLS Decrypted'}
                              >
                                TLS
                              </span>
                            )}
                          </td>
                          <td className="px-2 py-1 font-bold whitespace-nowrap truncate max-w-[110px]" style={{ color: row.statusColor }}>
                            {row.status}
                          </td>
                          <td className="px-2 py-1 text-cyan-300 truncate max-w-[260px]" title={row.url}>
                            {row.url}
                          </td>
                          <td className="px-2 py-1 text-white font-medium truncate max-w-[110px]" title={`${row.process} (PID ${row.pid})`}>
                            {row.process}
                          </td>
                          <td className="px-2 py-1 text-center whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(row.payload || row.url);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[9.5px] cursor-pointer transition-colors whitespace-nowrap"
                              title="Send raw payload / URL to CyberChef"
                            >
                              Chef
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'conn' && (
                <table className="net-dense-table w-full text-left font-mono text-[10.5px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[9.5px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="px-2 py-1.5 w-16">Time</th>
                      <th className="px-2 py-1.5 w-12">Proto</th>
                      <th className="px-2 py-1.5">Endpoint</th>
                      <th className="px-2 py-1.5 w-32">JA3 / SNI</th>
                      <th className="px-2 py-1.5 w-24">Process</th>
                      <th className="px-2 py-1.5 text-center w-14">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {connRows.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      connRows.map((row, i) => (
                        <tr
                          key={i}
                          onClick={() => setSelectedSink(row.sink)}
                          className={`transition-colors cursor-pointer ${
                            selectedSink?.id === row.sink.id
                              ? 'bg-[#18395f] border-l-2 border-[#00b4d8]'
                              : 'hover:bg-[#142a42]'
                          }`}
                        >
                          <td className="px-2 py-1 text-slate-400 whitespace-nowrap">{row.timeshift}</td>
                          <td className="px-2 py-1 text-cyan-400 font-bold whitespace-nowrap">{row.proto}</td>
                          <td className="px-2 py-1 select-all font-bold text-white truncate max-w-[180px]" title={row.endpoint}>
                            {row.endpoint}
                          </td>
                          <td
                            className="px-2 py-1 text-emerald-300 truncate max-w-[130px]"
                            title={row.sink.ja3_string || row.sink.ja3 || row.sniOrJa3}
                          >
                            {row.sniOrJa3}
                          </td>
                          <td className="px-2 py-1 text-slate-200 font-medium truncate max-w-[100px]" title={`${row.process} (${row.bytes})`}>
                            {row.process}
                          </td>
                          <td className="px-2 py-1 text-center whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(row.sink.ja3 || row.endpoint);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[9.5px] cursor-pointer transition-colors whitespace-nowrap"
                              title="Send socket / JA3 to CyberChef"
                            >
                              Chef
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'dns' && (
                <table className="net-dense-table w-full text-left font-mono text-[10.5px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[9.5px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="px-2 py-1.5 w-16">Time</th>
                      <th className="px-2 py-1.5 w-12">Type</th>
                      <th className="px-2 py-1.5">Query Domain</th>
                      <th className="px-2 py-1.5 w-32">Answer</th>
                      <th className="px-2 py-1.5 w-16">State</th>
                      <th className="px-2 py-1.5 text-center w-14">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {dnsRows.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      dnsRows.map((row, i) => (
                        <tr
                          key={i}
                          onClick={() => setSelectedSink(row.sink)}
                          className={`transition-colors cursor-pointer ${
                            selectedSink?.id === row.sink.id
                              ? 'bg-[#18395f] border-l-2 border-[#00b4d8]'
                              : 'hover:bg-[#142a42]'
                          }`}
                        >
                          <td className="px-2 py-1 text-slate-400 whitespace-nowrap">{row.timeshift}</td>
                          <td className="px-2 py-1 text-slate-300 font-semibold whitespace-nowrap">{row.type}</td>
                          <td className="px-2 py-1 font-bold text-cyan-300 select-all truncate max-w-[190px]" title={row.query}>
                            {row.query}
                          </td>
                          <td className="px-2 py-1 select-all text-white truncate max-w-[130px]" title={row.answer}>
                            {row.answer}
                          </td>
                          <td className="px-2 py-1 text-[#00d68f] font-bold whitespace-nowrap">{row.status}</td>
                          <td className="px-2 py-1 text-center whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(row.query);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[9.5px] cursor-pointer transition-colors whitespace-nowrap"
                              title="Send domain query to CyberChef"
                            >
                              Chef
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'threats' && (
                <table className="net-dense-table w-full text-left font-mono text-[10.5px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[9.5px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="px-2 py-1.5 w-16">Time</th>
                      <th className="px-2 py-1.5 w-24">Class</th>
                      <th className="px-2 py-1.5 w-14">PID</th>
                      <th className="px-2 py-1.5 w-24">Process</th>
                      <th className="px-2 py-1.5">Alert / Message</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {threatRows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      threatRows.map((row, i) => (
                        <tr
                          key={i}
                          onClick={() => setSelectedSink(row.sink)}
                          className={`transition-colors cursor-pointer ${
                            selectedSink?.id === row.sink.id
                              ? 'bg-[#18395f] border-l-2 border-[#00b4d8]'
                              : 'hover:bg-[#142a42]'
                          }`}
                        >
                          <td className="px-2 py-1 text-slate-400 whitespace-nowrap">{row.timeshift}</td>
                          <td className="px-2 py-1 whitespace-nowrap">
                            <span className="bg-[#e74c3c] text-white px-1.5 py-0.5 rounded text-[9.5px] font-bold">
                              {row.classification}
                            </span>
                          </td>
                          <td className="px-2 py-1 text-cyan-400 whitespace-nowrap">{row.pid}</td>
                          <td className="px-2 py-1 text-white truncate max-w-[96px]" title={row.process}>{row.process}</td>
                          <td className="px-2 py-1 text-rose-300 truncate max-w-[260px]" title={row.message}>{row.message}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}
            </div>
            )}

            {/* Slide-over HTTP & C2 Stream Inspector Drawer */}
            {selectedSink && (
              <div
                id="http-inspector-drawer"
                className="absolute inset-0 z-30 bg-[#071320] flex flex-col border-t border-[#143554] shadow-2xl overflow-hidden animate-in fade-in duration-150"
              >
                {/* 1. Header Strip */}
                <div className="h-10 bg-[#0a1c2e] border-b border-[#143554] px-3 flex items-center justify-between gap-2 shrink-0">
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    {/* Method Badge */}
                    {(() => {
                      const { label, badgeClass } = getMethodBadge(selectedSink);
                      return (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeClass} shrink-0`}>
                          {label}
                        </span>
                      );
                    })()}

                    {/* Full URL & Copy Button */}
                    <div className="flex items-center gap-1.5 min-w-0 flex-1">
                      <span
                        className="font-mono text-xs text-slate-100 font-semibold truncate select-all"
                        title={normalizeUrl(selectedSink)}
                      >
                        {normalizeUrl(selectedSink)}
                      </span>
                      <button
                        id="btn-copy-http-url"
                        onClick={(e) => {
                          e.stopPropagation();
                          navigator.clipboard.writeText(normalizeUrl(selectedSink));
                          showToast('URL copied to clipboard');
                        }}
                        className="p-1 rounded hover:bg-white/10 text-slate-400 hover:text-white transition cursor-pointer shrink-0"
                        title="Copy full URL"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    {/* Status Badge */}
                    {(() => {
                      const { label, badgeClass } = getStatusBadge(selectedSink);
                      return (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeClass} shrink-0`}>
                          {label}
                        </span>
                      );
                    })()}

                    {/* Metadata Pills */}
                    <div className="hidden sm:flex items-center gap-1.5 text-[10px] font-mono text-slate-400 shrink-0">
                      <span className="bg-[#12283e] px-1.5 py-0.5 rounded border border-[#1b3d5e]">
                        T+{selectedSink.relative_sec.toFixed(2)}s
                      </span>
                      <span
                        className="bg-[#12283e] text-cyan-400 px-1.5 py-0.5 rounded border border-[#1b3d5e] cursor-pointer hover:underline"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (onSelectPid && selectedSink.pid) onSelectPid(selectedSink.pid);
                        }}
                        title="Filter by this PID"
                      >
                        PID {selectedSink.pid}
                      </span>
                      <span className="bg-[#12283e] text-slate-200 px-1.5 py-0.5 rounded border border-[#1b3d5e] truncate max-w-[110px]">
                        {selectedSink.process_name || session.sample?.name || 'target'}
                      </span>
                      <span className="bg-[#12283e] text-slate-300 px-1.5 py-0.5 rounded border border-[#1b3d5e]">
                        {selectedSink.bytes} B
                      </span>
                    </div>
                  </div>

                  {/* Close Button */}
                  <button
                    id="btn-close-http-inspector"
                    onClick={() => setSelectedSink(null)}
                    className="p-1 text-slate-400 hover:text-white hover:bg-white/10 rounded transition cursor-pointer shrink-0 ml-2"
                    title="Close Inspector (Esc)"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                {/* 2. TLS & JA3 Fingerprint Bar (if TLS decrypted) */}
                {(selectedSink.tls_decrypted || selectedSink.type === 'https') && (
                  <div className="bg-[#0b243b]/90 border-b border-cyan-800/40 px-3 py-1.5 flex flex-wrap items-center justify-between text-[11px] font-mono gap-2 shrink-0">
                    <div className="flex items-center gap-2">
                      <span className="flex items-center gap-1 text-emerald-400 font-bold bg-emerald-950/60 border border-emerald-500/40 px-2 py-0.5 rounded text-[10px]">
                        <Unlock className="w-3 h-3 text-emerald-400" />
                        <span>Decrypted by MitM Proxy</span>
                      </span>
                      <span className="text-slate-300">
                        SNI: <strong className="text-white">{selectedSink.sni || 'N/A'}</strong>
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-slate-400">JA3:</span>
                      <span
                        className="text-cyan-300 bg-cyan-950/40 border border-cyan-800/40 px-1.5 py-0.5 rounded text-[10px] truncate max-w-[200px] select-all cursor-pointer hover:border-cyan-500"
                        title={`Full JA3: ${selectedSink.ja3_string || selectedSink.ja3 || 'N/A'}`}
                        onClick={() => {
                          if (selectedSink.ja3) {
                            navigator.clipboard.writeText(selectedSink.ja3);
                            showToast('JA3 fingerprint copied');
                          }
                        }}
                      >
                        {selectedSink.ja3 || 'N/A'}
                      </span>
                    </div>
                  </div>
                )}

                {/* 3. Suricata IDS Alerts Card (if present) */}
                {selectedSink.ids_alerts && selectedSink.ids_alerts.length > 0 && (
                  <div className="bg-rose-950/30 border-b border-rose-800/50 px-3 py-2 flex flex-col gap-1.5 shrink-0">
                    <div className="flex items-center gap-2 text-rose-300 font-bold text-xs">
                      <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
                      <span>Suricata IDS Alert Triggered ({selectedSink.ids_alerts.length})</span>
                    </div>
                    {selectedSink.ids_alerts.map((alt, idx) => (
                      <div key={idx} className="bg-rose-900/20 border border-rose-700/40 rounded p-2 text-xs flex flex-col gap-1 font-mono">
                        <div className="flex items-center justify-between">
                          <span className="text-rose-200 font-bold font-sans">{alt.name}</span>
                          <span className="text-[10px] bg-rose-500/20 text-rose-300 border border-rose-500/30 px-1.5 py-0.5 rounded">
                            SID: {alt.sid}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 text-[10px] text-slate-300">
                          <span className="bg-rose-950 px-1.5 py-0.5 rounded text-rose-300 font-bold uppercase">
                            {alt.severity || 'HIGH'}
                          </span>
                          <span>Category: <strong className="text-white">{alt.category}</strong></span>
                          {alt.cve && (
                            <span className="bg-amber-950/80 text-amber-300 border border-amber-500/40 px-1.5 py-0.5 rounded">
                              {alt.cve}
                            </span>
                          )}
                        </div>
                        {alt.pattern && (
                          <div className="text-[10px] text-slate-400 bg-black/40 px-2 py-1 rounded select-all font-mono">
                            Pattern: {alt.pattern}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {/* 4. Drawer Main Tabs & Sub-Tabs */}
                <div className="h-9 bg-[#091624] border-b border-[#143554] px-3 flex items-center justify-between text-xs shrink-0">
                  <div className="flex items-center gap-2">
                    <button
                      id="tab-drawer-request"
                      onClick={() => setSinkDrawerTab('request')}
                      className={`flex items-center gap-1.5 px-3 py-1 font-semibold rounded text-xs transition cursor-pointer ${
                        sinkDrawerTab === 'request'
                          ? 'bg-[#18395f] text-cyan-300 border border-[#23538a]'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      <span>📤 Request</span>
                      <span className="text-[10px] font-mono bg-white/10 px-1 rounded">
                        {Object.keys(selectedSink.headers || {}).length}
                      </span>
                    </button>

                    <button
                      id="tab-drawer-response"
                      onClick={() => setSinkDrawerTab('response')}
                      className={`flex items-center gap-1.5 px-3 py-1 font-semibold rounded text-xs transition cursor-pointer ${
                        sinkDrawerTab === 'response'
                          ? 'bg-[#18395f] text-cyan-300 border border-[#23538a]'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      <span>📥 Response</span>
                      <span className="text-[10px] font-mono bg-white/10 px-1 rounded">
                        {selectedSink.response_body ? 'Body' : 'OK'}
                      </span>
                    </button>

                    <button
                      id="tab-drawer-mock-c2"
                      onClick={() => setSinkDrawerTab('mock_c2')}
                      className={`flex items-center gap-1.5 px-3 py-1 font-semibold rounded text-xs transition cursor-pointer ${
                        sinkDrawerTab === 'mock_c2'
                          ? 'bg-amber-950/60 text-amber-300 border border-amber-500/50'
                          : 'text-amber-400/80 hover:text-amber-200'
                      }`}
                    >
                      <span>👻 Mock C2</span>
                      <span className="text-[10px] font-mono bg-amber-500/20 px-1 rounded">
                        Active
                      </span>
                    </button>

                    {selectedSink.ids_alerts && selectedSink.ids_alerts.length > 0 && (
                      <button
                        id="tab-drawer-ids"
                        onClick={() => setSinkDrawerTab('ids')}
                        className={`flex items-center gap-1.5 px-3 py-1 font-semibold rounded text-xs transition cursor-pointer ${
                          sinkDrawerTab === 'ids'
                            ? 'bg-rose-950/60 text-rose-300 border border-rose-600/50'
                            : 'text-rose-400/70 hover:text-rose-200'
                        }`}
                      >
                        <span>🚨 IDS Alerts</span>
                        <span className="text-[10px] font-mono bg-rose-500/20 px-1 rounded">
                          {selectedSink.ids_alerts.length}
                        </span>
                      </button>
                    )}
                  </div>

                  {/* Actions Toolbar */}
                  <div className="flex items-center gap-2">
                    <button
                      id="btn-sinkhole-c2"
                      onClick={() => handleSinkholeIndicator()}
                      className="flex items-center gap-1 px-2.5 py-1 rounded bg-amber-900/60 hover:bg-amber-800/80 text-amber-300 border border-amber-600/50 text-xs font-mono font-medium transition cursor-pointer"
                      title="Sinkhole this C2 domain/IP into Ghost C2 synthetic responder"
                    >
                      <span>🔀</span>
                      <span>Sinkhole to Ghost C2</span>
                    </button>
                    {sinkDrawerTab === 'request' && (
                      <>
                        <button
                          id="btn-cyberchef-request"
                          onClick={() => {
                            const payload = selectedSink.request_body || normalizeUrl(selectedSink);
                            if (sendPayloadToCyberChef) sendPayloadToCyberChef(payload);
                            if (onOpenCyberChef) onOpenCyberChef(payload);
                            showToast('⚡ Sent Request to CyberChef');
                          }}
                          className="flex items-center gap-1 px-2.5 py-1 rounded bg-[#153454] hover:bg-[#1d4773] text-cyan-300 border border-[#235182] text-xs font-mono font-medium transition cursor-pointer"
                          title="Open CyberChef with request body"
                        >
                          <Zap className="w-3.5 h-3.5 text-amber-400" />
                          <span>Send Request to CyberChef</span>
                        </button>

                        <button
                          id="btn-copy-curl"
                          onClick={() => {
                            navigator.clipboard.writeText(generateCurl(selectedSink));
                            showToast('📋 Copied as cURL');
                          }}
                          className="flex items-center gap-1 px-2.5 py-1 rounded bg-[#153454] hover:bg-[#1d4773] text-slate-200 border border-[#235182] text-xs font-mono font-medium transition cursor-pointer"
                          title="Copy cURL command"
                        >
                          <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                          <span>Copy as cURL</span>
                        </button>
                      </>
                    )}

                    {sinkDrawerTab === 'response' && (
                      <>
                        <button
                          id="btn-cyberchef-response"
                          onClick={() => {
                            const payload = selectedSink.response_body || selectedSink.response || '';
                            if (sendPayloadToCyberChef) sendPayloadToCyberChef(payload);
                            if (onOpenCyberChef) onOpenCyberChef(payload);
                            showToast('⚡ Sent Response to CyberChef');
                          }}
                          className="flex items-center gap-1 px-2.5 py-1 rounded bg-[#153454] hover:bg-[#1d4773] text-cyan-300 border border-[#235182] text-xs font-mono font-medium transition cursor-pointer"
                          title="Open CyberChef with response body"
                        >
                          <Zap className="w-3.5 h-3.5 text-amber-400" />
                          <span>Send Response to CyberChef</span>
                        </button>

                        <button
                          id="btn-download-response-body"
                          onClick={() => downloadResponseBody(selectedSink)}
                          className="flex items-center gap-1 px-2.5 py-1 rounded bg-[#153454] hover:bg-[#1d4773] text-slate-200 border border-[#235182] text-xs font-mono font-medium transition cursor-pointer"
                          title="Download response body file"
                        >
                          <Download className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Download Response Body</span>
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {/* 5. Sub-Navigation (Headers vs Decrypted Body vs Raw) */}
                {sinkDrawerTab === 'request' && (
                  <div className="h-8 bg-[#071320] border-b border-[#143554] px-3 flex items-center justify-between text-xs shrink-0">
                    <div className="flex items-center gap-2">
                      <button
                        id="tab-req-headers"
                        onClick={() => setSinkSubTab('headers')}
                        className={`px-2 py-0.5 rounded text-xs font-mono transition cursor-pointer ${
                          sinkSubTab === 'headers' ? 'bg-[#183a61] text-white font-bold' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        📋 Headers ({Object.keys(selectedSink.headers || {}).length})
                      </button>
                      <button
                        id="tab-req-body"
                        onClick={() => setSinkSubTab('body')}
                        className={`px-2 py-0.5 rounded text-xs font-mono transition cursor-pointer ${
                          sinkSubTab === 'body' ? 'bg-[#183a61] text-white font-bold' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        📄 Decrypted Body {selectedSink.request_body ? `(${selectedSink.request_body.length} B)` : ''}
                      </button>
                      <button
                        id="tab-req-raw"
                        onClick={() => setSinkSubTab('raw')}
                        className={`px-2 py-0.5 rounded text-xs font-mono transition cursor-pointer ${
                          sinkSubTab === 'raw' ? 'bg-[#183a61] text-white font-bold' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        🔠 Raw HTTP
                      </button>
                    </div>

                    {sinkSubTab === 'body' && selectedSink.request_body && (
                      <div className="flex items-center gap-1 bg-[#0d2137] border border-[#1b436e] rounded p-0.5 text-[10px] font-mono">
                        <button
                          onClick={() => setBodyFormat('pretty')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'pretty' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Pretty JSON
                        </button>
                        <button
                          onClick={() => setBodyFormat('raw')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'raw' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Raw Text
                        </button>
                        <button
                          onClick={() => setBodyFormat('hex')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'hex' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Hex View
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {sinkDrawerTab === 'response' && (
                  <div className="h-8 bg-[#071320] border-b border-[#143554] px-3 flex items-center justify-between text-xs shrink-0">
                    <div className="flex items-center gap-2">
                      <button
                        id="tab-resp-headers"
                        onClick={() => setSinkRespSubTab('headers')}
                        className={`px-2 py-0.5 rounded text-xs font-mono transition cursor-pointer ${
                          sinkRespSubTab === 'headers' ? 'bg-[#183a61] text-white font-bold' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        📋 Headers ({Object.keys(selectedSink.response_headers || {}).length})
                      </button>
                      <button
                        id="tab-resp-body"
                        onClick={() => setSinkRespSubTab('body')}
                        className={`px-2 py-0.5 rounded text-xs font-mono transition cursor-pointer ${
                          sinkRespSubTab === 'body' ? 'bg-[#183a61] text-white font-bold' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        📄 Decrypted Response {selectedSink.response_body ? `(${selectedSink.response_body.length} B)` : ''}
                      </button>
                    </div>

                    {sinkRespSubTab === 'body' && selectedSink.response_body && (
                      <div className="flex items-center gap-1 bg-[#0d2137] border border-[#1b436e] rounded p-0.5 text-[10px] font-mono">
                        <button
                          onClick={() => setBodyFormat('pretty')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'pretty' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Pretty JSON
                        </button>
                        <button
                          onClick={() => setBodyFormat('raw')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'raw' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Raw Text
                        </button>
                        <button
                          onClick={() => setBodyFormat('hex')}
                          className={`px-2 py-0.5 rounded ${bodyFormat === 'hex' ? 'bg-cyan-600 text-white font-bold' : 'text-slate-400 hover:text-white'}`}
                        >
                          Hex View
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* 6. Main Tab Content Display */}
                <div className="flex-1 overflow-y-auto p-3 font-mono text-xs">
                  {/* REQUEST TAB */}
                  {sinkDrawerTab === 'request' && (
                    <>
                      {/* Headers Sub-Tab */}
                      {sinkSubTab === 'headers' && (
                        <div className="border border-[#143554] rounded bg-[#091827] overflow-hidden">
                          <table className="w-full text-left text-xs border-collapse">
                            <thead className="bg-[#0e2338] text-slate-400 text-[10px] uppercase border-b border-[#143554]">
                              <tr>
                                <th className="p-2 w-1/3">Header Name</th>
                                <th className="p-2">Header Value</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-white/5 text-slate-300">
                              {Object.entries(selectedSink.headers || {}).length === 0 ? (
                                <tr>
                                  <td colSpan={2} className="p-4 text-center text-slate-400 font-sans">
                                    No headers recorded for this transaction.
                                  </td>
                                </tr>
                              ) : (
                                Object.entries(selectedSink.headers || {}).map(([k, v], idx) => (
                                  <tr key={idx} className="hover:bg-white/5 group">
                                    <td className="p-2 font-bold text-cyan-400">{k}</td>
                                    <td className="p-2 select-all flex items-center justify-between gap-2">
                                      <span className="truncate">{v}</span>
                                      <button
                                        onClick={() => {
                                          navigator.clipboard.writeText(v);
                                          showToast(`Copied ${k}`);
                                        }}
                                        className="opacity-0 group-hover:opacity-100 p-1 hover:text-white text-slate-400 cursor-pointer"
                                        title="Copy value"
                                      >
                                        <Copy className="w-3 h-3" />
                                      </button>
                                    </td>
                                  </tr>
                                ))
                              )}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {/* Body Sub-Tab */}
                      {sinkSubTab === 'body' && (
                        <div className="flex flex-col gap-2 h-full">
                          {!selectedSink.request_body ? (
                            <div className="flex-1 flex flex-col items-center justify-center p-8 text-slate-400 font-sans text-center bg-[#091827] border border-[#143554] rounded">
                              <FileCode className="w-8 h-8 text-slate-500 mb-2" />
                              <p className="font-semibold text-slate-300">No request body sent with this transaction.</p>
                              <p className="text-xs text-slate-500 mt-1">
                                GET requests and lightweight beacons typically do not transmit payload data in the HTTP body.
                              </p>
                            </div>
                          ) : bodyFormat === 'hex' ? (
                            <div className="border border-[#143554] rounded bg-[#050e18] p-2 overflow-x-auto">
                              <table className="w-full text-left font-mono text-[11px] border-collapse">
                                <thead className="text-slate-500 text-[10px] border-b border-white/5">
                                  <tr>
                                    <th className="py-1 px-2 w-20">Offset</th>
                                    <th className="py-1 px-2">Hex Bytes (16 bytes/row)</th>
                                    <th className="py-1 px-2 w-44">ASCII</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-white/5">
                                  {formatHexView(selectedSink.request_body).map((line, idx) => (
                                    <tr key={idx} className="hover:bg-white/5">
                                      <td className="py-0.5 px-2 text-cyan-500">{line.offset}</td>
                                      <td className="py-0.5 px-2 text-slate-200 tracking-wider select-all">{line.hex}</td>
                                      <td className="py-0.5 px-2 text-emerald-300 tracking-wider select-all">{line.ascii}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          ) : (
                            <pre className="border border-[#143554] rounded bg-[#050e18] p-3 text-cyan-200 whitespace-pre-wrap break-all select-all overflow-y-auto max-h-[350px]">
                              {formatPrettyJson(selectedSink.request_body)}
                            </pre>
                          )}
                        </div>
                      )}

                      {/* Raw HTTP Sub-Tab */}
                      {sinkSubTab === 'raw' && (
                        <pre className="border border-[#143554] rounded bg-[#050e18] p-3 text-slate-200 whitespace-pre-wrap break-all select-all overflow-y-auto max-h-[350px]">
                          {generateRawHttp(selectedSink)}
                        </pre>
                      )}
                    </>
                  )}

                  {/* RESPONSE TAB */}
                  {sinkDrawerTab === 'response' && (
                    <>
                      {sinkRespSubTab === 'headers' && (
                        <div className="border border-[#143554] rounded bg-[#091827] overflow-hidden">
                          <table className="w-full text-left text-xs border-collapse">
                            <thead className="bg-[#0e2338] text-slate-400 text-[10px] uppercase border-b border-[#143554]">
                              <tr>
                                <th className="p-2 w-1/3">Header Name</th>
                                <th className="p-2">Header Value</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-white/5 text-slate-300">
                              {Object.entries(selectedSink.response_headers || {}).length === 0 ? (
                                <tr>
                                  <td colSpan={2} className="p-4 text-center text-slate-400 font-sans">
                                    No response headers recorded for this transaction.
                                  </td>
                                </tr>
                              ) : (
                                Object.entries(selectedSink.response_headers || {}).map(([k, v], idx) => (
                                  <tr key={idx} className="hover:bg-white/5 group">
                                    <td className="p-2 font-bold text-cyan-400">{k}</td>
                                    <td className="p-2 select-all flex items-center justify-between gap-2">
                                      <span className="truncate">{v}</span>
                                      <button
                                        onClick={() => {
                                          navigator.clipboard.writeText(v);
                                          showToast(`Copied ${k}`);
                                        }}
                                        className="opacity-0 group-hover:opacity-100 p-1 hover:text-white text-slate-400 cursor-pointer"
                                        title="Copy value"
                                      >
                                        <Copy className="w-3 h-3" />
                                      </button>
                                    </td>
                                  </tr>
                                ))
                              )}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {sinkRespSubTab === 'body' && (
                        <div className="flex flex-col gap-2 h-full">
                          {!selectedSink.response_body ? (
                            <div className="flex-1 flex flex-col items-center justify-center p-8 text-slate-400 font-sans text-center bg-[#091827] border border-[#143554] rounded">
                              <FileCode className="w-8 h-8 text-slate-500 mb-2" />
                              <p className="font-semibold text-slate-300">No decrypted response body recorded.</p>
                              <p className="text-xs text-slate-500 mt-1">
                                Response summary: {selectedSink.response || '200 OK'}
                              </p>
                            </div>
                          ) : bodyFormat === 'hex' ? (
                            <div className="border border-[#143554] rounded bg-[#050e18] p-2 overflow-x-auto">
                              <table className="w-full text-left font-mono text-[11px] border-collapse">
                                <thead className="text-slate-500 text-[10px] border-b border-white/5">
                                  <tr>
                                    <th className="py-1 px-2 w-20">Offset</th>
                                    <th className="py-1 px-2">Hex Bytes (16 bytes/row)</th>
                                    <th className="py-1 px-2 w-44">ASCII</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-white/5">
                                  {formatHexView(selectedSink.response_body).map((line, idx) => (
                                    <tr key={idx} className="hover:bg-white/5">
                                      <td className="py-0.5 px-2 text-cyan-500">{line.offset}</td>
                                      <td className="py-0.5 px-2 text-slate-200 tracking-wider select-all">{line.hex}</td>
                                      <td className="py-0.5 px-2 text-emerald-300 tracking-wider select-all">{line.ascii}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          ) : (
                            <pre className="border border-[#143554] rounded bg-[#050e18] p-3 text-emerald-300 whitespace-pre-wrap break-all select-all overflow-y-auto max-h-[350px]">
                              {formatPrettyJson(selectedSink.response_body)}
                            </pre>
                          )}
                        </div>
                      )}
                    </>
                  )}

                  {/* IDS ALERTS TAB */}
                  {sinkDrawerTab === 'ids' && (
                    <div className="flex flex-col gap-2">
                      {selectedSink.ids_alerts && selectedSink.ids_alerts.length > 0 ? (
                        selectedSink.ids_alerts.map((alt, idx) => (
                          <div key={idx} className="bg-rose-950/20 border border-rose-700/50 rounded p-3 flex flex-col gap-2">
                            <div className="flex items-center justify-between">
                              <span className="text-sm font-bold text-rose-300">{alt.name}</span>
                              <span className="bg-rose-500/20 text-rose-300 border border-rose-500/30 px-2 py-0.5 rounded text-xs">
                                SID {alt.sid}
                              </span>
                            </div>
                            <div className="grid grid-cols-2 gap-2 text-xs">
                              <div>Severity: <strong className="text-rose-400 uppercase">{alt.severity}</strong></div>
                              <div>Category: <strong className="text-white">{alt.category}</strong></div>
                              {alt.cve && <div>CVE: <strong className="text-amber-300">{alt.cve}</strong></div>}
                              {alt.mitre_technique && <div>MITRE ATT&CK: <strong className="text-cyan-300">{alt.mitre_technique}</strong></div>}
                            </div>
                            {alt.pattern && (
                              <div className="text-xs text-slate-300 bg-black/40 p-2 rounded">
                                Rule Pattern: <code>{alt.pattern}</code>
                              </div>
                            )}
                            {alt.evidence && (
                              <div className="text-xs text-slate-300 bg-black/40 p-2 rounded">
                                Matched Evidence: <code>{alt.evidence}</code>
                              </div>
                            )}
                          </div>
                        ))
                      ) : (
                        <div className="text-center p-8 text-slate-400">No IDS alerts triggered for this transaction.</div>
                      )}
                    </div>
                  )}

                  {/* MOCK C2 RESPONDER TAB */}
                  {sinkDrawerTab === 'mock_c2' && (
                    <div className="flex flex-col gap-3 p-1">
                      <div className="bg-[#050e18] border border-amber-500/30 rounded p-3 flex flex-col gap-3">
                        <div className="flex items-center justify-between border-b border-amber-500/20 pb-2">
                          <div className="flex items-center gap-2">
                            <span className="text-amber-400 font-bold text-xs flex items-center gap-1 font-mono">
                              <span>👻</span>
                              <span>Ghost C2 Autonomous Mirage Engine</span>
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 text-[10px] font-mono">
                              Stream: {selectedSink.id}
                            </span>
                          </div>
                          <span className="text-slate-400 text-[11px] font-mono">
                            Target: <span className="text-white font-bold">{selectedSink.headers?.['host'] || selectedSink.headers?.['Host'] || selectedSink.sni || selectedSink.request}</span>
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-3 text-xs">
                          <div>
                            <label className="text-slate-400 text-[11px] block mb-1 font-mono">HTTP Status Code</label>
                            <select
                              value={mockStatusCode}
                              onChange={(e) => setMockStatusCode(Number(e.target.value))}
                              className="w-full bg-[#0a1827] border border-[#1b3d62] text-slate-200 rounded px-2.5 py-1 text-xs font-mono"
                            >
                              <option value={200}>200 OK</option>
                              <option value={201}>201 Created</option>
                              <option value={204}>204 No Content</option>
                              <option value={400}>400 Bad Request</option>
                              <option value={403}>403 Forbidden</option>
                              <option value={404}>404 Not Found</option>
                              <option value={500}>500 Internal Error</option>
                            </select>
                          </div>
                          <div>
                            <label className="text-slate-400 text-[11px] block mb-1 font-mono">Content-Type</label>
                            <select
                              value={mockContentType}
                              onChange={(e) => setMockContentType(e.target.value)}
                              className="w-full bg-[#0a1827] border border-[#1b3d62] text-slate-200 rounded px-2.5 py-1 text-xs font-mono"
                            >
                              <option value="application/octet-stream">application/octet-stream (Binary/ACK)</option>
                              <option value="text/plain">text/plain</option>
                              <option value="application/json">application/json</option>
                              <option value="text/html">text/html</option>
                            </select>
                          </div>
                        </div>

                        <div>
                          <label className="text-slate-400 text-[11px] block mb-1 font-mono">
                            Synthetic Response Payload (Injected into Malware C2 Socket)
                          </label>
                          <textarea
                            value={mockBody}
                            onChange={(e) => setMockBody(e.target.value)}
                            rows={5}
                            placeholder="Type raw commands, beacon tokens, or binary payloads..."
                            className="w-full bg-[#030910] border border-[#143554] text-emerald-400 font-mono text-xs p-2.5 rounded resize-none focus:outline-none focus:border-cyan-500"
                          />
                        </div>

                        <div className="flex items-center justify-between pt-1">
                          <span className="text-[11px] text-slate-500 font-mono">
                            Payload size: {mockBody.length} bytes · Mirage responder active
                          </span>
                          <button
                            type="button"
                            id="btn-send-mock-c2"
                            disabled={isSendingMock}
                            onClick={handleSendMockC2}
                            className="px-3 py-1.5 rounded bg-gradient-to-r from-amber-600 to-amber-500 hover:from-amber-500 hover:to-amber-400 text-black font-bold text-xs cursor-pointer transition-all shadow-[0_0_12px_rgba(245,158,11,0.4)] flex items-center gap-1.5"
                          >
                            <span>🚀</span>
                            <span>Send to Guest Socket</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 2: DROPPED & MODIFIED FILES */}
        {activeDeckTab === 'files' && (
          <div id="deck-files-panel" className="flex-1 flex flex-col overflow-hidden bg-[#0c1b2c]">
            <div className="net-tabs-bar h-8 bg-[#091522] border-b border-[#143554] px-3 flex items-center justify-between text-xs flex-shrink-0">
              <div className="flex items-center gap-2">
                <span className="font-bold text-white text-xs">📁 Dropped & Modified Artifacts</span>
                <span className="net-count-pill font-mono text-[10px] bg-[#00b4d8]/20 text-[#00b4d8] px-2 py-0.5 rounded-full">
                  {droppedFiles.length} Files Detected
                </span>
              </div>
              <button
                onClick={async () => {
                  if (session.id === 'standby' || droppedFiles.length === 0) {
                    showToast('No session artifacts available for download');
                    return;
                  }
                  const target = droppedFiles[0];
                  const url = `/api/v1/sessions/${session.id}/artifacts/${encodeURIComponent(target.path.replace(/^\/+/, ''))}`;
                  try {
                    const resp = await fetch(url);
                    if (!resp.ok) {
                      showToast(`Artifact storage unavailable (HTTP ${resp.status})`);
                      return;
                    }
                    const blob = await resp.blob();
                    const blobUrl = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = blobUrl;
                    a.download = `${target.name}.malware`;
                    a.click();
                    URL.revokeObjectURL(blobUrl);
                    showToast(`Downloaded ${target.name}.malware`);
                  } catch {
                    showToast('Failed to download artifact from backend');
                  }
                }}
                className="px-2 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-white text-[10px] font-mono rounded cursor-pointer transition-colors"
              >
                ⬇ Export Artifacts
              </button>
            </div>

            <div className="net-table-container flex-1 overflow-y-auto overflow-x-hidden">
              <table className="w-full text-left font-mono text-[11px] border-collapse">
                <thead className="bg-[#081422] text-[#799ab8] text-[9.5px] uppercase sticky top-0 z-10 border-b border-[#143554]">
                  <tr>
                    <th className="px-2 py-2">File & Size</th>
                    <th className="px-2 py-2">Target Path</th>
                    <th className="px-2 py-2 w-20">SHA-256</th>
                    <th className="px-2 py-2 w-24">Verdict</th>
                    <th className="px-2 py-2 w-40 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {droppedFiles.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="p-8 text-center text-xs text-slate-400 font-mono">
                        No dropped files or artifacts recorded
                      </td>
                    </tr>
                  ) : (
                    droppedFiles.map((file, i) => {
                      const isExec = Boolean(
                        /\.(exe|dll|elf|bin|sh|ps1|bat|py|vbs|js)$/i.test(file.name) ||
                        /\.(exe|dll|elf|bin|sh|ps1|bat|py|vbs|js)$/i.test(file.path)
                      );
                      return (
                        <tr key={i} className="hover:bg-[#142a42] transition-colors">
                          <td className="px-2 py-1.5 max-w-[140px]">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="shrink-0 text-xs">{file.icon}</span>
                              <span className="font-bold text-white truncate" title={file.name}>{file.name}</span>
                            </div>
                            <div className="text-[9.5px] text-slate-400 tabular-nums">{file.size}</div>
                          </td>
                          <td className="px-2 py-1.5 text-[#79a6cb] truncate max-w-[155px]" title={file.path}>
                            {file.path}
                          </td>
                          <td className="px-2 py-1.5 font-mono text-[10px] text-slate-400 whitespace-nowrap">
                            {file.sha256 && file.sha256 !== 'N/A' ? (
                              <span
                                onClick={() => {
                                  navigator.clipboard.writeText(file.sha256);
                                  showToast(`Copied SHA-256: ${file.sha256.slice(0, 12)}...`);
                                }}
                                className="hover:text-cyan-300 text-cyan-400/80 cursor-pointer underline tabular-nums"
                                title={`Click to copy SHA-256: ${file.sha256}`}
                              >
                                {file.sha256.slice(0, 8)}…
                              </span>
                            ) : (
                              <span className="text-slate-600">N/A</span>
                            )}
                          </td>
                          <td className="px-2 py-1.5 whitespace-nowrap">
                            <span
                              className="px-1.5 py-0.5 rounded text-[9.5px] font-bold"
                              style={{
                                background: `${file.threatColor}25`,
                                color: file.threatColor,
                              }}
                            >
                              {file.threat}
                            </span>
                          </td>
                          <td className="px-2 py-1.5 text-right whitespace-nowrap">
                            <div className="flex items-center justify-end gap-1">
                              {isExec && (
                                <button
                                  id={`btn-detonate-child-${i}`}
                                  onClick={() => handleDetonateChild(file.path, file.name)}
                                  className="px-1.5 py-0.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-[9.5px] rounded cursor-pointer transition-colors shadow-sm shrink-0"
                                  title={`Detonate ${file.name} in a new chained COW sandbox`}
                                >
                                  Detonate
                                </button>
                              )}
                              <button
                                id={`btn-carve-defanged-${i}`}
                                onClick={() => handleCarveDefanged(file.path, file.name)}
                                className="px-1.5 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-cyan-200 text-[9.5px] font-mono rounded cursor-pointer transition-colors shrink-0"
                                title="Download defanged as .malware with execution bits stripped"
                              >
                                Carve
                              </button>
                              <button
                                id={`btn-cyberchef-artifact-${i}`}
                                onClick={() => {
                                  const targetPayload = file.sha256 !== 'N/A' ? file.sha256 : file.path;
                                  if (onOpenCyberChef) onOpenCyberChef(targetPayload);
                                  else if (sendPayloadToCyberChef) sendPayloadToCyberChef(targetPayload);
                                  showToast(`Sent ${file.name} to CyberChef`);
                                }}
                                className="px-1.5 py-0.5 bg-[#00b4d8]/20 hover:bg-[#00b4d8]/30 border border-[#00b4d8]/40 text-[#00b4d8] text-[9.5px] font-bold rounded cursor-pointer transition-colors shrink-0"
                                title="Open payload/hash in CyberChef"
                              >
                                Chef
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 3: HYPERVISOR & VIRTIO DEBUG LOG */}
        {activeDeckTab === 'debug' && (
          <div id="deck-debug-panel" className="flex-1 flex flex-col overflow-hidden bg-[#071524]">
            <div className="net-tabs-bar h-8 bg-[#091522] border-b border-[#143554] px-3 flex items-center justify-between text-xs flex-shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <span className={`w-2 h-2 rounded-full shrink-0 ${events.length > 0 ? 'bg-[#2ecc71] animate-pulse' : 'bg-slate-500'}`}></span>
                <span className="font-bold text-white text-xs truncate">Hypervisor Serial & VirtIO Netlink Stream</span>
              </div>
              <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400 shrink-0">
                <span className="text-[#00b4d8]">{session.id === 'standby' ? 'Standby' : `Session ${session.id}`}</span>
                <span>·</span>
                <span>
                  {session.networkMode === 'controlled_egress'
                    ? 'Controlled Egress'
                    : session.isAirGapped
                      ? 'Air-Gapped Bridge'
                      : 'Network Tap'}
                </span>
              </div>
            </div>

            <div
              ref={debugScrollRef}
              className="flex-1 p-3 overflow-y-auto overflow-x-hidden font-mono text-[11px] leading-relaxed text-slate-300 space-y-1 bg-[#040c16] select-text"
            >
              {events.length === 0 ? (
                <div className="text-slate-400 py-4 text-center">
                  {session.id === 'standby'
                    ? '[STANDBY] Waiting for detonation session. No VirtIO serial telemetry events captured.'
                    : `[${session.id}] No VirtIO serial telemetry events captured for this session.`}
                </div>
              ) : (
                <>
                  <div className="text-emerald-400 break-words">
                    [KVM] Session {session.id} · {events.length} VirtIO telemetry event{events.length === 1 ? '' : 's'} · OS: {session.osProfile || 'unknown'}
                  </div>
                  {events.map((ev, idx) => (
                    <div key={idx} className="text-slate-300 break-all">
                      <span className="text-cyan-400">
                        [+{ev.relative_sec.toFixed(2)}s{ev.timestamp_iso ? ` · ${ev.timestamp_iso.split('T')[1]?.slice(0, 8)}` : ''}]
                      </span>{' '}
                      <span className="text-slate-500">[PID {ev.actor?.pid || '?'}]</span>{' '}
                      <span className="text-amber-300">{ev.category.toUpperCase()}</span>:{' '}
                      <span className="text-white">{ev.action}</span>{' '}
                      <span className="text-slate-400">
                        {ev.target?.path || ev.target?.domain || ev.target?.addr || ev.actor?.cmdline || ''}
                      </span>
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Floating Status Toast */}
      {toastMessage && (
        <div className="fixed bottom-16 left-20 z-50 bg-[#081b2e] border border-[#00b4d8] text-white px-3 py-1.5 rounded shadow-2xl font-mono text-xs flex items-center gap-2 animate-fade-in">
          <span className="text-[#00b4d8]">●</span>
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
};

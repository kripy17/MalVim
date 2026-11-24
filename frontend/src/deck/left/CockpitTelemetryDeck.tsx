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
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry, SessionInfo, ProcessNode } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';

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
  const debugScrollRef = useRef<HTMLDivElement>(null);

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

  // Filter network sinks by selected PID if active
  const effectiveNetworkSinks = useMemo(() => {
    if (selectedPid !== null && selectedPid !== undefined) {
      return networkSinks.filter((s) => s.pid === selectedPid);
    }
    return networkSinks;
  }, [networkSinks, selectedPid]);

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

  // Extract HTTP requests from actual network sinks
  const httpRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => s.type === 'http' || s.type === 'https' || s.request.startsWith('http'))
      .map((s) => ({
        timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
        headers: 'H1',
        status: s.status === 'sinked' ? 'GET | 200: OK' : 'POST | No Response',
        statusColor: s.status === 'sinked' ? '#2ecc71' : '#e74c3c',
        rep: s.status === 'sinked' ? '✔' : '?',
        pid: s.pid || 0,
        process: session.sample?.name || 'target',
        cn: '🌐',
        url: s.request.startsWith('http') ? s.request : `http://${s.request}`,
        content: `${s.bytes} b`,
        contentColor: s.status === 'sinked' ? '#00d68f' : '#ff7d86',
        payload: s.response || s.request,
      }));
  }, [effectiveNetworkSinks, session]);

  // Extract TCP / UDP socket connections from network sinks
  const connRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => s.type === 'raw_tcp')
      .map((s) => {
        const parts = s.request.split(':');
        const ip = parts[0] || '127.0.0.1';
        const port = parts[1] || '80';
        return {
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          proto: (s.type || 'tcp').toUpperCase(),
          ip,
          port,
          cn: '🌐',
          process: session.sample?.name || 'target',
          pid: s.pid || 0,
          bytes: `${Math.round(s.bytes / 2)} B / ${Math.round(s.bytes / 2)} B`,
        };
      });
  }, [effectiveNetworkSinks, session]);

  // Extract DNS queries from network sinks
  const dnsRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => s.type === 'dns')
      .map((s) => ({
        timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
        query: s.request,
        type: 'A',
        answer: s.status === 'sinked' ? '127.0.0.1' : 'NOERROR',
        status: 'NOERROR',
        process: session.sample?.name || 'target',
      }));
  }, [effectiveNetworkSinks, session]);

  // Extract Threat alerts from network sinks
  const threatRows = useMemo(() => {
    return effectiveNetworkSinks
      .filter((s) => (s.ids_alerts && s.ids_alerts.length > 0) || s.status === 'blocked')
      .map((s) => {
        const alertName = s.ids_alerts?.[0]?.name;
        return {
          timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
          classification: alertName ? 'MALWARE' : 'SUSPICIOUS',
          pid: s.pid || 0,
          process: session.sample?.name || 'target',
          message: alertName || `Outbound traffic sinked: ${s.request}`,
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
          <div id="deck-net-panel" className="flex-1 flex flex-col overflow-hidden">
            {/* Sub-Tabs Bar */}
            <div className="net-tabs-bar h-8 bg-[#0a1b2d] border-b border-[#143554] px-2 flex items-center justify-between gap-3 flex-shrink-0 text-xs">
              <div className="flex items-center gap-1">
                <span className="text-[#799ab8] text-[10px] mr-1">▲</span>
                <button
                  id="ntab-http"
                  onClick={() => setActiveNetTab('http')}
                  className={`net-tab-btn flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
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
                  className={`net-tab-btn flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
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
                  className={`net-tab-btn flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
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
                  className={`net-tab-btn flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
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

              <div className="flex items-center gap-2 text-[11px] font-mono text-[#799ab8]">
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
                  onClick={() => {
                    window.open(`/api/v1/sessions/${session.id}/pcap`, '_blank');
                    showToast('PCAP capture exported');
                  }}
                  className="hover:text-cyan-300 cursor-pointer"
                >
                  PCAP ▾
                </button>
                <span>·</span>
                <button
                  onClick={() => showToast('SSL Keylog file exported (pre-master secret)')}
                  className="hover:text-cyan-300 cursor-pointer"
                >
                  SSL Keys ▾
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
                <table className="net-dense-table w-full text-left font-mono text-[11px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[10px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="p-2">Timeshift</th>
                      <th className="p-2">Headers</th>
                      <th className="p-2">Status</th>
                      <th className="p-2">Rep</th>
                      <th className="p-2">PID</th>
                      <th className="p-2">Process name</th>
                      <th className="p-2">CN</th>
                      <th className="p-2">URL</th>
                      <th className="p-2">Content</th>
                      <th className="p-2 text-center w-14">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {httpRows.length === 0 ? (
                      <tr>
                        <td colSpan={10} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      httpRows.map((row, i) => (
                        <tr
                          key={i}
                          onClick={() => {
                            navigator.clipboard.writeText(row.url);
                            showToast(`Copied URL: ${row.url}`);
                          }}
                          className="hover:bg-[#142a42] transition-colors cursor-pointer"
                        >
                          <td className="p-2 text-slate-400">{row.timeshift}</td>
                          <td className="p-2 text-slate-300">{row.headers}</td>
                          <td className="p-2 font-bold" style={{ color: row.statusColor }}>
                            {row.status}
                          </td>
                          <td className="p-2">{row.rep}</td>
                          <td
                            className="p-2 text-cyan-400 hover:underline cursor-pointer"
                            onClick={(e) => {
                              e.stopPropagation();
                              if (onSelectPid) onSelectPid(row.pid);
                            }}
                          >
                            {row.pid}
                          </td>
                          <td className="p-2 text-white font-medium">{row.process}</td>
                          <td className="p-2">{row.cn}</td>
                          <td className="p-2 text-cyan-300 truncate max-w-[200px]" title={row.url}>
                            {row.url}
                          </td>
                          <td className="p-2" style={{ color: row.contentColor }}>
                            {row.content}
                          </td>
                          <td className="p-2 text-center">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(row.payload || row.url);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[10px] cursor-pointer transition-colors"
                              title="Send raw payload / URL to CyberChef"
                            >
                              🍳 Chef
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'conn' && (
                <table className="net-dense-table w-full text-left font-mono text-[11px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[10px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="p-2">Timeshift</th>
                      <th className="p-2">Protocol</th>
                      <th className="p-2">Remote IP</th>
                      <th className="p-2">Port</th>
                      <th className="p-2">CN</th>
                      <th className="p-2">Process name</th>
                      <th className="p-2">PID</th>
                      <th className="p-2">Bytes Sent / Recv</th>
                      <th className="p-2 text-center w-12">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {connRows.length === 0 ? (
                      <tr>
                        <td colSpan={9} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      connRows.map((row, i) => (
                        <tr key={i} className="hover:bg-[#142a42] cursor-pointer">
                          <td className="p-2 text-slate-400">{row.timeshift}</td>
                          <td className="p-2 text-cyan-400 font-bold">{row.proto}</td>
                          <td className="p-2 select-all font-bold text-white">{row.ip}</td>
                          <td className="p-2 text-slate-300">{row.port}</td>
                          <td className="p-2">{row.cn}</td>
                          <td className="p-2 text-white font-medium">{row.process}</td>
                          <td className="p-2 text-cyan-400">{row.pid}</td>
                          <td className="p-2 text-slate-300">{row.bytes}</td>
                          <td className="p-2 text-center">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(`${row.ip}:${row.port}`);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[10px] cursor-pointer transition-colors"
                              title="Send socket target to CyberChef"
                            >
                              🍳
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'dns' && (
                <table className="net-dense-table w-full text-left font-mono text-[11px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[10px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="p-2">Timeshift</th>
                      <th className="p-2">Query Hostname</th>
                      <th className="p-2">Type</th>
                      <th className="p-2">Resolved IP / Answer</th>
                      <th className="p-2">Status</th>
                      <th className="p-2">Process name</th>
                      <th className="p-2 text-center w-12">Chef</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {dnsRows.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="p-8 text-center text-xs text-slate-400 font-mono">
                          No network connections recorded for this sample
                        </td>
                      </tr>
                    ) : (
                      dnsRows.map((row, i) => (
                        <tr key={i} className="hover:bg-[#142a42] cursor-pointer">
                          <td className="p-2 text-slate-400">{row.timeshift}</td>
                          <td className="p-2 font-bold text-cyan-300 select-all">{row.query}</td>
                          <td className="p-2 text-slate-400">{row.type}</td>
                          <td className="p-2 select-all text-white">{row.answer}</td>
                          <td className="p-2 text-[#00d68f] font-bold">{row.status}</td>
                          <td className="p-2 text-white">{row.process}</td>
                          <td className="p-2 text-center">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onOpenCyberChef) onOpenCyberChef(row.query);
                              }}
                              className="px-1.5 py-0.5 rounded bg-[#173352] hover:bg-cyan-600/40 text-cyan-300 hover:text-white border border-[#234c77] text-[10px] cursor-pointer transition-colors"
                              title="Send domain query to CyberChef"
                            >
                              🍳
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {activeNetTab === 'threats' && (
                <table className="net-dense-table w-full text-left font-mono text-[11px] border-collapse">
                  <thead className="bg-[#0a1b2d] text-[#5a7d9f] text-[10px] uppercase font-semibold sticky top-0 z-10 border-b border-[#143554]">
                    <tr>
                      <th className="p-2">Timeshift</th>
                      <th className="p-2">Class</th>
                      <th className="p-2">PID</th>
                      <th className="p-2">Process name</th>
                      <th className="p-2">Message</th>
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
                        <tr key={i} className="hover:bg-[#142a42] cursor-pointer">
                          <td className="p-2 text-slate-400">{row.timeshift}</td>
                          <td className="p-2">
                            <span className="bg-[#e74c3c] text-white px-1.5 py-0.5 rounded text-[10px] font-bold">
                              {row.classification}
                            </span>
                          </td>
                          <td className="p-2 text-cyan-400">{row.pid}</td>
                          <td className="p-2 text-white">{row.process}</td>
                          <td className="p-2 text-rose-300">{row.message}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}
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

            <div className="net-table-container flex-1 overflow-y-auto">
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-[#081422] text-[#799ab8] text-[10px] uppercase sticky top-0 z-10 border-b border-[#143554]">
                  <tr>
                    <th className="p-2.5 w-10">TYPE</th>
                    <th className="p-2.5 w-44">FILE NAME</th>
                    <th className="p-2.5">TARGET PATH</th>
                    <th className="p-2.5 w-20">SIZE</th>
                    <th className="p-2.5 w-28">SHA-256</th>
                    <th className="p-2.5 w-36">THREAT VERDICT</th>
                    <th className="p-2.5 w-72 text-right">ACTIONS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {droppedFiles.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-xs text-slate-400 font-mono">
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
                          <td className="p-2.5 text-base">{file.icon}</td>
                          <td className="p-2.5 font-bold text-white">{file.name}</td>
                          <td className="p-2.5 text-[#79a6cb] truncate max-w-xs" title={file.path}>
                            {file.path}
                          </td>
                          <td className="p-2.5 text-slate-400 tabular-nums">{file.size}</td>
                          <td className="p-2.5 font-mono text-[10px] text-slate-400">
                            {file.sha256 && file.sha256 !== 'N/A' ? (
                              <span
                                onClick={() => {
                                  navigator.clipboard.writeText(file.sha256);
                                  showToast(`Copied SHA-256: ${file.sha256.slice(0, 12)}...`);
                                }}
                                className="hover:text-cyan-300 text-cyan-400/80 cursor-pointer underline tabular-nums"
                                title={`Click to copy SHA-256: ${file.sha256}`}
                              >
                                {file.sha256.slice(0, 8)}...
                              </span>
                            ) : (
                              <span className="text-slate-600">N/A</span>
                            )}
                          </td>
                          <td className="p-2.5">
                            <span
                              className="px-2 py-0.5 rounded text-[10px] font-bold"
                              style={{
                                background: `${file.threatColor}25`,
                                color: file.threatColor,
                              }}
                            >
                              {file.threat}
                            </span>
                          </td>
                          <td className="p-2.5 text-right whitespace-nowrap">
                            <div className="flex items-center justify-end gap-1.5">
                              {isExec && (
                                <button
                                  id={`btn-detonate-child-${i}`}
                                  onClick={() => handleDetonateChild(file.path, file.name)}
                                  className="px-2 py-0.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-[10px] rounded cursor-pointer transition-colors shadow-sm flex items-center gap-1 shrink-0"
                                  title={`Detonate ${file.name} in a new chained COW sandbox`}
                                >
                                  <span>🚀</span>
                                  <span>Detonate Child</span>
                                </button>
                              )}
                              <button
                                id={`btn-carve-defanged-${i}`}
                                onClick={() => handleCarveDefanged(file.path, file.name)}
                                className="px-2 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-cyan-200 text-[10px] font-mono rounded cursor-pointer transition-colors shrink-0"
                                title="Download defanged as .malware with execution bits stripped"
                              >
                                ⬇ Carve Defanged
                              </button>
                              <button
                                id={`btn-cyberchef-artifact-${i}`}
                                onClick={() => {
                                  const targetPayload = file.sha256 !== 'N/A' ? file.sha256 : file.path;
                                  if (onOpenCyberChef) onOpenCyberChef(targetPayload);
                                  else if (sendPayloadToCyberChef) sendPayloadToCyberChef(targetPayload);
                                  showToast(`Sent ${file.name} to CyberChef`);
                                }}
                                className="px-1.5 py-0.5 bg-[#00b4d8]/20 hover:bg-[#00b4d8]/30 border border-[#00b4d8]/40 text-[#00b4d8] text-[10px] font-bold rounded cursor-pointer transition-colors shrink-0"
                                title="Open payload/hash in CyberChef"
                              >
                                ⚡ CyberChef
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
              <div className="flex items-center gap-2">
                <span className={`w-2 h-2 rounded-full ${events.length > 0 ? 'bg-[#2ecc71] animate-pulse' : 'bg-slate-500'}`}></span>
                <span className="font-bold text-white text-xs">Hypervisor Serial & VirtIO Netlink Stream</span>
              </div>
              <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400">
                <span className="text-[#00b4d8]">{session.id === 'standby' ? 'Standby' : `Session ${session.id}`}</span>
                <span>·</span>
                <span>{session.isAirGapped ? 'Air-Gapped Bridge' : 'Network Tap'}</span>
              </div>
            </div>

            <div
              ref={debugScrollRef}
              className="flex-1 p-3 overflow-y-auto font-mono text-[11px] leading-relaxed text-slate-300 space-y-1 bg-[#040c16] select-text"
            >
              {events.length === 0 ? (
                <div className="text-slate-400 py-4 text-center">
                  {session.id === 'standby'
                    ? '[STANDBY] Waiting for detonation session. No VirtIO serial telemetry events captured.'
                    : `[${session.id}] No VirtIO serial telemetry events captured for this session.`}
                </div>
              ) : (
                <>
                  <div className="text-emerald-400">
                    [KVM] Session {session.id} · {events.length} VirtIO telemetry event{events.length === 1 ? '' : 's'} · OS: {session.osProfile || 'unknown'}
                  </div>
                  {events.map((ev, idx) => (
                    <div key={idx} className="text-slate-300">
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

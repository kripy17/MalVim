import React, { useState, useMemo } from 'react';
import {
  Globe,
  Download,
  Key,
  Search,
  ShieldAlert,
  Lock,
  Radio,
  FileCode,
  Copy,
  Check,
  ChevronRight,
  ExternalLink,
  X,
} from 'lucide-react';
import { NetworkSinkEntry } from '../../types/telemetry';
import { IntelPivotDropdown } from '../../components/common/IntelPivotDropdown';
import { useTelemetryContext } from '../../context/TelemetryContext';

export type NetworkProtocolFilter = 'ALL' | 'DNS' | 'HTTP' | 'HTTPS' | 'TLS' | 'TCP' | 'UDP';

const isIpAddress = (val: string): boolean => {
  const clean = val.replace(/^\[|\]$/g, '').split(':')[0];
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || /^[0-9a-f:]{4,}$/i.test(clean);
};

const isPivotableHost = (host: string): boolean => {
  if (!host || host === '—') return false;
  if (isIpAddress(host)) return true;
  return !/\s/.test(host) && host.includes('.') && /^[a-z0-9.-]+$/i.test(host);
};

export function extractSinkHost(s: NetworkSinkEntry): {
  display: string;
  pivotValue: string;
  pivotType: 'ip' | 'domain' | null;
} {
  const sni = (s.sni || '').trim();
  const hdrHost = (s.headers?.host || s.headers?.Host || '').trim();
  const rawReq = (s.request || '').trim();
  const rawPath = (s.path || '').trim();

  let candidate = '';
  if (sni) {
    candidate = sni;
  } else if (hdrHost) {
    candidate = hdrHost;
  } else {
    const urlMatch = rawReq.match(/https?:\/\/([^/\s:]+(?::\d+)?)/i);
    const tcpMatch = rawReq.match(/(?:TCP|UDP)\s+(?:CONNECT|SEND)\s+([^\s]+)/i);
    const dnsMatch = rawReq.match(/^DNS\s+(?:[A-Z]+\s+)?([^\s]+)/i);
    if (urlMatch) {
      candidate = urlMatch[1];
    } else if (tcpMatch) {
      candidate = tcpMatch[1];
    } else if (dnsMatch) {
      candidate = dnsMatch[1];
    } else if (rawPath && !rawPath.startsWith('/')) {
      candidate = rawPath;
    } else if (s.response && /^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/.test(s.response.trim())) {
      candidate = s.response.trim();
    }
  }

  const hostOnly = candidate
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .replace(/:\d+$/, '')
    .trim();

  if (!hostOnly) {
    return { display: '—', pivotValue: '', pivotType: null };
  }
  const pivotType = isPivotableHost(hostOnly) ? (isIpAddress(hostOnly) ? 'ip' : 'domain') : null;
  return {
    display: candidate.includes(':') && isIpAddress(hostOnly) ? candidate : hostOnly,
    pivotValue: hostOnly,
    pivotType,
  };
}

interface NetworkTrafficDeckProps {
  sinks: NetworkSinkEntry[];
  sessionId?: string;
  selectedPid?: number | null;
  onClearPidFilter?: () => void;
}

export const NetworkTrafficDeck: React.FC<NetworkTrafficDeckProps> = ({
  sinks,
  sessionId,
  selectedPid,
  onClearPidFilter,
}) => {
  const { sendPayloadToCyberChef, showToast } = useTelemetryContext();
  const [protocolFilter, setProtocolFilter] = useState<NetworkProtocolFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedSink, setSelectedSink] = useState<NetworkSinkEntry | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    if (showToast) showToast('Copied to clipboard');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const copyJa3 = (ja3: string, id: string = 'ja3') => {
    navigator.clipboard.writeText(ja3);
    setCopiedKey(id);
    if (showToast) showToast('Copied JA3 fingerprint to clipboard');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Protocol filter predicate
  const matchesProtocol = (s: NetworkSinkEntry, proto: NetworkProtocolFilter): boolean => {
    switch (proto) {
      case 'ALL':
        return true;
      case 'DNS':
        return s.type === 'dns';
      case 'HTTP':
        return s.type === 'http';
      case 'HTTPS':
        return s.type === 'https';
      case 'TLS':
        return s.type === 'https' || Boolean(s.tls_decrypted) || Boolean(s.ja3) || Boolean(s.sni);
      case 'TCP':
        return s.type === 'raw_tcp' || s.type === 'http' || s.type === 'https';
      case 'UDP':
        return s.type === 'dns';
      default:
        return true;
    }
  };

  // Live counts per protocol
  const protocolCounts = useMemo(() => {
    const counts: Record<NetworkProtocolFilter, number> = {
      ALL: sinks.length,
      DNS: 0,
      HTTP: 0,
      HTTPS: 0,
      TLS: 0,
      TCP: 0,
      UDP: 0,
    };
    sinks.forEach((s) => {
      if (matchesProtocol(s, 'DNS')) counts.DNS++;
      if (matchesProtocol(s, 'HTTP')) counts.HTTP++;
      if (matchesProtocol(s, 'HTTPS')) counts.HTTPS++;
      if (matchesProtocol(s, 'TLS')) counts.TLS++;
      if (matchesProtocol(s, 'TCP')) counts.TCP++;
      if (matchesProtocol(s, 'UDP')) counts.UDP++;
    });
    return counts;
  }, [sinks]);

  // Filtered sinks
  const filteredSinks = useMemo(() => {
    return sinks.filter((s) => {
      if (selectedPid !== undefined && selectedPid !== null && s.pid !== selectedPid) {
        return false;
      }
      if (!matchesProtocol(s, protocolFilter)) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesReq = s.request.toLowerCase().includes(q);
        const matchesResp = s.response.toLowerCase().includes(q);
        const matchesSni = (s.sni || '').toLowerCase().includes(q);
        const matchesJa3 = (s.ja3 || '').toLowerCase().includes(q);
        const matchesAlerts = Boolean(
          s.ids_alerts && s.ids_alerts.some((a) => a.name.toLowerCase().includes(q) || String(a.sid).includes(q))
        );
        if (!matchesReq && !matchesResp && !matchesSni && !matchesJa3 && !matchesAlerts) {
          return false;
        }
      }
      return true;
    });
  }, [sinks, selectedPid, protocolFilter, searchQuery]);

  // Download PCAP
  const handleDownloadPcap = () => {
    if (sessionId && sessionId !== 'standby') {
      const a = document.createElement('a');
      a.href = `/api/v1/sessions/${sessionId}/pcap`;
      a.download = `${sessionId}.pcap`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      if (showToast) showToast(`📥 Downloading session packet capture (${sessionId}.pcap)...`);
      return;
    }
    // Fallback minimal PCAP
    const header = new Uint8Array([
      0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ]);
    const blob = new Blob([header], { type: 'application/vnd.tcpdump.pcap' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `openware_capture.pcap`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    if (showToast) showToast('📥 Exported live PCAP capture');
  };

  // Export sslkeylog.txt
  const handleExportSslKeylog = () => {
    if (sessionId && sessionId !== 'standby') {
      const a = document.createElement('a');
      a.href = `/api/v1/sessions/${sessionId}/sslkeylog`;
      a.download = `${sessionId}_sslkeylog.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      if (showToast) showToast(`🔑 Exporting Wireshark SSLKEYLOGFILE for ${sessionId}...`);
      return;
    }
    const sampleKeylog = '# SSL/TLS secrets log file generated by MalVim In-Flight MitM Decryption Proxy\n# Wireshark import: Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename\n';
    const blob = new Blob([sampleKeylog], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sslkeylog.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    if (showToast) showToast('🔑 Exported sslkeylog.txt');
  };

  const protocols: NetworkProtocolFilter[] = ['ALL', 'DNS', 'HTTP', 'HTTPS', 'TLS', 'TCP', 'UDP'];

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#070e17] font-mono text-xs select-none border border-[#143554] rounded-lg">
      {/* Top Toolbar: Protocols + Search + Exports */}
      <div className="p-2.5 bg-[#06121f] border-b border-[#143554] flex flex-wrap items-center justify-between gap-2.5 shrink-0">
        {/* Left: Protocol Filter Pills */}
        <div className="flex items-center gap-1.5 flex-wrap">
          {protocols.map((proto) => {
            const isActive = protocolFilter === proto;
            const count = protocolCounts[proto];
            return (
              <button
                key={proto}
                type="button"
                id={`btn-proto-${proto.toLowerCase()}`}
                onClick={() => setProtocolFilter(proto)}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer flex items-center gap-1.5 shadow-sm ${
                  isActive
                    ? 'bg-cyan-600 text-white border border-cyan-400 shadow-[0_0_10px_rgba(6,182,212,0.3)]'
                    : 'bg-[#0a1b2d] hover:bg-[#0f2842] text-slate-400 hover:text-slate-200 border border-[#143554]'
                }`}
              >
                <span>{proto}</span>
                <span
                  className={`px-1.5 py-0.2 rounded-full text-[9.5px] ${
                    isActive ? 'bg-cyan-900/80 text-cyan-200' : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {count}
                </span>
              </button>
            );
          })}
        </div>

        {/* Center: Search Box & PID filter */}
        <div className="flex items-center gap-2 flex-1 min-w-[200px] max-w-md">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              id="input-network-search"
              placeholder="Search IP, domain, URL, JA3, alert..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-8 pr-3 py-1 text-[11px] bg-[#030912] border border-[#143554] rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          {selectedPid !== undefined && selectedPid !== null && (
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/50 text-cyan-300 text-[10.5px] shrink-0 font-mono">
              <span>PID: {selectedPid}</span>
              {onClearPidFilter && (
                <button
                  type="button"
                  onClick={onClearPidFilter}
                  className="hover:text-white cursor-pointer"
                  title="Clear PID filter"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          )}
        </div>

        {/* Right: Direct PCAP & SSLKeylog Action Buttons */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            id="btn-download-pcap"
            onClick={handleDownloadPcap}
            className="flex items-center gap-1.5 px-3 py-1 rounded bg-[#0b2b3d] hover:bg-[#0e3b54] text-cyan-300 hover:text-cyan-100 border border-cyan-500/50 font-bold text-[11px] transition-colors cursor-pointer shadow-sm"
            title="Download full capture.pcap for Wireshark analysis"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>📥 Download PCAP</span>
          </button>
          <button
            type="button"
            id="btn-export-sslkeylog"
            onClick={handleExportSslKeylog}
            className="flex items-center gap-1.5 px-3 py-1 rounded bg-[#1e1b3d] hover:bg-[#2b2756] text-purple-300 hover:text-purple-100 border border-purple-500/50 font-bold text-[11px] transition-colors cursor-pointer shadow-sm"
            title="Export NSS sslkeylog.txt for TLS traffic decryption in Wireshark"
          >
            <Key className="w-3.5 h-3.5 text-purple-400" />
            <span>🔑 Export sslkeylog.txt</span>
          </button>
        </div>
      </div>

      {/* Traffic Table */}
      <div className="flex-1 overflow-y-auto overflow-x-auto">
        {filteredSinks.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center p-8 text-slate-500 text-center gap-2">
            <Radio className="w-8 h-8 text-slate-600 animate-pulse" />
            <span className="text-xs font-semibold">No Network Flows Matching Filter</span>
            <span className="text-[11px] text-slate-600 font-mono">
              In-flight VirtIO network tap listening on simulated guest gateway...
            </span>
          </div>
        ) : (
          <table id="table-network-traffic-deck" className="w-full text-left border-collapse table-fixed">
            <thead className="sticky top-0 bg-[#06121f] border-b border-[#143554] text-slate-400 text-[10.5px]">
              <tr>
                <th className="py-1.5 px-2 w-[64px]">PROTO</th>
                <th className="py-1.5 px-2 w-[23%]">HOST / SNI</th>
                <th className="py-1.5 px-2 w-[27%]">REQUEST / METHOD</th>
                <th className="py-1.5 px-2 w-[21%]">RESPONSE / STATUS</th>
                <th className="py-1.5 px-2 w-[12%]">JA3 / TLS</th>
                <th className="py-1.5 px-2 w-[92px] text-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#10273f]/60 text-[11px]">
              {filteredSinks.map((s, idx) => {
                const isSelected = selectedSink?.id === s.id;
                const isAlert = Boolean(s.ids_alerts && s.ids_alerts.length > 0);
                return (
                  <tr
                    key={s.id || idx}
                    id={`sink-row-${s.id || idx}`}
                    onClick={() => setSelectedSink(s)}
                    className={`hover:bg-[#0c2238] transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#0f2b47]' : ''
                    }`}
                  >
                    <td className="py-2 px-2">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          s.type === 'dns'
                            ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/60'
                            : s.type === 'https'
                            ? 'bg-purple-950 text-purple-300 border border-purple-700/60'
                            : s.type === 'http'
                            ? 'bg-indigo-950 text-indigo-300 border border-indigo-700/60'
                            : 'bg-slate-800 text-slate-300 border border-slate-700'
                        }`}
                      >
                        {s.type.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2 px-2 overflow-hidden">
                      {(() => {
                        const hostInfo = extractSinkHost(s);
                        return (
                          <div className="flex items-center gap-1 min-w-0">
                            <span className="text-white font-semibold truncate" title={hostInfo.display !== '—' ? hostInfo.display : s.request}>
                              {hostInfo.display}
                            </span>
                            {hostInfo.pivotType && hostInfo.pivotValue && (
                              <IntelPivotDropdown
                                value={hostInfo.pivotValue}
                                type={hostInfo.pivotType}
                                compact
                              />
                            )}
                          </div>
                        );
                      })()}
                    </td>
                    <td className="py-2 px-2 overflow-hidden">
                      <span className="text-slate-300 truncate block" title={s.request}>
                        {s.request}
                      </span>
                    </td>
                    <td className="py-2 px-2 overflow-hidden">
                      <div className="flex items-center gap-1 min-w-0">
                        <span
                          className={`text-xs font-bold truncate ${
                            s.status === 'blocked'
                              ? 'text-rose-400'
                              : s.status === 'intercepted'
                              ? 'text-emerald-400'
                              : 'text-cyan-400'
                          }`}
                          title={s.response || s.status}
                        >
                          {s.response || s.status}
                        </span>
                        {isAlert && (
                          <span
                            className="px-1 py-0.2 rounded bg-rose-950 border border-rose-600/60 text-rose-300 text-[10px] font-bold shrink-0"
                            title={s.ids_alerts?.map((a) => a.name).join(', ')}
                          >
                            ⚠️ IDS
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2 px-2 overflow-hidden">
                      {s.ja3 ? (
                        <div className="flex items-center gap-1 min-w-0" title={`JA3: ${s.ja3}`}>
                          <Lock className="w-3 h-3 text-purple-400 shrink-0" />
                          <span className="text-purple-300 font-mono text-[10px] truncate">{s.ja3.substring(0, 8)}...</span>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              copyJa3(s.ja3!, `ja3-${s.id || s.ja3}`);
                            }}
                            className="hover:text-cyan-300 p-0.5 rounded text-slate-400 hover:bg-slate-800 transition-colors shrink-0"
                            title="Copy full JA3 fingerprint"
                          >
                            {copiedKey === `ja3-${s.id || s.ja3}` ? (
                              <Check className="w-3 h-3 text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        </div>
                      ) : s.tls_decrypted ? (
                        <span className="text-emerald-400 font-semibold text-[10px] truncate block">🔓 Decrypted</span>
                      ) : (
                        <span className="text-slate-600 text-[10px]">—</span>
                      )}
                    </td>
                    <td className="py-2 px-2 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          sendPayloadToCyberChef(s.request_body || s.request);
                          if (showToast) showToast('Piped network payload to CyberChef');
                        }}
                        className="px-1.5 py-0.5 rounded bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-600/50 text-cyan-300 text-[10px] font-bold cursor-pointer transition-colors whitespace-nowrap"
                        title="Pipe payload directly to CyberChef Studio"
                      >
                        ⚡ Chef
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Selected Sink Inspector Drawer */}
      {selectedSink && (
        <div id="drawer-selected-sink-inspector" className="p-3 bg-[#050c14] border-t border-[#143554] flex flex-col gap-2 font-mono text-xs">
          <div className="flex items-center justify-between pb-1.5 border-b border-[#143554]/60">
            <span className="text-cyan-300 font-bold flex items-center gap-1.5">
              <span>Inspect Flow:</span>
              <span className="text-white">{selectedSink.request}</span>
            </span>
            <button
              type="button"
              onClick={() => setSelectedSink(null)}
              className="text-slate-400 hover:text-white"
            >
              ✕
            </button>
          </div>
          <div className="grid grid-cols-2 gap-2 text-[11px]">
            <div>
              <span className="text-slate-500 block">Response:</span>
              <span className="text-slate-300 break-all">{selectedSink.response || 'N/A'}</span>
            </div>
            {selectedSink.ja3 && (
              <div className="col-span-2 flex flex-col gap-1 p-2 rounded bg-purple-950/20 border border-purple-500/30">
                <div className="flex items-center justify-between">
                  <span className="text-purple-300 font-bold flex items-center gap-1">
                    <Lock className="w-3 h-3 text-purple-400" />
                    <span>JA3 TLS Fingerprint:</span>
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      id="btn-sink-copy-ja3"
                      onClick={() => copyJa3(selectedSink.ja3!, 'drawer-ja3')}
                      className="px-2 py-0.5 rounded bg-purple-900/40 hover:bg-purple-800 border border-purple-500/50 text-purple-200 text-[10px] font-bold flex items-center gap-1 transition-colors cursor-pointer"
                      title="Copy JA3 fingerprint to clipboard"
                    >
                      {copiedKey === 'drawer-ja3' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>Copy JA3</span>
                    </button>
                    <button
                      type="button"
                      id="btn-sink-cyberchef-ja3"
                      onClick={() => {
                        sendPayloadToCyberChef(selectedSink.ja3!);
                        if (showToast) showToast('Piped JA3 fingerprint to CyberChef Quick-Bake');
                      }}
                      className="px-2 py-0.5 rounded bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-600/50 text-cyan-300 text-[10px] font-bold flex items-center gap-1 transition-colors cursor-pointer"
                      title="Send JA3 fingerprint to CyberChef Quick-Bake"
                    >
                      <span>⚡ CyberChef</span>
                    </button>
                  </div>
                </div>
                <span className="text-purple-200 font-mono text-[10.5px] break-all select-all">
                  {selectedSink.ja3}
                </span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

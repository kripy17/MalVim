import React, { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Globe,
  Download,
  ShieldAlert,
  Lock,
  Search,
  ChevronRight,
  Copy,
  Check,
  Key,
  X,
  ExternalLink,
  ShieldCheck,
  Radio,
} from 'lucide-react';
import { NetworkSinkEntry } from '../../types/telemetry';
import { IntelPivotDropdown } from '../../components/common/IntelPivotDropdown';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface NetworkSinksViewProps {
  sinks: NetworkSinkEntry[];
  sessionId?: string;
  selectedPid?: number | null;
  onClearPidFilter?: () => void;
}

export const NetworkSinksView: React.FC<NetworkSinksViewProps> = ({
  sinks,
  sessionId,
  selectedPid,
  onClearPidFilter,
}) => {
  const navigate = useNavigate();
  const { sendPayloadToCyberChef } = useTelemetryContext();

  const [filterQuery, setFilterQuery] = useState('');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [selectedSink, setSelectedSink] = useState<NetworkSinkEntry | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const alertCount = useMemo(
    () => sinks.filter((s) => s.ids_alerts && s.ids_alerts.length > 0).length,
    [sinks]
  );

  const dnsCount = useMemo(() => sinks.filter((s) => s.type === 'dns').length, [sinks]);
  const httpCount = useMemo(
    () => sinks.filter((s) => s.type === 'http' || s.type === 'https').length,
    [sinks]
  );
  const decryptedCount = useMemo(() => sinks.filter((s) => s.tls_decrypted).length, [sinks]);

  const handleDownloadPcap = () => {
    if (sessionId && sessionId !== 'standby') {
      const a = document.createElement('a');
      a.href = `/api/v1/sessions/${sessionId}/capture.pcap`;
      a.download = `session_${sessionId}.pcap`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      return;
    }

    // Fallback: Generate empty PCAP bytes with valid PCAP magic header (0xa1b2c3d4)
    const header = new Uint8Array([
      0xd4, 0xc3, 0xb2, 0xa1, // Magic number
      0x02, 0x00, 0x04, 0x00, // Version 2.4
      0x00, 0x00, 0x00, 0x00, // Thiszone
      0x00, 0x00, 0x00, 0x00, // Sigfigs
      0xff, 0xff, 0x00, 0x00, // Snaplen (65535)
      0x01, 0x00, 0x00, 0x00, // Linktype (Ethernet)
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
  };

  const filteredSinks = useMemo(() => {
    let list = sinks;
    if (selectedPid !== undefined && selectedPid !== null) {
      list = list.filter((s) => s.pid === selectedPid);
    }
    if (alertsOnly) {
      list = list.filter((s) => s.ids_alerts && s.ids_alerts.length > 0);
    }
    if (!filterQuery.trim()) return list;
    const q = filterQuery.toLowerCase();
    return list.filter(
      (s) =>
        s.request.toLowerCase().includes(q) ||
        s.type.toLowerCase().includes(q) ||
        s.response.toLowerCase().includes(q) ||
        s.status.toLowerCase().includes(q) ||
        (s.ids_alerts &&
          s.ids_alerts.some((a) => a.name.toLowerCase().includes(q) || String(a.sid).includes(q)))
    );
  }, [sinks, selectedPid, filterQuery, alertsOnly]);

  const extractMethodOrQuery = (s: NetworkSinkEntry) => {
    if (s.type === 'dns') {
      const match = s.request.match(/^(A|AAAA|CNAME|MX|TXT|PTR|NS|SOA)/i);
      return match ? match[1].toUpperCase() : 'QUERY';
    }
    if (s.type === 'http' || s.type === 'https') {
      const match = s.request.match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)/i);
      return match ? match[1].toUpperCase() : 'HTTP';
    }
    return s.type.toUpperCase();
  };

  const extractHost = (s: NetworkSinkEntry) => {
    if (s.sni) return s.sni;
    if (s.type === 'dns') {
      return s.request.replace(/^(A|AAAA|CNAME|MX|TXT|PTR|NS|SOA)\s+/i, '').trim();
    }
    // Extract host or URL
    const urlMatch = s.request.match(/(?:https?:\/\/)?([^\/\s\?]+)/i);
    return urlMatch ? urlMatch[1] : s.request;
  };

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#0a0f1d] font-mono text-xs select-none">
      {/* High-Density Top Toolbar */}
      <div className="h-9 px-2.5 border-b border-slate-800 bg-[#080C14] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          {/* Search Input */}
          <div className="relative w-56 max-w-xs shrink-0">
            <Search className="absolute left-2 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search host, method, SID..."
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              className="w-full pl-7 pr-2 py-1 text-[11px] bg-slate-900 border border-slate-800 rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Filter Chips */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              onClick={() => setAlertsOnly(false)}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors cursor-pointer ${
                !alertsOnly
                  ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({sinks.length})
            </button>
            <button
              onClick={() => setAlertsOnly(true)}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                alertsOnly
                  ? 'bg-rose-950/80 text-rose-300 font-semibold border border-rose-800/80'
                  : alertCount > 0
                  ? 'text-rose-400 hover:text-rose-300 hover:bg-rose-950/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="h-3 w-3" />
              <span>Alerts ({alertCount})</span>
            </button>
            {selectedPid !== undefined && selectedPid !== null && (
              <span className="px-2 py-0.5 rounded text-[11px] bg-emerald-950/80 text-emerald-300 font-semibold border border-emerald-700/80 flex items-center gap-1">
                <span>PID {selectedPid}</span>
                {onClearPidFilter && (
                  <button
                    type="button"
                    onClick={onClearPidFilter}
                    className="hover:text-white ml-0.5"
                    title="Clear PID Filter"
                  >
                    ✕
                  </button>
                )}
              </span>
            )}
          </div>

          {/* Mini Flow Counters */}
          <div className="hidden xl:flex items-center gap-2 text-[10px] text-slate-400 pl-2 border-l border-slate-800">
            <span>
              DNS: <strong className="text-cyan-400 font-mono">{dnsCount}</strong>
            </span>
            <span>
              HTTP: <strong className="text-indigo-400 font-mono">{httpCount}</strong>
            </span>
            {decryptedCount > 0 && (
              <span className="text-emerald-400 font-semibold">
                Decrypted: {decryptedCount}
              </span>
            )}
          </div>
        </div>

        {/* Action: Export PCAP */}
        <div className="flex items-center gap-1.5 shrink-0">
          <div className="hidden sm:flex items-center gap-1 text-[10px] text-slate-400 mr-1 font-mono">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            <span>PCAP TAP</span>
          </div>
          <button
            onClick={handleDownloadPcap}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-[11px] font-semibold transition-colors cursor-pointer shadow-sm"
            title="Download full session PCAP capture file"
          >
            <Download className="h-3 w-3" />
            <span>Export PCAP</span>
          </button>
        </div>
      </div>

      {/* Main Table Container */}
      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          {/* Table Header - 28px (h-7) */}
          <div className="h-7 bg-[#080C14] border-b border-slate-800 text-[10px] font-mono text-slate-400 uppercase tracking-wider font-semibold px-2 flex items-center shrink-0">
            <div className="w-16 shrink-0">Time</div>
            <div className="w-20 shrink-0">Proto</div>
            <div className="w-20 shrink-0">Method</div>
            <div className="flex-1 min-w-0 pr-2">Destination Host / Target</div>
            <div className="w-16 shrink-0 text-right">Bytes</div>
            <div className="w-32 shrink-0 text-right pr-2">IDS Alert</div>
            <div className="w-12 shrink-0 text-center">Inspect</div>
          </div>

          {/* Table Rows - 28px (h-7) */}
          <div className="flex-1 overflow-y-auto">
            {filteredSinks.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-48 text-center text-slate-500">
                <Globe className="h-7 w-7 mb-2 text-cyan-400/40" />
                <div className="font-semibold text-xs text-slate-300">
                  {selectedPid !== undefined && selectedPid !== null
                    ? `No network activity recorded for PID ${selectedPid}`
                    : alertsOnly
                    ? 'No IDS alerts triggered in current flows'
                    : 'No network flows captured yet'}
                </div>
                <div className="text-[11px] mt-1 max-w-sm text-slate-500 font-sans">
                  {selectedPid !== undefined && selectedPid !== null
                    ? 'This process has not initiated any socket, DNS, or HTTP connections.'
                    : 'Outbound DNS queries, TLS handshakes, and HTTP payloads are intercepted in real-time by the VirtIO network tap.'}
                </div>
                {selectedPid !== undefined && selectedPid !== null && onClearPidFilter && (
                  <button
                    type="button"
                    onClick={onClearPidFilter}
                    className="mt-3 px-3 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded text-xs font-mono transition-colors"
                  >
                    Clear PID Filter
                  </button>
                )}
              </div>
            ) : (
              <div>
                {filteredSinks.map((s) => {
                  const hasAlerts = s.ids_alerts && s.ids_alerts.length > 0;
                  const methodOrQuery = extractMethodOrQuery(s);
                  const host = extractHost(s);
                  const isSelected = selectedSink?.id === s.id;

                  return (
                    <div
                      key={s.id}
                      onClick={() => setSelectedSink(isSelected ? null : s)}
                      className={`h-7 px-2 border-b border-slate-800/40 flex items-center font-mono text-xs cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-slate-800/80 border-slate-700'
                          : hasAlerts
                          ? 'bg-rose-950/15 hover:bg-rose-950/30'
                          : s.tls_decrypted
                          ? 'bg-emerald-950/10 hover:bg-emerald-950/25'
                          : 'even:bg-slate-900/25 hover:bg-slate-800/50'
                      }`}
                    >
                      {/* Time */}
                      <div className="w-16 shrink-0 text-[10px] text-cyan-400 font-medium">
                        +{s.relative_sec.toFixed(2)}s
                      </div>

                      {/* Protocol Badge */}
                      <div className="w-20 shrink-0">
                        {s.tls_decrypted ? (
                          <span className="px-1 py-0.2 rounded text-[9px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-0.5 w-fit">
                            <Lock className="h-2.5 w-2.5" />
                            <span>HTTPS</span>
                          </span>
                        ) : s.type === 'dns' ? (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 w-fit">
                            DNS
                          </span>
                        ) : s.type === 'http' ? (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 w-fit">
                            HTTP
                          </span>
                        ) : s.type === 'https' || (s.type as string) === 'tls' ? (
                          <span className="px-1 py-0.2 rounded text-[9px] font-bold bg-purple-500/15 text-purple-300 border border-purple-500/30 flex items-center gap-0.5 w-fit">
                            <Lock className="h-2.5 w-2.5" />
                            <span>TLS</span>
                          </span>
                        ) : (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30 w-fit">
                            TCP
                          </span>
                        )}
                      </div>

                      {/* Method / Query */}
                      <div className="w-20 shrink-0 font-bold text-slate-200 text-[11px] truncate">
                        {methodOrQuery}
                      </div>

                      {/* Destination Host / Target */}
                      <div className="flex-1 min-w-0 pr-2 flex items-center gap-1.5 overflow-hidden">
                        <span
                          className="font-medium text-slate-200 truncate select-all"
                          title={s.request}
                        >
                          {host}
                        </span>
                        <IntelPivotDropdown
                          value={host}
                          type={/^[0-9.]+$/.test(host) ? 'ip' : 'domain'}
                          compact
                        />
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCopy(host, `host-${s.id}`);
                          }}
                          className="opacity-0 group-hover:opacity-100 hover:opacity-100 text-slate-500 hover:text-slate-300 p-0.5 transition-opacity"
                          title="Copy host"
                        >
                          {copiedKey === `host-${s.id}` ? (
                            <Check className="h-2.5 w-2.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-2.5 w-2.5" />
                          )}
                        </button>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            sendPayloadToCyberChef(s.request || host);
                            navigate('/tools/cyberchef');
                          }}
                          className="opacity-0 group-hover:opacity-100 hover:opacity-100 px-1 py-0.2 rounded bg-amber-500/15 hover:bg-amber-500/30 text-amber-300 border border-amber-500/35 text-[9px] font-bold cursor-pointer transition-opacity"
                          title="Send to CyberChef Studio"
                        >
                          🍳 Chef
                        </button>
                      </div>

                      {/* Bytes */}
                      <div className="w-16 shrink-0 text-right text-[10px] text-slate-400 font-mono">
                        {s.bytes > 0 ? `${s.bytes} B` : '-'}
                      </div>

                      {/* IDS Alert */}
                      <div className="w-32 shrink-0 text-right pr-2">
                        {hasAlerts ? (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 inline-flex items-center gap-1">
                            <ShieldAlert className="h-2.5 w-2.5" />
                            <span>ALERT ({s.ids_alerts!.length})</span>
                          </span>
                        ) : (
                          <span className="text-[10px] text-slate-500">CLEAN</span>
                        )}
                      </div>

                      {/* Action / Inspect */}
                      <div className="w-12 shrink-0 text-center">
                        <span className="text-[10px] text-cyan-400 hover:text-cyan-300 underline font-sans">
                          {isSelected ? 'Close' : 'View'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Slide-over Inspector Drawer for Selected Sink */}
        {selectedSink && (
          <div className="w-96 border-l border-slate-800 bg-[#080C14] flex flex-col shrink-0 shadow-2xl z-20 overflow-hidden animate-in slide-in-from-right-4 duration-150">
            {/* Drawer Header */}
            <div className="h-9 px-3 border-b border-slate-800 flex items-center justify-between bg-slate-900/60 shrink-0">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
                <Globe className="h-3.5 w-3.5 text-cyan-400" />
                <span>Flow Inspector</span>
                <span className="text-[10px] font-mono text-cyan-400">
                  +{selectedSink.relative_sec.toFixed(2)}s
                </span>
              </div>
              <button
                onClick={() => setSelectedSink(null)}
                className="text-slate-400 hover:text-slate-100 p-1 rounded hover:bg-slate-800 transition-colors"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Drawer Body */}
            <div className="flex-1 overflow-y-auto p-3 space-y-3 select-text">
              {/* Target / URI */}
              <div className="space-y-1">
                <div className="text-[10px] uppercase font-bold text-slate-400">Request URI / Target:</div>
                <div className="p-2 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 font-mono break-all flex items-start justify-between gap-2">
                  <span>{selectedSink.request}</span>
                  <button
                    onClick={() => handleCopy(selectedSink.request, 'req-uri')}
                    className="shrink-0 p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
                  >
                    {copiedKey === 'req-uri' ? (
                      <Check className="h-3 w-3 text-emerald-400" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                  </button>
                </div>
              </div>

              {/* Status & Response */}
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="p-2 rounded bg-slate-950 border border-slate-800">
                  <div className="text-[10px] uppercase font-bold text-slate-500">Protocol</div>
                  <div className="font-bold text-slate-200 mt-0.5">{selectedSink.type.toUpperCase()}</div>
                </div>
                <div className="p-2 rounded bg-slate-950 border border-slate-800">
                  <div className="text-[10px] uppercase font-bold text-slate-500">Status</div>
                  <div className="font-bold text-emerald-400 mt-0.5">
                    {selectedSink.response || selectedSink.status.toUpperCase()}
                  </div>
                </div>
              </div>

              {/* CyberChef Quick Action */}
              <button
                onClick={() => {
                  sendPayloadToCyberChef(selectedSink.request || selectedSink.response || '');
                  navigate('/tools/cyberchef');
                }}
                className="w-full py-1.5 px-3 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 font-mono text-xs font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
                title="Forward network request/payload into CyberChef Studio"
              >
                <span>🍳 Decode Payload in CyberChef</span>
              </button>

              {/* Suricata IDS Alerts (if any) */}
              {selectedSink.ids_alerts && selectedSink.ids_alerts.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[10px] uppercase font-bold text-rose-400 flex items-center gap-1">
                    <ShieldAlert className="h-3 w-3" />
                    <span>Suricata IDS Matches ({selectedSink.ids_alerts.length})</span>
                  </div>
                  {selectedSink.ids_alerts.map((alert, idx) => (
                    <div
                      key={idx}
                      className="p-2 rounded bg-rose-950/20 border border-rose-500/40 space-y-1 text-xs"
                    >
                      <div className="font-bold text-rose-300">{alert.name}</div>
                      <div className="grid grid-cols-2 gap-1 text-[10px] text-slate-400">
                        <div>
                          SID: <strong className="text-cyan-400">{alert.sid}</strong>
                        </div>
                        <div>
                          Severity: <strong className="text-rose-400">{alert.severity}</strong>
                        </div>
                        {alert.mitre_technique && (
                          <div className="col-span-2">
                            ATT&CK: <strong className="text-indigo-400">{alert.mitre_technique}</strong>
                          </div>
                        )}
                      </div>
                      {alert.evidence && (
                        <div className="mt-1 p-1.5 rounded bg-black/60 border border-slate-800 text-[10px] text-emerald-400 break-all font-mono">
                          <span className="text-slate-500 block text-[9px] uppercase font-bold">
                            Flow Evidence:
                          </span>
                          {alert.evidence}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Decrypted HTTPS Stream (MitM) */}
              {selectedSink.tls_decrypted && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[10px] uppercase font-bold text-emerald-400">
                    <span className="flex items-center gap-1">
                      <Lock className="h-3 w-3" />
                      <span>Decrypted Cleartext TLS Stream</span>
                    </span>
                    {selectedSink.sni && (
                      <span className="text-emerald-300 font-mono lowercase">SNI: {selectedSink.sni}</span>
                    )}
                  </div>

                  {/* Decrypted Request Body */}
                  {selectedSink.request_body && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[10px] text-slate-400">
                        <span>Payload ({selectedSink.request_body.length} chars)</span>
                        <button
                          onClick={() => handleCopy(selectedSink.request_body!, 'body')}
                          className="flex items-center gap-1 text-slate-400 hover:text-white"
                        >
                          {copiedKey === 'body' ? (
                            <Check className="h-2.5 w-2.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-2.5 w-2.5" />
                          )}
                          <span>Copy</span>
                        </button>
                      </div>
                      <pre className="p-2 rounded bg-black/80 border border-emerald-500/30 text-emerald-300 font-mono text-[10px] overflow-x-auto max-h-48 whitespace-pre-wrap break-all">
                        {selectedSink.request_body}
                      </pre>

                      {/* Credential Callout */}
                      {/(bot[0-9]{8,10}:|token|password|passwd|key=|hwid=|login=|user=)/i.test(
                        selectedSink.request_body
                      ) && (
                        <div className="p-1.5 rounded bg-amber-500/10 border border-amber-500/30 flex items-center gap-1.5 text-[10px] text-amber-300 font-semibold">
                          <Key className="h-3 w-3 text-amber-400 shrink-0" />
                          <span>Sensitive Credential / C2 Token Identified</span>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Decrypted Headers */}
                  {selectedSink.headers && Object.keys(selectedSink.headers).length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[10px] text-slate-400 uppercase font-bold">Headers</div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono space-y-0.5">
                        {Object.entries(selectedSink.headers).map(([k, v]) => (
                          <div key={k} className="truncate">
                            <span className="text-cyan-400">{k}:</span>{' '}
                            <span className="text-slate-300">{v}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

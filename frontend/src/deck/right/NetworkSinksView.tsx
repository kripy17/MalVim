import React, { useState, useMemo } from 'react';
import {
  Globe,
  Radio,
  Download,
  ShieldCheck,
  ShieldAlert,
  Server,
  Lock,
  ArrowRight,
  WifiOff,
  Search,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  Copy,
  Check,
  Key,
} from 'lucide-react';
import { NetworkSinkEntry } from '../../types/telemetry';

interface NetworkSinksViewProps {
  sinks: NetworkSinkEntry[];
  sessionId?: string;
}

export const NetworkSinksView: React.FC<NetworkSinksViewProps> = ({ sinks, sessionId }) => {
  const [filterQuery, setFilterQuery] = useState('');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [expandedSinkId, setExpandedSinkId] = useState<string | null>(null);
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

  const handleDownloadPcap = () => {
    if (sessionId && sessionId !== 'demo') {
      const a = document.createElement('a');
      a.href = `/api/v1/sessions/${sessionId}/capture.pcap`;
      a.download = `session_${sessionId}.pcap`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      return;
    }

    // Fallback: Generate synthetic dummy PCAP bytes with valid PCAP magic header (0xa1b2c3d4)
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
    a.download = `malvim_demo_capture.pcap`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredSinks = useMemo(() => {
    let list = sinks;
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
        (s.ids_alerts && s.ids_alerts.some((a) => a.name.toLowerCase().includes(q) || String(a.sid).includes(q)))
    );
  }, [sinks, filterQuery, alertsOnly]);

  const getProtocolBadge = (type: string, s?: NetworkSinkEntry) => {
    if (s?.tls_decrypted) {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-1 shadow-sm">
          <Lock className="h-3 w-3 text-emerald-400" />
          HTTPS (Decrypted)
        </span>
      );
    }
    const t = type.toLowerCase();
    if (t === 'dns') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
          DNS
        </span>
      );
    }
    if (t === 'http') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
          HTTP
        </span>
      );
    }
    if (t === 'https' || t === 'tls') {
      return (
        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-purple-500/15 text-purple-300 border border-purple-500/30 flex items-center gap-1">
          <Lock className="h-3 w-3 text-purple-400" />
          TLS
        </span>
      );
    }
    return (
      <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/15 text-amber-300 border border-amber-500/30">
        TCP
      </span>
    );
  };

  return (
    <div className="flex flex-col h-full overflow-hidden p-3 font-mono text-xs">
      {/* Air-gap architecture banner */}
      <div className="p-3 rounded-xl bg-cyan-950/20 border border-cyan-500/30 text-cyan-300 mb-3 flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <div className="p-1 rounded bg-cyan-500/10 text-cyan-400 mt-0.5">
            <WifiOff className="h-4 w-4" />
          </div>
          <div>
            <div className="font-bold text-xs">AIR-GAPPED NETWORK SINK &amp; IDS ACTIVE</div>
            <div className="text-[11px] text-muted font-sans mt-0.5">
              Outbound traffic inspected in real-time by pure-Python Suricata IDS engine with live signature alerting and PCAP logging.
            </div>
          </div>
        </div>

        <button
          onClick={handleDownloadPcap}
          className="press flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-semibold shadow-md shadow-cyan-600/30 transition-colors flex-shrink-0"
          title="Download live session PCAP capture file"
        >
          <Download className="h-3.5 w-3.5" />
          <span>Download PCAP</span>
        </button>
      </div>

      {/* Captured PCAP Frame Stats */}
      <div className="grid grid-cols-4 gap-2 mb-3">
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">DNS Queries</div>
          <div className="text-base font-bold text-cyan-400 mt-0.5">
            {sinks.filter((s) => s.type === 'dns').length}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">HTTP / TLS</div>
          <div className="text-base font-bold text-indigo-400 mt-0.5">
            {sinks.filter((s) => s.type === 'https' || s.type === 'http').length}
          </div>
        </div>
        <div className={`p-2 rounded-lg bg-inset border transition-all ${
          alertCount > 0 ? 'border-red-500/40 bg-red-950/15' : 'border-subtle'
        }`}>
          <div className="text-[10px] text-faint uppercase font-bold flex items-center justify-between">
            <span>IDS Alerts</span>
            {alertCount > 0 && <span className="h-1.5 w-1.5 rounded-full bg-red-400 animate-ping" />}
          </div>
          <div className={`text-base font-bold mt-0.5 ${alertCount > 0 ? 'text-red-400' : 'text-slate-400'}`}>
            {alertCount}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">PCAP Status</div>
          <div className="text-base font-bold text-emerald-400 mt-0.5 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-record" />
            <span>RECORDING</span>
          </div>
        </div>
      </div>

      {/* Filter Bar & IDS Alert Toggle */}
      <div className="flex items-center gap-2 mb-2">
        <div className="relative flex-1">
          <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-faint" />
          <input
            type="text"
            placeholder="Filter network requests, domains, SIDs..."
            value={filterQuery}
            onChange={(e) => setFilterQuery(e.target.value)}
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary placeholder-faint focus:outline-none focus:border-cyan-500 transition-colors"
          />
        </div>
        <div className="flex items-center gap-1 bg-inset p-0.5 rounded-lg border border-subtle text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setAlertsOnly(false)}
            className={`px-2.5 py-1 rounded-md font-semibold transition-all ${
              !alertsOnly
                ? 'bg-surface text-slate-100 shadow-sm border border-subtle'
                : 'text-faint hover:text-slate-300'
            }`}
          >
            All ({sinks.length})
          </button>
          <button
            type="button"
            onClick={() => setAlertsOnly(true)}
            className={`px-2.5 py-1 rounded-md font-semibold flex items-center gap-1 transition-all ${
              alertsOnly
                ? 'bg-red-950/70 text-red-300 border border-red-500/40 shadow-sm'
                : alertCount > 0
                ? 'text-red-400 hover:text-red-300 hover:bg-red-950/30'
                : 'text-faint hover:text-slate-300'
            }`}
          >
            <ShieldAlert className="h-3 w-3" />
            <span>Alerts ({alertCount})</span>
          </button>
        </div>
      </div>

      {/* Intercepted Sink Events Table (ANY.RUN Style with Suricata Alert Badges) */}
      <div className="flex-1 overflow-y-auto pr-1">
        {filteredSinks.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-48 text-center text-faint">
            <Globe className="h-8 w-8 mb-2 opacity-40 text-cyan-400" />
            <div className="font-semibold text-xs text-slate-300">
              {alertsOnly ? 'No IDS alerts triggered in current flows' : 'No network sinks captured yet'}
            </div>
            <div className="text-[11px] mt-1 max-w-xs font-sans">
              Outbound DNS queries, C2 connections, or HTTP downloads initiated in the guest will be intercepted and evaluated against IDS signatures here.
            </div>
          </div>
        ) : (
          <div className="space-y-1.5">
            {filteredSinks.map((s) => {
              const hasAlerts = s.ids_alerts && s.ids_alerts.length > 0;
              const hasDetails = hasAlerts || Boolean(s.tls_decrypted) || Boolean(s.request_body) || (s.headers && Object.keys(s.headers).length > 0);
              const isExpanded = expandedSinkId === s.id;

              return (
                <div
                  key={s.id}
                  onClick={() => hasDetails && setExpandedSinkId(isExpanded ? null : s.id)}
                  className={`p-2.5 rounded-lg bg-surface border text-xs transition-all ${
                    hasAlerts
                      ? 'border-red-500/30 hover:border-red-500/50 hover:bg-red-950/10 cursor-pointer'
                      : s.tls_decrypted
                      ? 'border-emerald-500/30 hover:border-emerald-500/50 hover:bg-emerald-950/10 cursor-pointer'
                      : hasDetails
                      ? 'border-subtle hover:bg-elevated cursor-pointer'
                      : 'border-subtle hover:bg-elevated'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2 min-w-0">
                      {hasDetails && (
                        <div className={hasAlerts ? 'text-red-400 shrink-0' : 'text-emerald-400 shrink-0'}>
                          {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </div>
                      )}
                      <span className="text-[10px] text-cyan-400 font-bold shrink-0">
                        +{s.relative_sec.toFixed(2)}s
                      </span>
                      {getProtocolBadge(s.type, s)}
                      <span className="text-[10px] text-faint shrink-0">
                        PID {s.pid || '-'}
                      </span>
                      <span className="text-slate-100 font-bold truncate max-w-sm" title={s.request}>
                        {s.request}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[10px] font-mono text-faint">
                        {s.bytes > 0 ? `${s.bytes} B` : ''}
                      </span>
                      <span
                        className={`text-[9px] px-1.5 py-0.5 rounded font-bold uppercase ${
                          s.status === 'blocked'
                            ? 'bg-red-500/15 text-red-300 border border-red-500/30'
                            : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                        }`}
                      >
                        {s.response ? `${s.response}` : s.status.toUpperCase()}
                      </span>
                    </div>
                  </div>

                  {/* Flow response subline */}
                  {s.response && s.response !== '200 OK' && (
                    <div className="text-[11px] text-slate-400 pl-2 border-l border-subtle truncate mt-1">
                      ↳ <span className="text-emerald-400">{s.response}</span>
                    </div>
                  )}

                  {/* IDS Alert Badges in Table Row */}
                  {hasAlerts && (
                    <div className="flex flex-wrap items-center gap-1.5 mt-2">
                      {s.ids_alerts!.map((alert, idx) => (
                        <span
                          key={idx}
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold flex items-center gap-1 border shadow-sm ${
                            alert.severity === 'critical'
                              ? 'bg-red-500/20 text-red-300 border-red-500/40 animate-pulse'
                              : alert.severity === 'high'
                              ? 'bg-red-500/15 text-red-400 border-red-500/30'
                              : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                          }`}
                        >
                          <ShieldAlert className="h-3 w-3 shrink-0" />
                          <span>🚨 [SID {alert.sid}] {alert.name}</span>
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Expanded Decrypted TLS Stream Card */}
                  {isExpanded && s.tls_decrypted && (
                    <div className="mt-2.5 pt-2 border-t border-emerald-500/20 space-y-2.5 bg-slate-950/70 p-3 rounded-lg border border-emerald-500/30 animate-in fade-in duration-150">
                      <div className="flex items-center justify-between text-[11px] font-bold text-emerald-300 font-mono">
                        <span className="flex items-center gap-1.5">
                          <Lock className="h-3.5 w-3.5 text-emerald-400" />
                          <span>Cleartext HTTPS Decrypted Stream</span>
                        </span>
                        <span className="text-[9px] px-1.5 py-0.2 rounded bg-emerald-500/20 border border-emerald-500/30 text-emerald-200 uppercase font-bold">
                          SNI: {s.sni || 'default'}
                        </span>
                      </div>

                      {/* Decrypted Headers */}
                      {s.headers && Object.keys(s.headers).length > 0 && (
                        <div className="space-y-1">
                          <span className="text-[10px] uppercase font-bold text-faint">Decrypted HTTP Headers:</span>
                          <div className="grid grid-cols-2 gap-x-2 gap-y-1 bg-black/50 p-2 rounded border border-subtle text-[10px]">
                            {Object.entries(s.headers).map(([k, v]) => (
                              <div key={k} className="truncate">
                                <span className="text-cyan-400 font-semibold">{k}:</span> <span className="text-slate-300">{v}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Decrypted Request Body */}
                      {s.request_body && (
                        <div className="space-y-1">
                          <div className="flex items-center justify-between text-[10px] uppercase font-bold text-faint">
                            <span>Request Payload ({s.request_body.length} chars):</span>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                handleCopy(s.request_body!, `req-${s.id}`);
                              }}
                              className="flex items-center gap-1 text-slate-400 hover:text-white transition-colors"
                            >
                              {copiedKey === `req-${s.id}` ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              <span>{copiedKey === `req-${s.id}` ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <pre className="p-2 rounded bg-black/80 border border-emerald-500/30 text-emerald-300 font-mono text-[10px] overflow-x-auto max-h-40 whitespace-pre-wrap break-all select-text">
                            {s.request_body}
                          </pre>

                          {/* Sensitive parameter/credential callout */}
                          {/(bot[0-9]{8,10}:|token|password|passwd|key=|hwid=|login=|user=)/i.test(s.request_body) && (
                            <div className="p-1.5 rounded bg-amber-500/10 border border-amber-500/30 flex items-center gap-1.5 text-[10px] text-amber-300 font-semibold">
                              <Key className="h-3 w-3 text-amber-400 shrink-0" />
                              <span>Sensitive Credential / C2 Token Identified in Payload</span>
                            </div>
                          )}
                        </div>
                      )}

                      {/* Decrypted Response Body */}
                      {s.response_body && (
                        <div className="space-y-1">
                          <span className="text-[10px] uppercase font-bold text-faint">Decrypted Response:</span>
                          <pre className="p-1.5 rounded bg-black/40 border border-subtle text-slate-300 font-mono text-[10px] truncate">
                            {s.response_body}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Expanded Suricata IDS Detail Inspector */}
                  {isExpanded && hasAlerts && (
                    <div className="mt-2.5 pt-2 border-t border-red-500/20 space-y-2 bg-slate-950/60 p-2.5 rounded-lg border border-red-500/30 animate-in fade-in duration-150">
                      <div className="flex items-center justify-between text-[11px] font-bold text-red-400 font-mono">
                        <span className="flex items-center gap-1.5">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          <span>Suricata Network IDS Rule Matches</span>
                        </span>
                        <span className="text-[9px] px-1.5 py-0.2 rounded bg-red-500/20 border border-red-500/30 text-red-300 uppercase font-bold">
                          {s.ids_alerts![0].severity} Severity
                        </span>
                      </div>

                      {s.ids_alerts!.map((alert, idx) => (
                        <div key={idx} className="space-y-1 text-[11px] font-mono pt-1 border-t border-slate-800 first:border-0 first:pt-0">
                          <div className="text-slate-100 font-bold">{alert.name}</div>
                          <div className="grid grid-cols-2 gap-2 text-[10px] text-faint">
                            <div>
                              <span className="text-slate-400">Rule SID:</span>{' '}
                              <span className="text-cyan-400 font-semibold">{alert.sid}</span>
                            </div>
                            <div>
                              <span className="text-slate-400">Category:</span>{' '}
                              <span className="text-slate-300 capitalize font-medium">{alert.category.replace('_', ' ')}</span>
                            </div>
                            {alert.mitre_technique && (
                              <div>
                                <span className="text-slate-400">ATT&amp;CK:</span>{' '}
                                <span className="text-indigo-400 font-semibold">{alert.mitre_technique}</span>
                              </div>
                            )}
                            {alert.pattern && (
                              <div className="col-span-2">
                                <span className="text-slate-400">Rule Logic:</span>{' '}
                                <span className="text-slate-300">{alert.pattern}</span>
                              </div>
                            )}
                          </div>
                          {alert.evidence && (
                            <div className="mt-1 p-1.5 rounded bg-black/70 border border-slate-800 text-[10px] text-emerald-400 break-all font-mono">
                              <span className="text-slate-500 block text-[9px] uppercase font-bold">Matched Flow Evidence:</span>
                              {alert.evidence}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

import React, { useState, useMemo } from 'react';
import {
  Globe,
  Radio,
  Download,
  ShieldCheck,
  Server,
  Lock,
  ArrowRight,
  WifiOff,
  Search,
  ExternalLink,
} from 'lucide-react';
import { NetworkSinkEntry } from '../../types/telemetry';

interface NetworkSinksViewProps {
  sinks: NetworkSinkEntry[];
  sessionId?: string;
}

export const NetworkSinksView: React.FC<NetworkSinksViewProps> = ({ sinks, sessionId }) => {
  const [filterQuery, setFilterQuery] = useState('');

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
    if (!filterQuery.trim()) return sinks;
    const q = filterQuery.toLowerCase();
    return sinks.filter(
      (s) =>
        s.request.toLowerCase().includes(q) ||
        s.type.toLowerCase().includes(q) ||
        s.response.toLowerCase().includes(q) ||
        s.status.toLowerCase().includes(q)
    );
  }, [sinks, filterQuery]);

  const getProtocolBadge = (type: string) => {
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
        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-purple-500/15 text-purple-300 border border-purple-500/30">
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
            <div className="font-bold text-xs">AIR-GAPPED NETWORK SINK ACTIVE</div>
            <div className="text-[11px] text-muted font-sans mt-0.5">
              Guest interfaces restricted to virtual bridge (192.168.100.1). DNS and HTTP traffic forwarded to internal sinks and recorded to PCAP in real time.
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
      <div className="grid grid-cols-3 gap-2 mb-3">
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">DNS Queries</div>
          <div className="text-base font-bold text-cyan-400 mt-0.5">
            {sinks.filter((s) => s.type === 'dns').length}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">HTTP / TLS Sinks</div>
          <div className="text-base font-bold text-indigo-400 mt-0.5">
            {sinks.filter((s) => s.type === 'https' || s.type === 'http').length}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">PCAP Dump Status</div>
          <div className="text-base font-bold text-emerald-400 mt-0.5 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-record" />
            <span>RECORDING</span>
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="relative mb-2">
        <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-faint" />
        <input
          type="text"
          placeholder="Filter network requests, domains, status..."
          value={filterQuery}
          onChange={(e) => setFilterQuery(e.target.value)}
          className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-subtle text-xs text-primary placeholder-faint focus:outline-none focus:border-cyan-500 transition-colors"
        />
      </div>

      {/* Intercepted Sink Events Table (ANY.RUN Style) */}
      <div className="flex-1 overflow-y-auto pr-1">
        {filteredSinks.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-48 text-center text-faint">
            <Globe className="h-8 w-8 mb-2 opacity-40 text-cyan-400" />
            <div className="font-semibold text-xs text-slate-300">No network sinks captured yet</div>
            <div className="text-[11px] mt-1 max-w-xs font-sans">
              Outbound DNS queries, C2 connections, or HTTP downloads initiated in the guest will be intercepted and logged here.
            </div>
          </div>
        ) : (
          <div className="space-y-1.5">
            {filteredSinks.map((s) => (
              <div
                key={s.id}
                className="p-2 rounded-lg bg-surface hover:bg-elevated border border-subtle text-xs transition-colors group"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[10px] text-cyan-400 font-bold shrink-0">
                      +{s.relative_sec.toFixed(2)}s
                    </span>
                    {getProtocolBadge(s.type)}
                    <span className="text-[10px] text-faint shrink-0">
                      PID {s.pid || '-'}
                    </span>
                    <span className="text-slate-100 font-bold truncate" title={s.request}>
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

                {s.response && s.response !== '200 OK' && (
                  <div className="text-[11px] text-slate-400 pl-2 border-l border-subtle truncate mt-1">
                    ↳ <span className="text-emerald-400">{s.response}</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

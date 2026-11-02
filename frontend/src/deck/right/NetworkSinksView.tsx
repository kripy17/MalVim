import React from 'react';
import {
  Globe,
  Radio,
  Download,
  ShieldCheck,
  Server,
  Lock,
  ArrowRight,
  WifiOff,
} from 'lucide-react';
import { NetworkSinkEntry } from '../../types/telemetry';

interface NetworkSinksViewProps {
  sinks: NetworkSinkEntry[];
}

export const NetworkSinksView: React.FC<NetworkSinksViewProps> = ({ sinks }) => {
  const handleDownloadPcap = () => {
    // Generate synthetic dummy PCAP bytes with valid PCAP magic header (0xa1b2c3d4)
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
    a.download = `malvim_session_capture.pcap`;
    a.click();
    URL.revokeObjectURL(url);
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
            <div className="font-bold text-xs">AIR-GAPPED NETWORK SIMULATOR ACTIVE</div>
            <div className="text-[11px] text-muted font-sans mt-0.5">
              Guest VM interfaces are isolated on virtual bridge <code className="text-cyan-300 font-mono">br_malvim</code> (192.168.100.1). Zero outbound WAN traffic is permitted.
            </div>
          </div>
        </div>

        <button
          onClick={handleDownloadPcap}
          className="press flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-semibold shadow-md shadow-cyan-600/30 transition-colors flex-shrink-0"
        >
          <Download className="h-3.5 w-3.5" />
          <span>Download PCAP</span>
        </button>
      </div>

      {/* Captured PCAP Frame Stats */}
      <div className="grid grid-cols-3 gap-2 mb-3">
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">DNS Queries Sinked</div>
          <div className="text-base font-bold text-cyan-400 mt-0.5">
            {sinks.filter((s) => s.type === 'dns').length}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">Synthetic TLS Handshakes</div>
          <div className="text-base font-bold text-indigo-400 mt-0.5">
            {sinks.filter((s) => s.type === 'https' || s.type === 'http').length}
          </div>
        </div>
        <div className="p-2 rounded-lg bg-inset border border-subtle">
          <div className="text-[10px] text-faint uppercase font-bold">PCAP Recorder Status</div>
          <div className="text-base font-bold text-emerald-400 mt-0.5 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-record" />
            <span>RECORDING</span>
          </div>
        </div>
      </div>

      {/* Intercepted Sink Events Table */}
      <div className="flex-1 overflow-y-auto pr-1">
        <div className="text-[11px] font-mono text-faint uppercase tracking-wider mb-2">
          Real-Time Interception Stream
        </div>

        <div className="space-y-2">
          {sinks.map((s) => (
            <div
              key={s.id}
              className="p-2.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-xs transition-colors"
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] text-cyan-400 font-bold">
                    [T+{s.relative_sec.toFixed(2)}s]
                  </span>
                  <span className="px-1.5 py-0.2 rounded font-mono text-[10px] uppercase bg-indigo-500/10 text-indigo-300 border border-indigo-500/20 font-semibold">
                    {s.type}
                  </span>
                  <span className="text-[10px] text-faint">PID {s.pid}</span>
                </div>

                <span className="text-[10px] px-1.5 py-0.2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-mono">
                  {s.status.toUpperCase()}
                </span>
              </div>

              <div className="flex items-center gap-2 text-slate-200 truncate">
                <span className="text-faint">Req:</span>
                <span className="text-indigo-300">{s.request}</span>
              </div>

              <div className="flex items-center gap-2 text-muted text-[11px] truncate mt-0.5">
                <span className="text-faint">Resp:</span>
                <span className="text-emerald-300">{s.response}</span>
                <span className="text-[10px] text-faint">({s.bytes} B)</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

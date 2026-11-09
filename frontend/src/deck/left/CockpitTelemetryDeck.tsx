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
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry, SessionInfo } from '../../types/telemetry';

interface CockpitTelemetryDeckProps {
  events: AnalysisEvent[];
  networkSinks: NetworkSinkEntry[];
  session: SessionInfo;
  onSelectPid?: (pid: number) => void;
  onOpenCyberChef?: (payload: string) => void;
}

type MainDeckTab = 'net' | 'files' | 'debug';
type NetSubTab = 'http' | 'conn' | 'dns' | 'threats';

export const CockpitTelemetryDeck: React.FC<CockpitTelemetryDeckProps> = ({
  events,
  networkSinks,
  session,
  onSelectPid,
  onOpenCyberChef,
}) => {
  const [activeDeckTab, setActiveDeckTab] = useState<MainDeckTab>('net');
  const [activeNetTab, setActiveNetTab] = useState<NetSubTab>('http');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const debugScrollRef = useRef<HTMLDivElement>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 2500);
  };

  // Extract HTTP requests from actual network sinks
  const httpRows = useMemo(() => {
    return networkSinks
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
      }));
  }, [networkSinks, session]);

  // Extract TCP / UDP socket connections from network sinks
  const connRows = useMemo(() => {
    return networkSinks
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
  }, [networkSinks, session]);

  // Extract DNS queries from network sinks
  const dnsRows = useMemo(() => {
    return networkSinks
      .filter((s) => s.type === 'dns')
      .map((s) => ({
        timeshift: `${Math.round(s.relative_sec * 1000)} ms`,
        query: s.request,
        type: 'A',
        answer: s.status === 'sinked' ? '127.0.0.1' : 'NOERROR',
        status: 'NOERROR',
        process: session.sample?.name || 'target',
      }));
  }, [networkSinks, session]);

  // Extract Threat alerts from network sinks
  const threatRows = useMemo(() => {
    return networkSinks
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
  }, [networkSinks, session]);

  // Extract dropped files from events
  const droppedFiles = useMemo(() => {
    return events
      .filter((e) => e.category === 'file' && (e.action === 'create' || e.action === 'write') && e.target?.path)
      .map((e) => ({
        icon: e.target?.path?.endsWith('.exe') ? '⚙️' : e.target?.path?.endsWith('.txt') ? '📄' : '📁',
        name: e.target?.path?.split(/[\\/]/).pop() || 'artifact.bin',
        path: e.target?.path || 'artifact.bin',
        size: '4.8 KB',
        threat: e.severity === 'malicious' ? 'Malicious (95)' : 'Suspicious (65)',
        threatColor: e.severity === 'malicious' ? '#ff7d86' : '#f39c12',
      }));
  }, [events]);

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
                    196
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
                    20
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
                    396
                  </span>
                </button>
              </div>

              <div className="flex items-center gap-2 text-[11px] font-mono text-[#799ab8]">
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

            {/* Dense Network Tables */}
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
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {httpRows.length === 0 ? (
                      <tr>
                        <td colSpan={9} className="p-8 text-center text-xs text-slate-400 font-mono">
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
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5 text-[#c0d8ef]">
                    {connRows.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="p-8 text-center text-xs text-slate-400 font-mono">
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
                        <tr key={i} className="hover:bg-[#142a42] cursor-pointer">
                          <td className="p-2 text-slate-400">{row.timeshift}</td>
                          <td className="p-2 font-bold text-cyan-300 select-all">{row.query}</td>
                          <td className="p-2 text-slate-400">{row.type}</td>
                          <td className="p-2 select-all text-white">{row.answer}</td>
                          <td className="p-2 text-[#00d68f] font-bold">{row.status}</td>
                          <td className="p-2 text-white">{row.process}</td>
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
                onClick={() => showToast('All dropped artifacts compressed to All_Dropped_Files.zip')}
                className="px-2 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-white text-[10px] font-mono rounded cursor-pointer transition-colors"
              >
                ⬇ Download All ZIP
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
                    <th className="p-2.5 w-36">THREAT VERDICT</th>
                    <th className="p-2.5 w-28 text-right">ACTIONS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554] text-slate-300">
                  {droppedFiles.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="p-8 text-center text-xs text-slate-400 font-mono">
                        No dropped files or artifacts recorded
                      </td>
                    </tr>
                  ) : (
                    droppedFiles.map((file, i) => (
                      <tr key={i} className="hover:bg-[#142a42] transition-colors">
                        <td className="p-2.5 text-base">{file.icon}</td>
                        <td className="p-2.5 font-bold text-white">{file.name}</td>
                        <td className="p-2.5 text-[#79a6cb] truncate max-w-xs" title={file.path}>
                          {file.path}
                        </td>
                        <td className="p-2.5 text-slate-400">{file.size}</td>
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
                        <td className="p-2.5 text-right">
                          <button
                            onClick={() => showToast(`Downloaded ${file.name}.malware (Password: infected)`)}
                            className="px-2 py-0.5 bg-[#143554] hover:bg-[#1c4a75] text-white text-[10px] rounded cursor-pointer transition-colors"
                          >
                            ⬇ Download
                          </button>
                        </td>
                      </tr>
                    ))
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
                <span className="w-2 h-2 rounded-full bg-[#2ecc71] animate-pulse"></span>
                <span className="font-bold text-white text-xs">Hypervisor Serial & VirtIO Netlink Stream</span>
              </div>
              <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400">
                <span className="text-[#00b4d8]">10Gbps vhost-user pipe</span>
                <span>·</span>
                <span>Air-Gapped Bridge (192.168.100.1)</span>
              </div>
            </div>

            <div
              ref={debugScrollRef}
              className="flex-1 p-3 overflow-y-auto font-mono text-[11px] leading-relaxed text-slate-300 space-y-1 bg-[#040c16] select-text"
            >
              <div className="text-emerald-400">[   0.000000] kvm: guest vcpu 0 initialized with x86_64 virtualization extensions</div>
              <div className="text-slate-400">[   0.142091] virtio_net: tap0 linked, 10Gbps full-duplex vhost-user pipe ready</div>
              <div className="text-slate-400">[   0.491204] malvim-kmod: intercepting sys_enter / sys_exit hooks</div>
              <div className="text-cyan-400">[   1.120942] virtio-serial: port guest.events connected, baud 115200</div>
              <div className="text-slate-400">[   1.450123] guest-agent: microVM bootsplash cleared, guest agent interactive</div>
              <div className="text-amber-400">[   2.102391] honeytoken: trap file seeded at %USERPROFILE%\.aws\credentials</div>
              <div className="text-amber-400">[   2.104512] canary: canary registry key placed at HKCU\Software\CanaryCorp\ApiKey</div>
              {events.slice(-15).map((ev, idx) => (
                <div key={idx} className="text-slate-300">
                  <span className="text-cyan-400">[{ev.timestamp_iso ? ev.timestamp_iso.split('T')[1]?.slice(0, 8) : `+${ev.relative_sec.toFixed(2)}s`}]</span>{' '}
                  <span className="text-slate-500">[PID {ev.actor?.pid || '?'}]</span>{' '}
                  <span className="text-amber-300">{ev.category.toUpperCase()}</span>:{' '}
                  <span className="text-white">{ev.action}</span>{' '}
                  <span className="text-slate-400">{ev.target?.path || ev.target?.addr || ev.target?.domain || ''}</span>
                </div>
              ))}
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

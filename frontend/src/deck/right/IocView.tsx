import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Fingerprint,
  Download,
  Copy,
  Check,
  Search,
  Globe,
  FileCode,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ExternalLink,
  Layers,
  Zap,
} from 'lucide-react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  IocBundle,
  NetworkIoc,
  FileIoc,
} from '../../types/telemetry';
import { IntelPivotDropdown } from '../../components/common/IntelPivotDropdown';
import { useTelemetryContext } from '../../context/TelemetryContext';
import { downloadAuthenticatedUrl } from '../../utils/authClient';

export interface SecondaryPayload {
  payload_id: string;
  name: string;
  path: string;
  size_bytes: number;
  sha256: string;
  mime_type: string;
  architecture: string;
  threat_verdict: string;
  tags: string[];
}

interface IocViewProps {
  sessionId?: string;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  onDetonateChild?: (childData: any) => void;
}

export const IocView: React.FC<IocViewProps> = ({
  sessionId,
  events = [],
  networkSinks = [],
  onDetonateChild,
}) => {
  const navigate = useNavigate();
  const { sendPayloadToCyberChef } = useTelemetryContext();

  const [iocBundle, setIocBundle] = useState<IocBundle | null>(null);
  const [secondaryPayloads, setSecondaryPayloads] = useState<SecondaryPayload[]>([]);
  const [detonatingPayloadId, setDetonatingPayloadId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copiedHashes, setCopiedHashes] = useState(false);
  const [filterType, setFilterType] = useState<'all' | 'network' | 'files'>('all');

  // Fetch IOCs and secondary payloads from backend API on mount or sessionId change
  useEffect(() => {
    if (!sessionId || sessionId === 'standby') {
      return;
    }

    let isMounted = true;
    const fetchIocsAndPayloads = async () => {
      try {
        const resp = await fetch(`/api/v1/sessions/${sessionId}/iocs`);
        if (resp.ok && isMounted) {
          const data: IocBundle = await resp.json();
          setIocBundle(data);
        }
      } catch (err) {
        console.warn('Failed to fetch session IOCs:', err);
      }

      try {
        const pResp = await fetch(`/api/v1/sessions/${sessionId}/secondary_payloads`);
        if (pResp.ok && isMounted) {
          const pData = await pResp.json();
          if (Array.isArray(pData)) {
            setSecondaryPayloads(pData);
          }
        }
      } catch (err) {
        console.warn('Failed to fetch secondary payloads:', err);
      }
    };

    fetchIocsAndPayloads();
    const interval = setInterval(fetchIocsAndPayloads, 4000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [sessionId]);

  const handleDetonateChild = async (payloadId: string) => {
    if (!sessionId || detonatingPayloadId) return;
    setDetonatingPayloadId(payloadId);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/secondary_payloads/${payloadId}/detonate`, {
        method: 'POST',
      });
      if (resp.ok) {
        const childData = await resp.json();
        if (onDetonateChild) {
          onDetonateChild(childData);
        }
      }
    } catch (err) {
      console.error('Failed to detonate secondary payload:', err);
    } finally {
      setDetonatingPayloadId(null);
    }
  };

  // Client-side synthesis fallback if backend bundle not yet populated
  const synthesizedBundle = useMemo<IocBundle>(() => {
    if (iocBundle) return iocBundle;

    const net: NetworkIoc[] = [];
    const seenNet = new Set<string>();

    networkSinks.forEach((s) => {
      if (s.type === 'dns') {
        const domain = s.request.replace(/^(A|AAAA|CNAME|MX|TXT|PTR|NS|SOA)\s+/i, '').trim();
        if (domain && !seenNet.has(`domain:${domain}`)) {
          seenNet.add(`domain:${domain}`);
          net.push({ type: 'domain', value: domain, protocol: 'DNS', first_seen: s.relative_sec });
        }
      } else if (s.type === 'http' || s.type === 'https') {
        if (s.request && !seenNet.has(`url:${s.request}`)) {
          seenNet.add(`url:${s.request}`);
          net.push({
            type: 'url',
            value: s.request,
            protocol: s.type.toUpperCase(),
            first_seen: s.relative_sec,
          });
        }
      }
    });

    events.forEach((e) => {
      if (e.target?.domain && !seenNet.has(`domain:${e.target.domain}`)) {
        seenNet.add(`domain:${e.target.domain}`);
        net.push({
          type: 'domain',
          value: e.target.domain,
          protocol: 'DNS',
          first_seen: e.relative_sec,
        });
      }
      if (e.target?.addr && !seenNet.has(`ipv4:${e.target.addr}`) && e.target.addr !== '127.0.0.1') {
        seenNet.add(`ipv4:${e.target.addr}`);
        net.push({
          type: 'ipv4',
          value: e.target.addr,
          protocol: e.target.protocol || 'TCP',
          first_seen: e.relative_sec,
        });
      }
    });

    const files: FileIoc[] = [];
    const seenFiles = new Set<string>();
    events.forEach((e) => {
      if (
        e.category === 'file' &&
        (e.action === 'write' || e.action === 'create' || e.action === 'execve')
      ) {
        const p = e.target?.path || '';
        if (p && !seenFiles.has(p)) {
          seenFiles.add(p);
          const details = (e.target?.details as Record<string, unknown>) || {};
          files.push({
            path: p,
            sha256: String(
              details.sha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
            ),
            size: Number(details.size) || 1024,
            yara_rules: e.tags.filter((t) => t.startsWith('YARA') || t.includes('Malware')),
            threat:
              e.severity === 'malicious'
                ? 'malicious'
                : e.severity === 'suspicious'
                ? 'suspicious'
                : 'clean',
          });
        }
      }
    });

    return {
      session_id: sessionId || 'session',
      network: net,
      files,
      mitre_techniques: [],
    };
  }, [iocBundle, networkSinks, events, sessionId]);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleCopyHashes = () => {
    const hashes = synthesizedBundle.files.map((f) => f.sha256).filter(Boolean);
    if (hashes.length === 0) return;
    navigator.clipboard.writeText(hashes.join('\n'));
    setCopiedHashes(true);
    setTimeout(() => setCopiedHashes(false), 2000);
  };

  const handleExport = (format: 'stix2' | 'csv') => {
    if (sessionId && sessionId !== 'standby') {
      void downloadAuthenticatedUrl(
        `/api/v1/sessions/${sessionId}/iocs/export?format=${format}`,
        `${sessionId}_iocs.${format === 'stix2' ? 'json' : 'csv'}`
      );
      return;
    }

    // Client-side fallback export
    let content = '';
    let mime = 'text/plain';
    const filename = `openware_iocs.${format === 'stix2' ? 'json' : 'csv'}`;

    if (format === 'stix2') {
      mime = 'application/json';
      content = JSON.stringify(
        {
          type: 'bundle',
          id: `bundle--${Date.now()}`,
          spec_version: '2.1',
          objects: synthesizedBundle.network.map((n) => ({
            type: 'indicator',
            spec_version: '2.1',
            id: `indicator--${Math.random()}`,
            name: n.value,
            pattern: `[${n.type === 'domain' ? 'domain-name' : 'ipv4-addr'}:value = '${n.value}']`,
            pattern_type: 'stix',
          })),
        },
        null,
        2
      );
    } else {
      mime = 'text/csv';
      const lines = ['type,value,protocol,first_seen'];
      synthesizedBundle.network.forEach((n) =>
        lines.push(`network,${n.value},${n.protocol},${n.first_seen}`)
      );
      synthesizedBundle.files.forEach((f) => lines.push(`file,${f.sha256},N/A,0`));
      content = lines.join('\n');
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredNetwork = useMemo(() => {
    if (filterType === 'files') return [];
    if (!searchQuery.trim()) return synthesizedBundle.network;
    const q = searchQuery.toLowerCase();
    return synthesizedBundle.network.filter(
      (n) =>
        n.value.toLowerCase().includes(q) ||
        n.type.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q)
    );
  }, [synthesizedBundle.network, searchQuery, filterType]);

  const filteredFiles = useMemo(() => {
    if (filterType === 'network') return [];
    if (!searchQuery.trim()) return synthesizedBundle.files;
    const q = searchQuery.toLowerCase();
    return synthesizedBundle.files.filter(
      (f) =>
        f.path.toLowerCase().includes(q) ||
        f.sha256.toLowerCase().includes(q) ||
        f.threat.toLowerCase().includes(q)
    );
  }, [synthesizedBundle.files, searchQuery, filterType]);

  const totalIocsCount = synthesizedBundle.network.length + synthesizedBundle.files.length;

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
              placeholder="Search IOCs, hashes, domains..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-7 pr-2 py-1 text-[11px] bg-slate-900 border border-slate-800 rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Filter Chips */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              onClick={() => setFilterType('all')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors cursor-pointer ${
                filterType === 'all'
                  ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({totalIocsCount})
            </button>
            <button
              onClick={() => setFilterType('network')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                filterType === 'network'
                  ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="h-3 w-3 text-cyan-400" />
              <span>Network ({synthesizedBundle.network.length})</span>
            </button>
            <button
              onClick={() => setFilterType('files')}
              className={`px-2 py-0.5 rounded text-[11px] transition-colors flex items-center gap-1 cursor-pointer ${
                filterType === 'files'
                  ? 'bg-slate-800 text-indigo-300 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileCode className="h-3 w-3 text-indigo-400" />
              <span>Files &amp; Hashes ({synthesizedBundle.files.length})</span>
            </button>
          </div>
        </div>

        {/* Action Buttons: Copy Hashes, Export STIX 2.1, CSV */}
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            onClick={handleCopyHashes}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-[11px] font-medium transition-colors cursor-pointer border border-slate-700"
            title="Copy all unique SHA256 hashes newline-separated"
          >
            {copiedHashes ? (
              <Check className="h-3 w-3 text-emerald-400" />
            ) : (
              <Copy className="h-3 w-3" />
            )}
            <span>{copiedHashes ? 'Copied' : 'Copy Hashes'}</span>
          </button>

          <button
            onClick={() => handleExport('stix2')}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-mono text-[11px] font-semibold transition-colors cursor-pointer shadow-sm"
            title="Export STIX 2.1 Threat Intelligence JSON"
          >
            <Download className="h-3 w-3" />
            <span>STIX 2.1</span>
          </button>

          <button
            onClick={() => handleExport('csv')}
            className="hidden sm:flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px] transition-colors cursor-pointer border border-slate-700"
            title="Export CSV"
          >
            <Download className="h-3 w-3" />
            <span>CSV</span>
          </button>
        </div>
      </div>

      {/* Main Content Area */}
      <div className="flex-1 overflow-y-auto p-2 space-y-3">
        {/* Section 0: Dropped Secondary Payloads & Recursive Detonation Queue */}
        {secondaryPayloads.length > 0 && (
          <div className="rounded border border-amber-500/40 bg-[#080C14] overflow-hidden shadow-[0_0_15px_rgba(245,158,11,0.1)]">
            <div className="h-7 px-2.5 bg-amber-500/10 border-b border-amber-500/30 flex items-center justify-between text-[11px] font-bold text-amber-300">
              <div className="flex items-center gap-1.5">
                <Zap className="h-3.5 w-3.5 text-amber-400" />
                <span>Captured Secondary Payloads ({secondaryPayloads.length})</span>
              </div>
              <span className="text-[10px] text-amber-400/80 font-normal">
                Recursive Detonation Ready
              </span>
            </div>

            <div className="divide-y divide-slate-800/60">
              {secondaryPayloads.map((payload) => (
                <div
                  key={payload.payload_id}
                  className="px-2.5 py-1.5 flex items-center justify-between gap-3 hover:bg-slate-800/40 transition-colors"
                >
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <FileCode className="h-4 w-4 text-amber-400 shrink-0" />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-slate-100 truncate" title={payload.name}>
                          {payload.name}
                        </span>
                        <span className="text-[10px] text-slate-400">
                          {(payload.size_bytes / 1024).toFixed(1)} KB
                        </span>
                        <span className="text-[9px] px-1 py-0.2 rounded bg-slate-800 text-slate-300 border border-slate-700">
                          {payload.architecture}
                        </span>
                        {payload.threat_verdict === 'malicious' ? (
                          <span className="text-[8px] font-bold px-1 py-0.2 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40">
                            MALICIOUS
                          </span>
                        ) : payload.threat_verdict === 'suspicious' ? (
                          <span className="text-[8px] font-bold px-1 py-0.2 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                            SUSPICIOUS
                          </span>
                        ) : null}
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono truncate select-all" title={payload.sha256}>
                        {payload.sha256}
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleDetonateChild(payload.payload_id)}
                    disabled={detonatingPayloadId === payload.payload_id}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 active:bg-amber-500/40 text-amber-200 border border-amber-500/50 text-[11px] font-mono font-bold transition-all shadow-sm shrink-0 cursor-pointer disabled:opacity-50"
                    title="Recursively spawn child detonation session with this dropped payload"
                  >
                    <Zap className={`h-3 w-3 text-amber-400 ${detonatingPayloadId === payload.payload_id ? 'animate-bounce' : ''}`} />
                    <span>{detonatingPayloadId === payload.payload_id ? 'Spawning...' : '⚡ Detonate Child'}</span>
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Section 1: File Hashes & Dropped Binaries */}
        {(filterType === 'all' || filterType === 'files') && (
          <div className="rounded border border-slate-800 bg-[#080C14] overflow-hidden">
            {/* Section Header */}
            <div className="h-7 px-2.5 bg-slate-900/60 border-b border-slate-800 flex items-center justify-between text-[11px] font-bold text-slate-300">
              <div className="flex items-center gap-1.5">
                <FileCode className="h-3.5 w-3.5 text-indigo-400" />
                <span>Dropped Binaries &amp; File Hashes ({filteredFiles.length})</span>
              </div>
            </div>

            {/* Table Header - 28px */}
            <div className="h-7 bg-[#080C14] border-b border-slate-800/80 text-[10px] font-mono text-slate-400 uppercase tracking-wider font-semibold px-2 flex items-center shrink-0">
              <div className="w-48 shrink-0">File Path / Name</div>
              <div className="w-16 shrink-0 text-right pr-2">Size</div>
              <div className="flex-1 min-w-0 pr-2">SHA-256 Hash</div>
              <div className="w-20 shrink-0 text-center">Threat</div>
              <div className="w-24 shrink-0 text-right pr-1">OSINT</div>
            </div>

            {/* Rows */}
            {filteredFiles.length === 0 ? (
              <div className="p-3 text-center text-slate-500 text-xs">No matching file IOCs found</div>
            ) : (
              <div>
                {filteredFiles.map((f, idx) => (
                  <div
                    key={idx}
                    className="h-7 px-2 border-b border-slate-800/30 flex items-center font-mono text-xs even:bg-slate-900/25 hover:bg-slate-800/50 transition-colors"
                  >
                    {/* Path */}
                    <div className="w-48 shrink-0 truncate text-slate-200 font-medium select-all" title={f.path}>
                      {f.path}
                    </div>

                    {/* Size */}
                    <div className="w-16 shrink-0 text-right pr-2 text-slate-400 text-[10px]">
                      {(f.size / 1024).toFixed(1)}K
                    </div>

                    {/* SHA256 with copy */}
                    <div className="flex-1 min-w-0 pr-2 flex items-center gap-1.5 overflow-hidden">
                      <span className="text-slate-300 truncate font-mono text-[11px] select-all">
                        {f.sha256}
                      </span>
                      <button
                        onClick={() => handleCopy(f.sha256, `sha-${idx}`)}
                        className="text-slate-500 hover:text-slate-200 p-0.5"
                        title="Copy SHA256"
                      >
                        {copiedKey === `sha-${idx}` ? (
                          <Check className="h-2.5 w-2.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-2.5 w-2.5" />
                        )}
                      </button>
                    </div>

                    {/* Threat */}
                    <div className="w-20 shrink-0 text-center">
                      <span
                        className={`px-1.5 py-0.2 rounded text-[9px] font-bold uppercase ${
                          f.threat === 'malicious'
                            ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                            : f.threat === 'suspicious'
                            ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {f.threat}
                      </span>
                    </div>

                    {/* OSINT Links & CyberChef */}
                    <div className="w-32 shrink-0 flex items-center justify-end gap-1.5 text-[10px]">
                      <button
                        onClick={() => {
                          sendPayloadToCyberChef(f.sha256);
                          navigate('/tools/cyberchef');
                        }}
                        className="px-1 py-0.2 rounded bg-amber-500/15 hover:bg-amber-500/30 text-amber-300 border border-amber-500/30 text-[9px] font-bold cursor-pointer"
                        title="Send hash to CyberChef Studio"
                      >
                        🍳 Chef
                      </button>
                      <IntelPivotDropdown value={f.sha256} type="hash" compact />
                      <a
                        href={`https://www.virustotal.com/gui/file/${f.sha256}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5 hover:underline"
                        title="Search hash on VirusTotal"
                      >
                        <span>VT</span>
                        <ExternalLink className="h-2.5 w-2.5" />
                      </a>
                      <a
                        href={`https://malware-bazaar.abuse.ch/sample/${f.sha256}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-indigo-400 hover:text-indigo-300 flex items-center gap-0.5 hover:underline"
                        title="Search hash on MalwareBazaar"
                      >
                        <span>MB</span>
                        <ExternalLink className="h-2.5 w-2.5" />
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Section 2: Network Indicators (IP, Domain, URL) */}
        {(filterType === 'all' || filterType === 'network') && (
          <div className="rounded border border-slate-800 bg-[#080C14] overflow-hidden">
            {/* Section Header */}
            <div className="h-7 px-2.5 bg-slate-900/60 border-b border-slate-800 flex items-center justify-between text-[11px] font-bold text-slate-300">
              <div className="flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5 text-cyan-400" />
                <span>Network Infrastructure &amp; C2 Indicators ({filteredNetwork.length})</span>
              </div>
            </div>

            {/* Table Header - 28px */}
            <div className="h-7 bg-[#080C14] border-b border-slate-800/80 text-[10px] font-mono text-slate-400 uppercase tracking-wider font-semibold px-2 flex items-center shrink-0">
              <div className="w-16 shrink-0">Type</div>
              <div className="flex-1 min-w-0 pr-2">Indicator Value</div>
              <div className="w-16 shrink-0 text-center">Proto</div>
              <div className="w-16 shrink-0 text-right pr-2">First Seen</div>
              <div className="w-44 shrink-0 text-right pr-1">OSINT &amp; Actions</div>
            </div>

            {/* Rows */}
            {filteredNetwork.length === 0 ? (
              <div className="p-3 text-center text-slate-500 text-xs">No matching network IOCs found</div>
            ) : (
              <div>
                {filteredNetwork.map((n, idx) => (
                  <div
                    key={idx}
                    className="h-7 px-2 border-b border-slate-800/30 flex items-center font-mono text-xs even:bg-slate-900/25 hover:bg-slate-800/50 transition-colors"
                  >
                    {/* Type */}
                    <div className="w-16 shrink-0">
                      {n.type === 'ipv4' ? (
                        <span className="px-1 py-0.2 rounded text-[9px] font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                           IPv4
                        </span>
                      ) : n.type === 'domain' ? (
                        <span className="px-1 py-0.2 rounded text-[9px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                          DOMAIN
                        </span>
                      ) : (
                        <span className="px-1 py-0.2 rounded text-[9px] font-bold bg-purple-500/15 text-purple-300 border border-purple-500/30">
                          URL
                        </span>
                      )}
                    </div>

                    {/* Indicator Value with copy */}
                    <div className="flex-1 min-w-0 pr-2 flex items-center gap-1.5 overflow-hidden">
                      <span className="font-medium text-slate-200 truncate select-all" title={n.value}>
                        {n.value}
                      </span>
                      <button
                        onClick={() => handleCopy(n.value, `net-${idx}`)}
                        className="text-slate-500 hover:text-slate-200 p-0.5"
                        title="Copy indicator"
                      >
                        {copiedKey === `net-${idx}` ? (
                          <Check className="h-2.5 w-2.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-2.5 w-2.5" />
                        )}
                      </button>
                    </div>

                    {/* Protocol */}
                    <div className="w-16 shrink-0 text-center text-slate-400 text-[10px]">
                      {n.protocol}
                    </div>

                    {/* First Seen */}
                    <div className="w-16 shrink-0 text-right pr-2 text-cyan-400 text-[10px] font-medium">
                      +{n.first_seen.toFixed(2)}s
                    </div>

                    {/* OSINT Links & Chef */}
                    <div className="w-44 shrink-0 flex items-center justify-end gap-1.5 text-[10px]">
                      <button
                        onClick={() => {
                          sendPayloadToCyberChef(n.value);
                          navigate('/tools/cyberchef');
                        }}
                        className="px-1 py-0.2 rounded bg-amber-500/15 hover:bg-amber-500/30 text-amber-300 border border-amber-500/30 text-[9px] font-bold cursor-pointer"
                        title="Send network indicator to CyberChef Studio"
                      >
                        🍳 Chef
                      </button>
                      <IntelPivotDropdown
                        value={n.value}
                        type={n.type === 'ipv4' ? 'ip' : n.type === 'domain' ? 'domain' : 'url'}
                        compact
                      />
                      {n.type === 'ipv4' ? (
                        <>
                          <a
                            href={`https://www.shodan.io/host/${n.value}`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5 hover:underline"
                            title="Inspect IP on Shodan"
                          >
                            <span>Shodan</span>
                            <ExternalLink className="h-2.5 w-2.5" />
                          </a>
                          <a
                            href={`https://www.abuseipdb.com/check/${n.value}`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-indigo-400 hover:text-indigo-300 flex items-center gap-0.5 hover:underline"
                            title="Check reputation on AbuseIPDB"
                          >
                            <span>AbuseIPDB</span>
                            <ExternalLink className="h-2.5 w-2.5" />
                          </a>
                        </>
                      ) : (
                        <a
                          href={`https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(n.value)}`}
                          target="_blank"
                          rel="noreferrer"
                          className="text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5 hover:underline"
                          title="Search on URLhaus"
                        >
                          <span>URLhaus</span>
                          <ExternalLink className="h-2.5 w-2.5" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

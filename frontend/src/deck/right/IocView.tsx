import React, { useState, useEffect, useMemo } from 'react';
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
  RefreshCw,
  ExternalLink,
  Layers,
} from 'lucide-react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  IocBundle,
  NetworkIoc,
  FileIoc,
} from '../../types/telemetry';

interface IocViewProps {
  sessionId?: string;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
}

export const IocView: React.FC<IocViewProps> = ({
  sessionId,
  events = [],
  networkSinks = [],
}) => {
  const [iocBundle, setIocBundle] = useState<IocBundle | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedValue, setCopiedValue] = useState<string | null>(null);
  const [copiedHashes, setCopiedHashes] = useState(false);
  const [filterType, setFilterType] = useState<'all' | 'network' | 'files'>('all');

  // Fetch IOCs from backend API on mount or sessionId change
  useEffect(() => {
    if (!sessionId || sessionId === 'standby') {
      return;
    }

    let isMounted = true;
    const fetchIocs = async () => {
      setIsLoading(true);
      try {
        const resp = await fetch(`/api/v1/sessions/${sessionId}/iocs`);
        if (resp.ok && isMounted) {
          const data: IocBundle = await resp.json();
          setIocBundle(data);
        }
      } catch (err) {
        console.error('Failed to fetch session IOCs:', err);
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    fetchIocs();
    const interval = setInterval(fetchIocs, 4000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [sessionId]);

  // Client-side synthesis fallback if backend bundle not yet populated
  const synthesizedBundle = useMemo<IocBundle>(() => {
    if (iocBundle) return iocBundle;

    const net: NetworkIoc[] = [];
    const seenNet = new Set<string>();

    networkSinks.forEach((s) => {
      if (s.type === 'dns') {
        const domain = s.request.replace(/^(A|AAAA|CNAME|MX|TXT)\s+/, '').trim();
        if (domain && !seenNet.has(`domain:${domain}`)) {
          seenNet.add(`domain:${domain}`);
          net.push({ type: 'domain', value: domain, protocol: 'DNS', first_seen: s.relative_sec });
        }
      } else if (s.type === 'http' || s.type === 'https') {
        if (s.request && !seenNet.has(`url:${s.request}`)) {
          seenNet.add(`url:${s.request}`);
          net.push({ type: 'url', value: s.request, protocol: s.type.toUpperCase(), first_seen: s.relative_sec });
        }
      }
    });

    events.forEach((e) => {
      if (e.target?.domain && !seenNet.has(`domain:${e.target.domain}`)) {
        seenNet.add(`domain:${e.target.domain}`);
        net.push({ type: 'domain', value: e.target.domain, protocol: 'DNS', first_seen: e.relative_sec });
      }
      if (e.target?.addr && !seenNet.has(`ipv4:${e.target.addr}`) && e.target.addr !== '127.0.0.1') {
        seenNet.add(`ipv4:${e.target.addr}`);
        net.push({ type: 'ipv4', value: e.target.addr, protocol: e.target.protocol || 'TCP', first_seen: e.relative_sec });
      }
    });

    const files: FileIoc[] = [];
    const seenFiles = new Set<string>();
    events.forEach((e) => {
      if (e.category === 'file' && (e.action === 'write' || e.action === 'create' || e.action === 'execve')) {
        const p = e.target?.path || '';
        if (p && !seenFiles.has(p)) {
          seenFiles.add(p);
          files.push({
            path: p,
            sha256: String((e.target?.details as any)?.sha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
            size: Number((e.target?.details as any)?.size) || 1024,
            yara_rules: e.tags.filter((t) => t.startsWith('YARA') || t.includes('Malware')),
            threat: e.severity === 'malicious' ? 'malicious' : e.severity === 'suspicious' ? 'suspicious' : 'clean',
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

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedValue(text);
    setTimeout(() => setCopiedValue(null), 2000);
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
      window.open(`/api/v1/sessions/${sessionId}/iocs/export?format=${format}`, '_blank');
      return;
    }

    // Client-side fallback export
    let content = '';
    let mime = 'text/plain';
    let filename = `malvim_iocs.${format === 'stix2' ? 'json' : 'csv'}`;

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
      synthesizedBundle.network.forEach((n) => lines.push(`network,${n.value},${n.protocol},${n.first_seen}`));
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
      (n) => n.value.toLowerCase().includes(q) || n.type.toLowerCase().includes(q) || n.protocol.toLowerCase().includes(q)
    );
  }, [synthesizedBundle.network, searchQuery, filterType]);

  const filteredFiles = useMemo(() => {
    if (filterType === 'network') return [];
    if (!searchQuery.trim()) return synthesizedBundle.files;
    const q = searchQuery.toLowerCase();
    return synthesizedBundle.files.filter(
      (f) => f.path.toLowerCase().includes(q) || f.sha256.toLowerCase().includes(q) || f.threat.toLowerCase().includes(q)
    );
  }, [synthesizedBundle.files, searchQuery, filterType]);

  const totalIocsCount = synthesizedBundle.network.length + synthesizedBundle.files.length;

  return (
    <div className="flex flex-col h-full overflow-hidden p-3 font-mono text-xs space-y-3">
      {/* Top Header & Export Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-surface/70 border border-subtle">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded-lg bg-indigo-500/15 text-indigo-400">
            <Fingerprint className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-100 uppercase tracking-tight text-xs">
                Real-Time IOC Aggregator
              </span>
              <span className="text-[10px] px-1.5 py-0.2 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 font-bold">
                {totalIocsCount} Total
              </span>
            </div>
            <div className="text-[10px] text-faint">
              STIX 2.1 &amp; CSV SOC Export Readiness
            </div>
          </div>
        </div>

        {/* Action Export Buttons */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => handleExport('stix2')}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-[11px] transition-colors shadow-sm"
            title="Download OASIS STIX 2.1 JSON Threat Bundle"
          >
            <Download className="h-3 w-3" />
            <span>Export STIX 2.1</span>
          </button>

          <button
            type="button"
            onClick={() => handleExport('csv')}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-slate-200 hover:text-white text-[11px] transition-colors"
            title="Download CSV for SIEM / Excel ingestion"
          >
            <Download className="h-3 w-3" />
            <span>CSV</span>
          </button>

          <button
            type="button"
            onClick={handleCopyHashes}
            disabled={synthesizedBundle.files.length === 0}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-elevated border border-subtle text-slate-200 hover:text-white text-[11px] transition-colors disabled:opacity-50"
            title="Copy all unique SHA-256 hashes to clipboard"
          >
            {copiedHashes ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span className="text-emerald-400">Copied!</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3 text-cyan-400" />
                <span>Copy Hashes</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex items-center justify-between gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-faint" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search IOCs by domain, IP, hash, or path..."
            className="w-full bg-inset border border-subtle rounded-lg pl-8 pr-3 py-1 text-xs font-mono text-slate-200 placeholder:text-faint focus:outline-none focus:border-indigo-500"
          />
        </div>

        <div className="flex items-center gap-1 bg-surface/50 border border-subtle p-0.5 rounded-lg text-[11px]">
          <button
            onClick={() => setFilterType('all')}
            className={`px-2 py-0.5 rounded transition-colors ${
              filterType === 'all' ? 'bg-indigo-600 text-white font-semibold' : 'text-faint hover:text-primary'
            }`}
          >
            All ({totalIocsCount})
          </button>
          <button
            onClick={() => setFilterType('network')}
            className={`px-2 py-0.5 rounded transition-colors ${
              filterType === 'network' ? 'bg-indigo-600 text-white font-semibold' : 'text-faint hover:text-primary'
            }`}
          >
            Network ({synthesizedBundle.network.length})
          </button>
          <button
            onClick={() => setFilterType('files')}
            className={`px-2 py-0.5 rounded transition-colors ${
              filterType === 'files' ? 'bg-indigo-600 text-white font-semibold' : 'text-faint hover:text-primary'
            }`}
          >
            Files ({synthesizedBundle.files.length})
          </button>
        </div>
      </div>

      {/* Main IOC Content Panes */}
      <div className="flex-1 overflow-y-auto space-y-3 pr-1">
        {/* Network Indicators Section */}
        {filterType !== 'files' && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-bold text-slate-400 uppercase">
              <span className="flex items-center gap-1.5 text-cyan-400">
                <Globe className="h-3.5 w-3.5" />
                <span>Network IOCs ({filteredNetwork.length})</span>
              </span>
              <span className="text-[10px] text-faint font-normal lowercase">
                DNS, HTTP C2 &amp; Direct Sockets
              </span>
            </div>

            {filteredNetwork.length === 0 ? (
              <div className="p-4 rounded-xl bg-surface/40 border border-subtle text-center text-faint text-xs">
                No network indicators captured yet.
              </div>
            ) : (
              <div className="rounded-xl border border-subtle overflow-hidden divide-y divide-subtle/40 bg-surface/30">
                {filteredNetwork.map((net, idx) => (
                  <div
                    key={idx}
                    className="p-2 flex items-center justify-between hover:bg-surface/70 transition-colors group"
                  >
                    <div className="flex items-center gap-2 min-w-0 mr-2">
                      <span
                        className={`text-[9px] px-1.5 py-0.2 rounded font-bold uppercase ${
                          net.type === 'domain'
                            ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
                            : net.type === 'ipv4'
                            ? 'bg-blue-500/20 text-blue-300 border border-blue-500/30'
                            : 'bg-purple-500/20 text-purple-300 border border-purple-500/30'
                        }`}
                      >
                        {net.type}
                      </span>
                      <span className="text-slate-100 font-semibold truncate select-all" title={net.value}>
                        {net.value}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[10px] text-faint px-1.5 py-0.5 rounded bg-inset border border-subtle">
                        {net.protocol}
                      </span>
                      <span className="text-[10px] text-cyan-400 font-mono">
                        +{net.first_seen.toFixed(2)}s
                      </span>
                      <button
                        type="button"
                        onClick={() => copyToClipboard(net.value)}
                        className="opacity-0 group-hover:opacity-100 p-1 rounded hover:bg-elevated text-faint hover:text-white transition-all"
                        title="Copy Indicator Value"
                      >
                        {copiedValue === net.value ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3 text-indigo-400" />
                        )}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Dropped Files & Artifacts Section */}
        {filterType !== 'network' && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-bold text-slate-400 uppercase">
              <span className="flex items-center gap-1.5 text-indigo-400">
                <FileCode className="h-3.5 w-3.5" />
                <span>Dropped Artifacts &amp; File Hashes ({filteredFiles.length})</span>
              </span>
              <span className="text-[10px] text-faint font-normal lowercase">
                In-Flight Static Scans &amp; YARA Matches
              </span>
            </div>

            {filteredFiles.length === 0 ? (
              <div className="p-4 rounded-xl bg-surface/40 border border-subtle text-center text-faint text-xs">
                No dropped files or static artifacts detected.
              </div>
            ) : (
              <div className="rounded-xl border border-subtle overflow-hidden divide-y divide-subtle/40 bg-surface/30">
                {filteredFiles.map((file, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 flex items-center justify-between hover:bg-surface/70 transition-colors group gap-2"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-bold text-slate-100 truncate text-xs" title={file.path}>
                          {file.path}
                        </span>
                        <span
                          className={`text-[9px] px-1.5 py-0.2 rounded font-bold uppercase ${
                            file.threat === 'malicious'
                              ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                              : file.threat === 'suspicious'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                              : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                          }`}
                        >
                          {file.threat}
                        </span>
                        <span className="text-[10px] text-faint">
                          ({(file.size / 1024).toFixed(1)} KB)
                        </span>
                      </div>

                      <div className="flex items-center gap-2 text-[10px] font-mono text-faint truncate select-all">
                        <span className="text-indigo-400">SHA256:</span>
                        <span className="text-slate-300 truncate" title={file.sha256}>
                          {file.sha256}
                        </span>
                      </div>

                      {file.yara_rules && file.yara_rules.length > 0 && (
                        <div className="flex items-center gap-1 mt-1 flex-wrap">
                          {file.yara_rules.map((rule, rIdx) => (
                            <span
                              key={rIdx}
                              className="text-[9px] px-1 py-0.2 rounded bg-red-950/40 text-red-400 border border-red-500/30"
                            >
                              {rule}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() => copyToClipboard(file.sha256)}
                      className="opacity-0 group-hover:opacity-100 p-1.5 rounded hover:bg-elevated text-faint hover:text-white transition-all shrink-0"
                      title="Copy SHA-256"
                    >
                      {copiedValue === file.sha256 ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5 text-indigo-400" />
                      )}
                    </button>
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

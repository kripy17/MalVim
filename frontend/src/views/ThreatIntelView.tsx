import React, { useState, useEffect, useCallback } from 'react';
import {
  Globe,
  Download,
  Copy,
  Check,
  Search,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  Flame,
  Radio,
  FileText,
  Activity,
  Terminal,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { PersistentLiveVmPill } from '../components/common/PersistentLiveVmPill';

interface IntelIOC {
  ioc_type: string;
  ioc_value: string;
  context: string;
  first_seen: number;
  created_at_iso: string;
  session_id: string;
  sample_name: string;
  sample_sha256: string;
  verdict_severity: string;
  verdict_score: number;
  detected_rat: string;
}

interface IntelStats {
  total_iocs: number;
  iocs_by_type: Record<string, number>;
  total_detonations: number;
  malicious_sessions: number;
  suspicious_sessions: number;
  unique_samples: number;
  top_families: Array<{ family: string; count: number }>;
  top_ports: Array<{ port: number; count: number; protocol: string }>;
  recent_c2s: Array<{
    ioc_value: string;
    ioc_type: string;
    context: string;
    first_seen: number;
    sample_name: string;
    verdict_severity: string;
  }>;
}

export const ThreatIntelView: React.FC = () => {
  const navigate = useNavigate();

  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState('all');
  const [iocs, setIocs] = useState<IntelIOC[]>([]);
  const [stats, setStats] = useState<IntelStats | null>(null);
  const [blocklistPreview, setBlocklistPreview] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedFeed, setCopiedFeed] = useState(false);
  const [copiedIoc, setCopiedIoc] = useState<string | null>(null);

  const blocklistUrl = `${window.location.protocol}//${window.location.host}/api/v1/intel/blocklist.txt`;

  // Fetch Stats and Blocklist Preview
  const fetchStatsAndPreview = useCallback(async () => {
    try {
      const [resStats, resBlocklist] = await Promise.all([
        fetch('/api/v1/intel/stats'),
        fetch('/api/v1/intel/blocklist.txt'),
      ]);
      if (resStats.ok) {
        const data = await resStats.json();
        setStats(data);
      }
      if (resBlocklist.ok) {
        const text = await resBlocklist.text();
        setBlocklistPreview(text);
      }
    } catch (err) {
      console.error('Failed to load intel stats/preview:', err);
    }
  }, []);

  // Fetch IOC search results
  const fetchIOCs = useCallback(async (query: string, type: string) => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (query) params.set('q', query);
      if (type && type !== 'all') params.set('type', type);
      params.set('limit', '100');

      const res = await fetch(`/api/v1/intel/search?${params.toString()}`);
      if (res.ok) {
        const data = await res.json();
        setIocs(data.results || []);
      }
    } catch (err) {
      console.error('Failed to search intel indicators:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStatsAndPreview();
  }, [fetchStatsAndPreview]);

  useEffect(() => {
    const timer = setTimeout(() => {
      fetchIOCs(searchQuery, filterType);
    }, 200);
    return () => clearTimeout(timer);
  }, [searchQuery, filterType, fetchIOCs]);

  const handleCopyFeedUrl = () => {
    navigator.clipboard.writeText(blocklistUrl);
    setCopiedFeed(true);
    setTimeout(() => setCopiedFeed(false), 2000);
  };

  const handleDownloadBlocklist = () => {
    const link = document.createElement('a');
    link.href = '/api/v1/intel/blocklist.txt';
    link.download = 'openware_c2_blocklist.txt';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleCopyIoc = (val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedIoc(val);
    setTimeout(() => setCopiedIoc(null), 1500);
  };

  return (
    <div className="h-full flex flex-col bg-[#060b13] text-slate-100 font-sans select-text overflow-y-auto">
      {/* Top Header Bar */}
      <div className="border-b border-[#143554] bg-[#081422] p-4 flex flex-wrap items-center justify-between gap-4 sticky top-0 z-20 shadow-lg">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/30 border border-[#00b4d8]/40 flex items-center justify-center text-[#00b4d8] shadow-[0_0_15px_rgba(0,180,216,0.15)]">
            <Globe className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-bold text-white tracking-wide">Threat Intel & C2 Blocklist Hub</h1>
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 font-semibold">
                EDL COMPLIANT
              </span>
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 font-semibold">
                LIVE C2 RADAR
              </span>
            </div>
            <p className="text-xs text-slate-400 font-mono">
              Aggregated malicious C2 infrastructure, dynamic DNS callbacks & Palo Alto / Fortinet / pfSense firewall blocklist
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          <PersistentLiveVmPill />
          <button
            id="btn-copy-feed-url"
            onClick={handleCopyFeedUrl}
            className="px-3 py-1.5 rounded-lg bg-[#0c1f33] border border-[#1a3654] hover:border-[#00b4d8] text-xs font-mono text-slate-300 hover:text-white flex items-center gap-1.5 transition-all shadow-sm cursor-pointer"
            title="Copy plain-text EDL feed URL to clipboard"
          >
            {copiedFeed ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-[#00b4d8]" />}
            <span>{copiedFeed ? 'Copied Feed URL!' : 'Copy Feed URL'}</span>
          </button>

          <button
            id="btn-download-blocklist"
            onClick={handleDownloadBlocklist}
            className="px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-xs font-bold text-white flex items-center gap-2 transition-all shadow-[0_0_15px_rgba(0,180,216,0.25)] cursor-pointer"
            title="Download plain-text External Dynamic List (EDL) file for firewalls"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Blocklist (.txt)</span>
          </button>

          <button
            onClick={() => {
              fetchStatsAndPreview();
              fetchIOCs(searchQuery, filterType);
            }}
            className="p-1.5 rounded-lg bg-[#0c1f33] border border-[#1a3654] hover:border-[#00b4d8] text-slate-400 hover:text-white transition-all cursor-pointer"
            title="Refresh intel metrics and indicators"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Content Dashboard */}
      <div className="p-5 flex flex-col gap-6 max-w-7xl mx-auto w-full">
        {/* Metric Cards Row */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-4 rounded-xl bg-[#081422] border border-[#143554] flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span>TOTAL INDEXED IOCS</span>
              <Activity className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-white tracking-tight">
              {stats?.total_iocs || iocs.length || 0}
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1 flex gap-2">
              <span>IPs: {stats?.iocs_by_type?.ip || 0}</span>
              <span>•</span>
              <span>Domains: {stats?.iocs_by_type?.domain || 0}</span>
              <span>•</span>
              <span>Hashes: {stats?.iocs_by_type?.hash || 0}</span>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#081422] border border-[#143554] flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span>ACTIVE DETONATIONS</span>
              <ShieldAlert className="w-4 h-4 text-rose-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-rose-400 tracking-tight">
              {stats?.malicious_sessions || 0}
              <span className="text-xs font-normal text-slate-400 ml-1.5">Malicious</span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1">
              {stats?.total_detonations || 0} total cases in Threat Vault
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#081422] border border-[#143554] flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span>TOP DETECTED FAMILIES</span>
              <Flame className="w-4 h-4 text-amber-400" />
            </div>
            <div className="flex flex-wrap gap-1.5 mt-1">
              {(stats?.top_families || []).slice(0, 3).map((f) => (
                <span
                  key={f.family}
                  className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 font-mono text-[11px] font-semibold"
                >
                  {f.family} ({f.count})
                </span>
              ))}
              {(!stats?.top_families || stats.top_families.length === 0) && (
                <span className="text-xs text-slate-500 font-mono">No active detections</span>
              )}
            </div>
            <div className="text-[10px] font-mono text-slate-500 mt-2">
              Automated YARA / Malpedia signature tagging
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#081422] border border-[#143554] flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span>COMMON C2 PORTS</span>
              <Radio className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="flex flex-wrap gap-1.5 mt-1">
              {(stats?.top_ports || []).slice(0, 3).map((p) => (
                <span
                  key={p.port}
                  className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[11px] font-semibold"
                >
                  :{p.port} ({p.count})
                </span>
              ))}
            </div>
            <div className="text-[10px] font-mono text-slate-500 mt-2">
              Suricata & MitM proxy decrypted ports
            </div>
          </div>
        </div>

        {/* Live Search & Filter Bar */}
        <div className="p-4 rounded-xl bg-[#081422] border border-[#143554] flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="relative flex-1 w-full">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="intel-search-input"
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search C2 IPs, domain hostnames, hashes, malware family, or session IDs..."
              className="w-full bg-[#060b13] border border-[#1a3654] rounded-lg pl-10 pr-4 py-2 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-[#00b4d8] transition-colors"
            />
          </div>

          <div className="flex items-center gap-1.5 w-full md:w-auto overflow-x-auto pb-1 md:pb-0">
            {['all', 'ip', 'domain', 'hash', 'url'].map((t) => (
              <button
                key={t}
                onClick={() => setFilterType(t)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono uppercase tracking-wider font-semibold transition-all cursor-pointer ${
                  filterType === t
                    ? 'bg-[#00b4d8] text-black shadow-md'
                    : 'bg-[#0c1f33] text-slate-400 hover:text-white border border-[#1a3654]'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        {/* Two-Column Split: Indicators Table vs Live Blocklist Preview */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Indicators Table (2 Cols) */}
          <div className="lg:col-span-2 rounded-xl bg-[#081422] border border-[#143554] overflow-hidden flex flex-col">
            <div className="p-3.5 border-b border-[#143554] bg-[#0c1f33] flex items-center justify-between">
              <span className="text-xs font-mono font-bold text-white flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[#00b4d8]" />
                Threat Indicators ({iocs.length})
              </span>
              {loading && <span className="text-xs font-mono text-cyan-400 animate-pulse">Searching...</span>}
            </div>

            <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-[#060b13] text-slate-400 border-b border-[#143554] sticky top-0 z-10 text-[11px] uppercase">
                  <tr>
                    <th className="p-3">Indicator</th>
                    <th className="p-3">Type</th>
                    <th className="p-3">Malware / Context</th>
                    <th className="p-3">Verdict</th>
                    <th className="p-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554]/60">
                  {iocs.map((item, idx) => (
                    <tr key={`${item.ioc_type}-${item.ioc_value}-${idx}`} className="hover:bg-white/5 transition-colors">
                      <td className="p-3 font-semibold text-cyan-300">
                        <div className="flex items-center gap-2">
                          <span className="truncate max-w-[220px]" title={item.ioc_value}>
                            {item.ioc_value}
                          </span>
                          <button
                            onClick={() => handleCopyIoc(item.ioc_value)}
                            className="text-slate-500 hover:text-cyan-400 transition-colors cursor-pointer"
                            title="Copy indicator value"
                          >
                            {copiedIoc === item.ioc_value ? (
                              <Check className="w-3 h-3 text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="p-3">
                        <span className="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-[#143554] text-slate-300">
                          {item.ioc_type}
                        </span>
                      </td>
                      <td className="p-3 text-slate-300">
                        <div className="truncate max-w-[180px]" title={item.context || item.detected_rat}>
                          {item.detected_rat ? (
                            <span className="text-amber-400 font-semibold">{item.detected_rat}: </span>
                          ) : null}
                          {item.context || item.sample_name || 'detonation_event'}
                        </div>
                      </td>
                      <td className="p-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            item.verdict_severity?.toUpperCase() === 'MALICIOUS'
                              ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                              : 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                          }`}
                        >
                          {item.verdict_score || 100} {item.verdict_severity || 'MAL'}
                        </span>
                      </td>
                      <td className="p-3 text-right">
                        {item.session_id ? (
                          <button
                            onClick={() => navigate(`/report/${item.session_id}`)}
                            className="px-2 py-1 rounded bg-[#0c1f33] hover:bg-[#143554] border border-[#1a3654] text-[10.5px] text-cyan-400 hover:text-white flex items-center gap-1 ml-auto transition-colors cursor-pointer"
                            title="Inspect full detonation forensic dossier"
                          >
                            <span>Dossier</span>
                            <ExternalLink className="w-3 h-3" />
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                  {iocs.length === 0 && !loading && (
                    <tr>
                      <td colSpan={5} className="p-8 text-center text-slate-500 font-mono">
                        No indicators matching query &quot;{searchQuery}&quot;.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Live EDL Blocklist Preview (1 Col) */}
          <div className="rounded-xl bg-[#081422] border border-[#143554] overflow-hidden flex flex-col">
            <div className="p-3.5 border-b border-[#143554] bg-[#0c1f33] flex items-center justify-between">
              <span className="text-xs font-mono font-bold text-white flex items-center gap-2">
                <FileText className="w-4 h-4 text-emerald-400" />
                Live EDL Blocklist Preview
              </span>
              <span className="text-[10px] font-mono text-slate-400 bg-black/40 px-2 py-0.5 rounded border border-[#1a3654]">
                text/plain
              </span>
            </div>

            <div className="p-3 bg-[#03070d] flex-1 font-mono text-[11px] text-emerald-400/90 overflow-y-auto max-h-[520px] whitespace-pre select-all leading-relaxed">
              {blocklistPreview || 'Generating firewall blocklist feed...'}
            </div>

            <div className="p-3 border-t border-[#143554] bg-[#0c1f33] flex flex-col gap-2">
              <div className="text-[10.5px] font-mono text-slate-400 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="truncate">Automated firewall fetch command:</span>
              </div>
              <div className="p-2 rounded bg-black/60 border border-[#1a3654] font-mono text-[10px] text-slate-300 overflow-x-auto select-all">
                curl -s {blocklistUrl} | pfctl -t c2_blocklist -T replace -f -
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

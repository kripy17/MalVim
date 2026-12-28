import React, { useState, useEffect, useCallback, useMemo } from 'react';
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
  Sparkles,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  SlidersHorizontal,
  Layers,
  Table,
  Filter,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { IntelPivotDropdown } from '../components/common/IntelPivotDropdown';
import { MalwareFamilyModal, IntelFeedExportModal } from '../components/modals';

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

  // Search & Type Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | 'malicious' | 'suspicious'>('all');

  // Sorting & Pagination
  const [sortColumn, setSortColumn] = useState<'first_seen' | 'ioc_value' | 'verdict_score'>('first_seen');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  // Data & State
  const [iocs, setIocs] = useState<IntelIOC[]>([]);
  const [stats, setStats] = useState<IntelStats | null>(null);
  const [blocklistPreview, setBlocklistPreview] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedFeed, setCopiedFeed] = useState(false);
  const [copiedIoc, setCopiedIoc] = useState<string | null>(null);

  // Modals state
  const [selectedFamily, setSelectedFamily] = useState<string>('');
  const [isFamilyModalOpen, setIsFamilyModalOpen] = useState(false);
  const [isExportModalOpen, setIsExportModalOpen] = useState(false);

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
      params.set('limit', '500');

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
      setCurrentPage(1);
    }, 200);
    return () => clearTimeout(timer);
  }, [searchQuery, filterType, fetchIOCs]);

  // Client-side filtering and sorting
  const filteredAndSortedIocs = useMemo(() => {
    let result = [...iocs];

    // Severity Filter
    if (severityFilter === 'malicious') {
      result = result.filter(
        (i) => i.verdict_score >= 80 || i.verdict_severity?.toUpperCase() === 'MALICIOUS'
      );
    } else if (severityFilter === 'suspicious') {
      result = result.filter(
        (i) =>
          (i.verdict_score >= 30 && i.verdict_score < 80) ||
          i.verdict_severity?.toUpperCase() === 'SUSPICIOUS'
      );
    }

    // Column Sorting
    result.sort((a, b) => {
      let cmp = 0;
      if (sortColumn === 'first_seen') {
        cmp = (a.first_seen || 0) - (b.first_seen || 0);
      } else if (sortColumn === 'ioc_value') {
        cmp = a.ioc_value.localeCompare(b.ioc_value);
      } else if (sortColumn === 'verdict_score') {
        cmp = (a.verdict_score || 0) - (b.verdict_score || 0);
      }
      return sortDirection === 'asc' ? cmp : -cmp;
    });

    return result;
  }, [iocs, severityFilter, sortColumn, sortDirection]);

  // Pagination calculation
  const totalItems = filteredAndSortedIocs.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const paginatedIocs = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredAndSortedIocs.slice(start, start + pageSize);
  }, [filteredAndSortedIocs, currentPage, pageSize]);

  const handleSort = (col: 'first_seen' | 'ioc_value' | 'verdict_score') => {
    if (sortColumn === col) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortColumn(col);
      setSortDirection('desc');
    }
    setCurrentPage(1);
  };

  const handleCopyFeedUrl = () => {
    navigator.clipboard.writeText(blocklistUrl);
    setCopiedFeed(true);
    setTimeout(() => setCopiedFeed(false), 2000);
  };

  const handleCopyIoc = (val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedIoc(val);
    setTimeout(() => setCopiedIoc(null), 1500);
  };

  const openFamilyDossier = (fam: string) => {
    setSelectedFamily(fam);
    setIsFamilyModalOpen(true);
  };

  // Correlated IOCs for the currently open family modal
  const correlatedFamilyIocs = useMemo(() => {
    if (!selectedFamily) return [];
    const q = selectedFamily.toLowerCase();
    return iocs
      .filter((i) => (i.detected_rat && i.detected_rat.toLowerCase().includes(q)) || (i.context && i.context.toLowerCase().includes(q)))
      .map((i) => ({
        ioc_type: i.ioc_type,
        ioc_value: i.ioc_value,
        context: i.context,
        session_id: i.session_id,
        verdict_severity: i.verdict_severity,
      }));
  }, [iocs, selectedFamily]);

  return (
    <div className="flex-1 h-screen overflow-hidden flex flex-col bg-[#030712] text-slate-100 font-sans select-text">
      {/* Top Header Bar */}
      <header className="min-h-16 py-2.5 bg-slate-950/80 border-b border-cyan-500/20 px-6 backdrop-blur-md flex flex-wrap items-center justify-between gap-3 flex-shrink-0 z-20 shadow-lg">
        <div className="flex items-center gap-3.5 min-w-0 flex-1">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/30 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.15)] shrink-0">
            <Globe className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-bold text-white tracking-wide whitespace-nowrap">Threat Intel & C2 Blocklist Hub</h1>
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 font-semibold whitespace-nowrap shrink-0">
                EDL COMPLIANT
              </span>
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 font-semibold whitespace-nowrap shrink-0">
                SURICATA DROP
              </span>
            </div>
            <p className="text-xs text-slate-400 font-mono truncate">
              Aggregated malicious C2 infrastructure, dynamic DNS callbacks & multi-format firewall distribution
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            id="btn-copy-feed-url"
            onClick={handleCopyFeedUrl}
            className="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 hover:border-cyan-500/50 text-xs font-mono text-slate-300 hover:text-white flex items-center gap-1.5 transition-all shadow-sm cursor-pointer whitespace-nowrap shrink-0"
            title="Copy plain-text EDL feed URL to clipboard"
          >
            {copiedFeed ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
            <span>{copiedFeed ? 'Copied URL!' : 'Copy Feed URL'}</span>
          </button>

          <button
            id="btn-export-intel-feed"
            onClick={() => setIsExportModalOpen(true)}
            className="px-3.5 py-1.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-xs font-bold font-mono text-slate-950 flex items-center gap-2 transition-all shadow-lg shadow-cyan-950/50 cursor-pointer whitespace-nowrap shrink-0"
            title="Export feeds in EDL, Suricata, CSV, or JSON formats"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Feeds</span>
          </button>

          <button
            onClick={() => {
              fetchStatsAndPreview();
              fetchIOCs(searchQuery, filterType);
            }}
            className="p-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 hover:border-cyan-500/50 text-slate-400 hover:text-white transition-all cursor-pointer"
            title="Refresh intel metrics and indicators"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Main Content Dashboard */}
      <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-6 max-w-7xl mx-auto w-full">
        {/* Metric Cards Row */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-5 rounded-2xl bg-[#030712] border border-cyan-500/30 flex flex-col justify-between shadow-xl shadow-cyan-950/20 text-slate-200">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span className="font-semibold tracking-wider">TOTAL INDEXED IOCS</span>
              <Activity className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-3xl font-extrabold font-mono text-white tracking-tight">
              {stats?.total_iocs || iocs.length || 0}
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-2 flex flex-wrap gap-x-2 gap-y-0.5">
              <span>IPs: {stats?.iocs_by_type?.ip || 0}</span>
              <span>•</span>
              <span>Domains: {stats?.iocs_by_type?.domain || 0}</span>
              <span>•</span>
              <span>Hashes: {stats?.iocs_by_type?.hash || 0}</span>
            </div>
          </div>

          <div className="p-5 rounded-2xl bg-[#030712] border border-rose-500/30 flex flex-col justify-between shadow-xl shadow-rose-950/20 text-slate-200">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span className="font-semibold tracking-wider">MALICIOUS DETONATIONS</span>
              <ShieldAlert className="w-4 h-4 text-rose-400" />
            </div>
            <div className="text-3xl font-extrabold font-mono text-rose-400 tracking-tight">
              {stats?.malicious_sessions || 0}
              <span className="text-xs font-normal text-slate-400 ml-2">Cases</span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-2">
              {stats?.total_detonations || 0} total cases archived in Threat Vault
            </div>
          </div>

          <div className="p-5 rounded-2xl bg-[#030712] border border-amber-500/30 flex flex-col justify-between shadow-xl shadow-amber-950/20 text-slate-200">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span className="font-semibold tracking-wider">TOP DETECTED FAMILIES</span>
              <Flame className="w-4 h-4 text-amber-400" />
            </div>
            <div className="flex flex-wrap gap-1.5 mt-1">
              {(stats?.top_families || []).slice(0, 3).map((f) => (
                <button
                  key={f.family}
                  id={`chip-family-${f.family.toLowerCase().replace(/[^a-z0-9]/g, '')}`}
                  type="button"
                  onClick={() => openFamilyDossier(f.family)}
                  className="px-2.5 py-1 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 hover:border-amber-400 text-amber-300 font-mono text-[11px] font-semibold cursor-pointer transition-all hover:scale-105"
                  title={`View campaign dossier for ${f.family}`}
                >
                  {f.family} ({f.count}) ↗
                </button>
              ))}
              {(!stats?.top_families || stats.top_families.length === 0) && (
                <span className="text-xs text-slate-500 font-mono">No malware families tagged yet</span>
              )}
            </div>
            <div className="text-[10px] font-mono text-slate-500 mt-2">
              Click a family chip to view Malpedia campaign dossier
            </div>
          </div>

          <div className="p-5 rounded-2xl bg-[#030712] border border-emerald-500/30 flex flex-col justify-between shadow-xl shadow-emerald-950/20 text-slate-200">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-2">
              <span className="font-semibold tracking-wider">COMMON C2 PORTS</span>
              <Radio className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="flex flex-wrap gap-1.5 mt-1">
              {(stats?.top_ports || []).slice(0, 3).map((p) => (
                <span
                  key={p.port}
                  className="px-2 py-0.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[11px] font-semibold"
                >
                  :{p.port} ({p.count})
                </span>
              ))}
              {(!stats?.top_ports || stats.top_ports.length === 0) && (
                <span className="text-xs text-slate-500 font-mono">No C2 ports observed yet</span>
              )}
            </div>
            <div className="text-[10px] font-mono text-slate-500 mt-2">
              Suricata & MitM proxy decrypted ports
            </div>
          </div>
        </div>

        {/* Live Search & Filter Bar */}
        <div className="p-4 rounded-2xl bg-[#030712] border border-cyan-500/30 flex flex-col md:flex-row items-center justify-between gap-4 shadow-xl shadow-cyan-950/20">
          <div className="relative flex-1 w-full">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="intel-search-input"
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search C2 IPs, domain hostnames, hashes, malware family, or session IDs..."
              className="w-full bg-slate-950/80 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
            />
          </div>

          {/* Indicator Type Filters */}
          <div className="flex items-center gap-1.5 w-full md:w-auto overflow-x-auto pb-1 md:pb-0 font-mono text-xs">
            {['all', 'ip', 'domain', 'hash', 'url'].map((t) => (
              <button
                key={t}
                onClick={() => {
                  setFilterType(t);
                  setCurrentPage(1);
                }}
                className={`px-3 py-1.5 rounded-xl uppercase tracking-wider font-semibold transition-all cursor-pointer ${
                  filterType === t
                    ? 'bg-cyan-500 text-slate-950 shadow-md font-bold'
                    : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        {/* Two-Column Split: Indicators Table vs Live Blocklist Preview */}
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          {/* Indicators Table (2 Cols on xl, full width on narrower laptops) */}
          <div className="xl:col-span-2 rounded-2xl bg-[#030712] border border-cyan-500/30 overflow-hidden flex flex-col shadow-xl shadow-cyan-950/20">
            {/* Table Header Strip with Severity Pills & Sorting */}
            <div className="p-4 border-b border-slate-800 bg-slate-950/80 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <span className="text-xs font-mono font-bold text-white flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-cyan-400" />
                  Threat Indicators ({totalItems})
                </span>
                {loading && <span className="text-xs font-mono text-cyan-400 animate-pulse">Searching...</span>}
              </div>

              {/* Severity Triage Filter Pills */}
              <div className="flex items-center gap-1.5 text-xs font-mono">
                <span className="text-[10px] text-slate-500 uppercase tracking-wider mr-1">Severity:</span>
                <button
                  id="filter-severity-all"
                  onClick={() => {
                    setSeverityFilter('all');
                    setCurrentPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-lg text-[10.5px] cursor-pointer transition-colors ${
                    severityFilter === 'all'
                      ? 'bg-slate-800 text-white font-bold border border-slate-600'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  All ({iocs.length})
                </button>
                <button
                  id="filter-severity-malicious"
                  onClick={() => {
                    setSeverityFilter('malicious');
                    setCurrentPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-lg text-[10.5px] cursor-pointer transition-colors ${
                    severityFilter === 'malicious'
                      ? 'bg-rose-950 text-rose-300 font-bold border border-rose-500/50'
                      : 'text-rose-400/80 hover:text-rose-300'
                  }`}
                >
                  Malicious Only (80+)
                </button>
                <button
                  id="filter-severity-suspicious"
                  onClick={() => {
                    setSeverityFilter('suspicious');
                    setCurrentPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-lg text-[10.5px] cursor-pointer transition-colors ${
                    severityFilter === 'suspicious'
                      ? 'bg-amber-950 text-amber-300 font-bold border border-amber-500/50'
                      : 'text-amber-400/80 hover:text-amber-300'
                  }`}
                >
                  Suspicious (30-79)
                </button>
              </div>
            </div>

            {/* Table Viewport */}
            <div className="overflow-x-auto min-h-[420px] max-h-[520px] overflow-y-auto">
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0 z-10 text-[11px] uppercase">
                  <tr>
                    <th
                      className="p-3 cursor-pointer hover:text-cyan-300 transition-colors"
                      onClick={() => handleSort('ioc_value')}
                    >
                      <div className="flex items-center gap-1.5">
                        <span>Indicator</span>
                        <ArrowUpDown className="w-3 h-3 text-slate-500" />
                      </div>
                    </th>
                    <th className="p-3 w-20">Type</th>
                    <th className="p-3">Malware / Context</th>
                    <th
                      className="p-3 w-28 cursor-pointer hover:text-cyan-300 transition-colors"
                      onClick={() => handleSort('verdict_score')}
                    >
                      <div className="flex items-center gap-1.5">
                        <span>Verdict</span>
                        <ArrowUpDown className="w-3 h-3 text-slate-500" />
                      </div>
                    </th>
                    <th className="p-3 text-right w-44">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {paginatedIocs.map((item, idx) => (
                    <tr
                      key={`${item.ioc_type}-${item.ioc_value}-${idx}`}
                      className="hover:bg-slate-900/50 transition-colors"
                    >
                      <td className="p-3 font-semibold text-cyan-300">
                        <div className="flex items-center gap-2">
                          <span className="truncate max-w-[200px]" title={item.ioc_value}>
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
                        <span className="px-2 py-0.5 rounded-lg text-[10px] uppercase font-bold bg-slate-900 border border-slate-700/80 text-slate-300">
                          {item.ioc_type}
                        </span>
                      </td>
                      <td className="p-3 text-slate-300">
                        <div className="truncate max-w-[170px]" title={item.context || item.detected_rat}>
                          {item.detected_rat ? (
                            <button
                              type="button"
                              onClick={() => openFamilyDossier(item.detected_rat)}
                              className="text-amber-400 hover:text-amber-300 font-semibold underline mr-1 cursor-pointer"
                              title={`Inspect ${item.detected_rat} campaign dossier`}
                            >
                              {item.detected_rat}:
                            </button>
                          ) : null}
                          <span className="text-slate-400">{item.context || item.sample_name || 'detonation_event'}</span>
                        </div>
                      </td>
                      <td className="p-3">
                        <span
                          className={`inline-flex items-center whitespace-nowrap px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            item.verdict_score >= 80 || item.verdict_severity?.toUpperCase() === 'MALICIOUS'
                              ? 'bg-rose-950/80 text-rose-400 border border-rose-500/40'
                              : 'bg-amber-950/80 text-amber-400 border border-amber-500/40'
                          }`}
                        >
                          {item.verdict_score || 100} {item.verdict_severity || 'MAL'}
                        </span>
                      </td>
                      <td className="p-3 text-right">
                        <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
                          {/* OSINT External Pivot Dropdown */}
                          <IntelPivotDropdown
                            value={item.ioc_value}
                            type={item.ioc_type as any}
                            compact={true}
                          />

                          {/* Quick CyberChef Pivot */}
                          <button
                            onClick={() => navigate(`/cyberchef?input=${encodeURIComponent(item.ioc_value)}`)}
                            className="p-1 rounded text-cyan-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors cursor-pointer shrink-0"
                            title="Inspect & decode in CyberChef Studio"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                          </button>

                          {/* Full Dossier Navigation */}
                          {item.session_id ? (
                            <button
                              onClick={() => navigate(`/report?session=${item.session_id}`)}
                              className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-[10.5px] text-cyan-400 hover:text-white flex items-center gap-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
                              title="Inspect full detonation forensic dossier"
                            >
                              <span>Dossier</span>
                              <ExternalLink className="w-2.5 h-2.5" />
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {paginatedIocs.length === 0 && !loading && (
                    <tr>
                      <td colSpan={5} className="p-8 text-center text-slate-500 font-mono">
                        No indicators matching query &quot;{searchQuery}&quot;.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination Controls Toolbar */}
            <div className="p-3 border-t border-slate-800 bg-slate-950/80 flex items-center justify-between text-xs font-mono text-slate-400">
              <div className="flex items-center gap-3">
                <span>
                  Showing {totalItems === 0 ? 0 : (currentPage - 1) * pageSize + 1}-
                  {Math.min(currentPage * pageSize, totalItems)} of {totalItems} indicators
                </span>

                <select
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value));
                    setCurrentPage(1);
                  }}
                  className="bg-slate-900 border border-slate-700 rounded-lg px-2 py-0.5 text-xs font-mono text-slate-300 focus:outline-none cursor-pointer"
                >
                  <option value={25}>25 / page</option>
                  <option value={50}>50 / page</option>
                  <option value={100}>100 / page</option>
                </select>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  id="btn-intel-page-prev"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={currentPage <= 1}
                  className="p-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-slate-300 hover:text-white disabled:opacity-40 transition-colors cursor-pointer"
                  title="Previous page"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>

                <span className="px-2 py-0.5 text-slate-300">
                  Page {currentPage} of {totalPages}
                </span>

                <button
                  id="btn-intel-page-next"
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  disabled={currentPage >= totalPages}
                  className="p-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-slate-300 hover:text-white disabled:opacity-40 transition-colors cursor-pointer"
                  title="Next page"
                >
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          </div>

          {/* Live EDL Blocklist Preview (1 Col) */}
          <div className="rounded-2xl bg-[#030712] border border-cyan-500/30 overflow-hidden flex flex-col shadow-xl shadow-cyan-950/20">
            <div className="p-4 border-b border-slate-800 bg-slate-950/80 flex items-center justify-between">
              <span className="text-xs font-mono font-bold text-white flex items-center gap-2">
                <FileText className="w-4 h-4 text-emerald-400" />
                Live EDL Blocklist Preview
              </span>
              <span className="text-[10px] font-mono text-slate-400 bg-black/40 px-2 py-0.5 rounded border border-slate-800">
                text/plain
              </span>
            </div>

            <div className="p-4 bg-slate-950/90 flex-1 font-mono text-[11px] text-emerald-400/90 overflow-y-auto overflow-x-auto max-h-[520px] whitespace-pre-wrap break-words select-all leading-relaxed shadow-inner">
              {blocklistPreview || 'Generating firewall blocklist feed...'}
            </div>

            <div className="p-4 border-t border-slate-800 bg-slate-950/80 flex flex-col gap-2">
              <div className="text-[10.5px] font-mono text-slate-400 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="truncate">Automated firewall fetch command:</span>
              </div>
              <div className="p-2.5 rounded-xl bg-black/60 border border-slate-800 font-mono text-[10px] text-slate-300 overflow-x-auto select-all">
                curl -s {blocklistUrl} | pfctl -t c2_blocklist -T replace -f -
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Malware Family Campaign Dossier Modal */}
      <MalwareFamilyModal
        isOpen={isFamilyModalOpen}
        onClose={() => setIsFamilyModalOpen(false)}
        family={selectedFamily}
        correlatedIocs={correlatedFamilyIocs}
        onFilterFamily={(fam) => {
          setSearchQuery(fam);
        }}
      />

      {/* Multi-Format Feed Export Modal */}
      <IntelFeedExportModal
        isOpen={isExportModalOpen}
        onClose={() => setIsExportModalOpen(false)}
      />
    </div>
  );
};

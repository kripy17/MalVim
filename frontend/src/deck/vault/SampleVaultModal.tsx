import React, { useState, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import {
  Database,
  Search,
  Filter,
  RefreshCw,
  Eye,
  Trash2,
  Download,
  Share2,
  Copy,
  Check,
  X,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  FileCode,
  Globe,
  Radio,
  Layers,
  Sparkles,
  Send,
} from 'lucide-react';
import { IntelPivotDropdown } from '../../components/common/IntelPivotDropdown';

export interface VaultSessionEntry {
  session_id: string;
  created_at: number;
  created_at_iso: string;
  sample_name: string;
  sample_sha256: string;
  sample_md5: string;
  sample_size: number;
  os_profile: string;
  verdict_score: number;
  verdict_severity: string;
  verdict_confidence: number;
  detected_rat: string;
  detected_signatures: string[];
  mitre_techniques: Array<{ id: string; name: string }>;
  ioc_summary: Record<string, any>;
  report_html_path: string;
  report_json_path: string;
  events_count: number;
  network_sinks_count: number;
  keyframes_count: number;
}

export interface VaultStats {
  total_detonations: number;
  malicious_count: number;
  suspicious_count: number;
  clean_count: number;
  unique_samples: number;
}

interface SampleVaultModalProps {
  isOpen: boolean;
  onClose: () => void;
  onRehydrateSession: (sessionBundle: any) => void;
}

export const SampleVaultModal: React.FC<SampleVaultModalProps> = ({
  isOpen,
  onClose,
  onRehydrateSession,
}) => {
  const [entries, setEntries] = useState<VaultSessionEntry[]>([]);
  const [stats, setStats] = useState<VaultStats | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState<'all' | 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN'>('all');
  const [isLoading, setIsLoading] = useState(false);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [actionToast, setActionToast] = useState<string | null>(null);
  const [rehydratingId, setRehydratingId] = useState<string | null>(null);
  const [dispatchingWebhookId, setDispatchingWebhookId] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const showToast = useCallback((msg: string) => {
    setActionToast(msg);
    setTimeout(() => {
      setActionToast((prev) => (prev === msg ? null : prev));
    }, 3000);
  }, []);

  const fetchVaultEntries = useCallback(async () => {
    setIsLoading(true);
    try {
      const params = new URLSearchParams();
      if (searchQuery.trim()) params.set('q', searchQuery.trim());
      if (selectedSeverity !== 'all') params.set('severity', selectedSeverity);
      params.set('limit', '100');

      const res = await fetch(`/api/v1/vault?${params.toString()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setEntries(data.entries || []);
      if (data.stats) setStats(data.stats);
    } catch (err: any) {
      console.error('Failed to load vault entries:', err);
    } finally {
      setIsLoading(false);
    }
  }, [searchQuery, selectedSeverity]);

  useEffect(() => {
    if (isOpen) {
      fetchVaultEntries();
    }
  }, [isOpen, fetchVaultEntries]);

  if (!isOpen) return null;

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHash(id);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const handleRehydrate = async (sessionId: string) => {
    setRehydratingId(sessionId);
    try {
      const res = await fetch(`/api/v1/vault/${sessionId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      onRehydrateSession(data);
      onClose();
    } catch (err: any) {
      showToast(`Rehydration failed: ${err.message}`);
    } finally {
      setRehydratingId(null);
    }
  };

  const handleDelete = async (sessionId: string) => {
    if (!confirm(`Delete historical detonation record ${sessionId} from vault?`)) return;
    try {
      const res = await fetch(`/api/v1/vault/${sessionId}`, { method: 'DELETE' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      showToast(`Deleted ${sessionId} from Threat Vault`);
      fetchVaultEntries();
    } catch (err: any) {
      showToast(`Failed deleting: ${err.message}`);
    }
  };

  const handleTestWebhook = async (sessionId: string) => {
    setDispatchingWebhookId(sessionId);
    try {
      const res = await fetch(`/api/v1/vault/${sessionId}/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (data.delivered) {
        showToast(`SOAR webhook successfully delivered!`);
      } else {
        showToast(`Webhook not configured or returned error`);
      }
    } catch (err: any) {
      showToast(`Webhook dispatch error: ${err.message}`);
    } finally {
      setDispatchingWebhookId(null);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
    >
      <div className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-6xl shadow-2xl shadow-cyan-950/30 text-slate-200 overflow-hidden animate-in zoom-in-95 duration-150 flex flex-col max-h-[92vh]">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-slate-950/70">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
              <Database className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-slate-100 tracking-tight">
                  OpenWare Threat Vault
                </h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                  SQLite Persistent Archive
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Historical detonation sessions, threat intelligence, and ATT&CK capability index
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={fetchVaultEntries}
              disabled={isLoading}
              className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition-colors border border-slate-700 disabled:opacity-50"
              title="Refresh Vault Records"
            >
              <RefreshCw className={`h-4 w-4 ${isLoading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
            <button
              onClick={onClose}
              className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white transition-colors border border-slate-700"
              title="Close Threat Vault"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Stats Summary Strip */}
        {stats && (
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 px-6 py-2.5 bg-slate-950/40 border-b border-slate-800 text-xs font-mono">
            <div className="flex items-center gap-2 text-slate-300">
              <Layers className="h-3.5 w-3.5 text-cyan-400" />
              <span>
                Total Runs: <strong className="text-white">{stats.total_detonations}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 text-red-400">
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>
                Malicious: <strong className="text-red-300">{stats.malicious_count}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 text-amber-400">
              <AlertTriangle className="h-3.5 w-3.5" />
              <span>
                Suspicious: <strong className="text-amber-300">{stats.suspicious_count}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>
                Clean: <strong className="text-emerald-300">{stats.clean_count}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 text-purple-400">
              <Sparkles className="h-3.5 w-3.5" />
              <span>
                Unique Hashes: <strong className="text-purple-300">{stats.unique_samples}</strong>
              </span>
            </div>
          </div>
        )}

        {/* Search & Filter Toolbar */}
        <div className="px-6 py-3 border-b border-slate-800/80 bg-slate-900/60 flex flex-wrap items-center justify-between gap-3">
          {/* Search Input */}
          <div className="relative flex-1 min-w-[260px] max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search by filename, SHA-256, RAT family, or MITRE technique..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700/80 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/80"
            />
          </div>

          {/* Severity Filters */}
          <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs font-mono">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'MALICIOUS', label: '🚨 Malicious' },
                { id: 'SUSPICIOUS', label: '⚠️ Suspicious' },
                { id: 'CLEAN', label: '🛡️ Clean' },
              ] as const
            ).map((sev) => (
              <button
                key={sev.id}
                onClick={() => setSelectedSeverity(sev.id)}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-colors ${
                  selectedSeverity === sev.id
                    ? 'bg-cyan-600 text-white shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev.label}
              </button>
            ))}
          </div>
        </div>

        {/* Tabular Archive List */}
        <div className="flex-1 overflow-y-auto px-6 py-4">
          {entries.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 text-center text-slate-500 font-mono">
              <Database className="h-12 w-12 text-slate-600 mb-3" />
              <div className="text-sm font-semibold text-slate-300">No Detonation Records Found</div>
              <p className="text-xs text-slate-500 max-w-sm mt-1">
                {searchQuery || selectedSeverity !== 'all'
                  ? 'No archived runs match your active search or severity filter.'
                  : 'Detonated samples will be persistently cataloged here with full forensic rehydration bundles.'}
              </p>
            </div>
          ) : (
            <div className="border border-slate-800 rounded-xl overflow-hidden shadow-sm">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950/80 text-[11px] uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Date / Session</th>
                    <th className="py-2.5 px-3">Sample Name</th>
                    <th className="py-2.5 px-3">SHA-256</th>
                    <th className="py-2.5 px-3">OS</th>
                    <th className="py-2.5 px-3">Verdict Score</th>
                    <th className="py-2.5 px-3">Family / Signals</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 bg-slate-900/40">
                  {entries.map((entry) => {
                    const isMal = entry.verdict_severity === 'MALICIOUS';
                    const isSusp = entry.verdict_severity === 'SUSPICIOUS';

                    return (
                      <tr key={entry.session_id} className="hover:bg-slate-800/40 transition-colors">
                        {/* Timestamp & ID */}
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="text-slate-200 font-bold">
                            {new Date(entry.created_at * 1000).toLocaleString(undefined, {
                              month: 'short',
                              day: 'numeric',
                              hour: '2-digit',
                              minute: '2-digit',
                              second: '2-digit',
                            })}
                          </div>
                          <div className="text-[10px] text-slate-500">{entry.session_id}</div>
                        </td>

                        {/* Sample Name */}
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-1.5 font-bold text-slate-200 max-w-[200px] truncate" title={entry.sample_name}>
                            {entry.sample_name.startsWith('http') ? (
                              <Globe className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                            ) : (
                              <FileCode className="h-3.5 w-3.5 text-indigo-400 shrink-0" />
                            )}
                            <span className="truncate">{entry.sample_name}</span>
                          </div>
                          {entry.sample_size > 0 && (
                            <div className="text-[10px] text-slate-500">
                              {(entry.sample_size / 1024).toFixed(1)} KB
                            </div>
                          )}
                        </td>

                        {/* SHA-256 */}
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                            <span>{entry.sample_sha256.slice(0, 10)}...</span>
                            <button
                              onClick={() => copyToClipboard(entry.sample_sha256, entry.session_id)}
                              className="p-1 hover:text-white rounded hover:bg-slate-800 transition-colors"
                              title="Copy SHA-256"
                            >
                              {copiedHash === entry.session_id ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                            {entry.sample_sha256 && !entry.sample_sha256.startsWith('sim_') && (
                              <IntelPivotDropdown value={entry.sample_sha256} type="hash" compact />
                            )}
                          </div>
                        </td>

                        {/* OS Profile */}
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 border border-slate-700 text-slate-300">
                            {entry.os_profile.includes('win') ? '🪟 Win10' : '🐧 Alpine'}
                          </span>
                        </td>

                        {/* Verdict Score Badge */}
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${
                              isMal
                                ? 'bg-red-500/15 text-red-400 border-red-500/40'
                                : isSusp
                                ? 'bg-amber-500/15 text-amber-400 border-amber-500/40'
                                : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40'
                            }`}
                          >
                            <span>{entry.verdict_score}/100</span>
                            <span>{entry.verdict_severity}</span>
                          </span>
                        </td>

                        {/* Family / Signatures */}
                        <td className="py-2.5 px-3 max-w-[220px]">
                          {entry.detected_rat ? (
                            <div className="text-red-400 font-bold truncate">
                              Family: {entry.detected_rat}
                            </div>
                          ) : entry.detected_signatures.length > 0 ? (
                            <div className="text-slate-300 truncate" title={entry.detected_signatures[0]}>
                              {entry.detected_signatures[0]}
                            </div>
                          ) : (
                            <span className="text-slate-500">None</span>
                          )}
                          {entry.mitre_techniques.length > 0 && (
                            <div className="text-[10px] text-cyan-400/80">
                              {entry.mitre_techniques.length} ATT&CK Technique(s)
                            </div>
                          )}
                        </td>

                        {/* Action Buttons */}
                        <td className="py-2.5 px-3 whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {/* Rehydrate / View */}
                            <button
                              onClick={() => handleRehydrate(entry.session_id)}
                              disabled={rehydratingId === entry.session_id}
                              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-[11px] font-bold transition-colors shadow-sm disabled:opacity-50"
                              title="Rehydrate full session into Analyst Cockpit"
                            >
                              <Eye className="h-3 w-3" />
                              <span>{rehydratingId === entry.session_id ? 'Loading...' : 'Rehydrate'}</span>
                            </button>

                            {/* Trigger SOAR Webhook */}
                            <button
                              onClick={() => handleTestWebhook(entry.session_id)}
                              disabled={dispatchingWebhookId === entry.session_id}
                              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-purple-400 hover:text-purple-300 border border-slate-700 transition-colors"
                              title="Dispatch SOAR / SIEM Webhook Alert"
                            >
                              <Send className="h-3.5 w-3.5" />
                            </button>

                            {/* Download HTML Report if on disk */}
                            {entry.report_html_path && (
                              <a
                                href={`/api/v1/sessions/${entry.session_id}/report.html`}
                                download={`${entry.session_id}_report.html`}
                                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition-colors"
                                title="Download Standalone HTML Forensic Report"
                              >
                                <Download className="h-3.5 w-3.5" />
                              </a>
                            )}

                            {/* Delete Record */}
                            <button
                              onClick={() => handleDelete(entry.session_id)}
                              className="p-1.5 rounded-lg bg-slate-800 hover:bg-red-500/20 text-slate-400 hover:text-red-400 border border-slate-700 transition-colors"
                              title="Delete from Threat Vault"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Transient Action Toast */}
        {actionToast && (
          <div className="absolute bottom-6 right-6 z-50 flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-950 border border-cyan-500/40 text-xs font-mono text-cyan-300 shadow-2xl animate-in fade-in slide-in-from-bottom-2 duration-150">
            <Sparkles className="h-4 w-4 text-cyan-400 shrink-0" />
            <span>{actionToast}</span>
          </div>
        )}
      </div>
    </div>,
    document.body
  );
};

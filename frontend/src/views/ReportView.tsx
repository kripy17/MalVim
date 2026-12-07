import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { X, Folder, ExternalLink, Shield, Filter, Search, ArrowUpDown, FileText, CheckCircle2, AlertTriangle } from 'lucide-react';
import { useTelemetryContext } from '../context/TelemetryContext';
import { ExportReportModal, DownloadSampleModal, RuleSynthesisModal, SocTicketModal, MitreMatrixModal } from '../components/modals';
import { IntelPivotDropdown } from '../components/common/IntelPivotDropdown';
import { generateSocTicketMarkdown, SocTicketData } from '../utils/defang';
import { downloadAuthenticatedUrl } from '../utils/authClient';

export const ReportView: React.FC = () => {
  const navigate = useNavigate();
  const { sessionId: pathSessionId } = useParams<{ sessionId?: string }>();
  const [searchParams] = useSearchParams();
  const querySessionId = searchParams.get('session');
  const targetSessionId = pathSessionId || querySessionId;

  const { session, verdict, events = [], networkSinks = [], rehydrateSession, loadSession } = useTelemetryContext();
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showDownloadModal, setShowDownloadModal] = useState(false);
  const [showRuleModal, setShowRuleModal] = useState(false);
  const [showSocTicketModal, setShowSocTicketModal] = useState(false);
  const [showMitreMatrixModal, setShowMitreMatrixModal] = useState(false);
  const [selectedMitreTech, setSelectedMitreTech] = useState<any | null>(null);
  const [noteSeverityFilter, setNoteSeverityFilter] = useState<string>('ALL');
  const [noteSortOrder, setNoteSortOrder] = useState<'newest' | 'oldest' | 'severity'>('newest');
  const [noteSearchQuery, setNoteSearchQuery] = useState<string>('');
  const [c2SinksData, setC2SinksData] = useState<any>(null);
  const [botnetData, setBotnetData] = useState<any>(null);
  const [reportJsonData, setReportJsonData] = useState<any>(null);
  const [memoryScanData, setMemoryScanData] = useState<any>(null);
  const [honeyVaultData, setHoneyVaultData] = useState<any>(null);
  const [notes, setNotes] = useState<Array<{
    id: string;
    session_id: string;
    created_at: string;
    author: string;
    title: string;
    content: string;
    tags: string[];
    severity: string;
    timestamp_anchor?: string;
  }>>([]);
  const [showNoteModal, setShowNoteModal] = useState<boolean>(false);
  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const [noteForm, setNoteForm] = useState({
    title: '',
    content: '',
    author: 'SecOps Analyst',
    severity: 'HIGH',
    timestampAnchor: 'T+12.0s',
    tags: '',
  });

  const [showVaultPickerModal, setShowVaultPickerModal] = useState<boolean>(false);
  const [vaultSessions, setVaultSessions] = useState<any[]>([]);
  const [isLoadingVaultSessions, setIsLoadingVaultSessions] = useState<boolean>(false);

  const handleOpenVaultPicker = async () => {
    setShowVaultPickerModal(true);
    setIsLoadingVaultSessions(true);
    try {
      const res = await fetch('/api/v1/vault?limit=25');
      if (res.ok) {
        const data = await res.json();
        setVaultSessions(data.entries || []);
      }
    } catch (err) {
      console.warn('Failed to fetch vault sessions:', err);
    } finally {
      setIsLoadingVaultSessions(false);
    }
  };

  const handleSelectVaultSession = async (entry: any) => {
    try {
      const res = await fetch(`/api/v1/vault/${entry.session_id}`);
      if (res.ok) {
        const fullData = await res.json();
        rehydrateSession(fullData);
      }
    } catch {
      // fallback
    }
    setShowVaultPickerModal(false);
    navigate(`/report?session=${entry.session_id}`);
  };

  useEffect(() => {
    if (!targetSessionId || targetSessionId === 'standby' || targetSessionId === session.id) {
      return;
    }

    let isMounted = true;
    fetch(`/api/v1/vault/${targetSessionId}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!isMounted) return;
        if (data) {
          rehydrateSession(data);
        } else {
          loadSession(targetSessionId);
        }
      })
      .catch(() => {
        if (isMounted) loadSession(targetSessionId);
      });

    return () => {
      isMounted = false;
    };
  }, [targetSessionId, session.id, rehydrateSession, loadSession]);

  useEffect(() => {
    const handleGlobalKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedMitreTech(null);
        setShowNoteModal(false);
        setShowVaultPickerModal(false);
      }
    };
    window.addEventListener('keydown', handleGlobalKeyDown);
    return () => window.removeEventListener('keydown', handleGlobalKeyDown);
  }, []);

  const isStandby = session.id === 'standby';
  const effectiveScore = isStandby ? 0 : verdict.score;
  const effectiveVerdict = isStandby ? 'STANDBY' : verdict.verdict;

  // Authoritative thresholds aligned with backend: >= 60 Malicious, 30-59 Suspicious, < 30 Clean
  const isMalicious = !isStandby && (effectiveScore >= 60 || effectiveVerdict === 'MALICIOUS');
  const isSuspicious = !isStandby && !isMalicious && (effectiveScore >= 30 || effectiveVerdict === 'SUSPICIOUS');
  const isClean = !isStandby && !isMalicious && !isSuspicious;

  const sampleName = session.sample?.name || (isStandby ? 'Awaiting Sample' : 'sample.bin');
  const sha256 = session.sample?.sha256 || 'N/A';
  const sha1 = 'N/A';
  const md5 = session.sample?.md5 || 'N/A';
  const ssdeep = 'N/A';
  const fileSize = session.sample?.sizeBytes
    ? session.sample.sizeBytes < 1024
      ? `${session.sample.sizeBytes} B`
      : session.sample.sizeBytes < 1024 * 1024
      ? `${(session.sample.sizeBytes / 1024).toFixed(1)} KB`
      : `${(session.sample.sizeBytes / (1024 * 1024)).toFixed(2)} MB`
    : 'N/A';
  const fileType = isStandby
    ? 'N/A'
    : session.sample?.architecture && session.sample.architecture !== 'Unknown'
    ? session.sample.architecture
    : sampleName.endsWith('.sh')
    ? 'POSIX Shell Script (executable)'
    : sampleName.endsWith('.exe')
    ? 'PE32+ Executable (GUI) x86-64'
    : sampleName.endsWith('.com')
    ? 'MS-DOS COM Executable'
    : session.sample?.mimeType || 'Binary Executable';

  const threatName = verdict.detectedSignatures?.[0]
    ? verdict.detectedSignatures[0]
    : isStandby
    ? 'Standby.Idle'
    : isMalicious
    ? 'Malware.Detected'
    : isSuspicious
    ? 'Suspicious.Generic'
    : 'Clean.Benign';

  const osDisplayLabel = useMemo(() => {
    if (isStandby) return 'Hypervisor Standby';
    const raw = (session.osProfile || reportJsonData?.os_profile || '').toLowerCase();
    if (raw.includes('ubuntu')) return '🐧 Ubuntu 24.04 LTS';
    if (raw.includes('alpine') || raw.includes('linux')) return '🏔️ Alpine Linux 3.19';
    return '🪟 Windows 10 Pro 64-bit';
  }, [isStandby, session.osProfile, reportJsonData]);

  const observedMitre = useMemo(() => verdict.mitreTechniques || [], [verdict.mitreTechniques]);

  const mitreMatrixColumns = useMemo(() => {
    const normalizeTactic = (val: string) =>
      val.toLowerCase().replace(/&/g, 'and').replace(/\s+/g, ' ').trim();

    const tactics = [
      'Initial Access',
      'Execution',
      'Persistence',
      'Privilege Escalation',
      'Defense Evasion',
      'Credential Access',
      'Discovery',
      'Lateral Movement',
      'Collection',
      'Command and Control',
      'Exfiltration',
      'Impact',
    ];

    return tactics.map((tactic) => {
      const targetNorm = normalizeTactic(tactic);
      const matched = observedMitre.filter((m) => normalizeTactic(m.tactic || '') === targetNorm);
      return { tactic, items: matched };
    });
  }, [observedMitre]);

  const uniqueProcesses = useMemo(() => {
    const pids = new Map<number, { pid: number; ppid: number; name: string; cmdline: string; risk: string }>();
    events.forEach((e) => {
      if (e.actor?.pid && !pids.has(e.actor.pid)) {
        pids.set(e.actor.pid, {
          pid: e.actor.pid,
          ppid: e.actor.ppid || 0,
          name: e.actor.exe ? e.actor.exe.split(/[\\/]/).pop() || e.actor.exe : (session.sample?.name || 'process'),
          cmdline: e.actor.cmdline || e.actor.exe || 'process',
          risk: e.severity === 'malicious' ? 'Malicious' : e.severity === 'suspicious' ? 'Suspicious' : 'Clean',
        });
      }
    });
    return Array.from(pids.values());
  }, [events, session.sample?.name]);

  const networkRows = useMemo(() => {
    if (networkSinks.length > 0) {
      return networkSinks.map((s) => ({
        proto: (s.type || 'TCP').toUpperCase(),
        dest: s.request,
        method: s.type === 'dns' ? 'Query (A)' : s.status === 'sinked' ? 'GET :80' : 'CONNECT',
        status: s.status === 'sinked' ? 'Sinked / Captured' : 'Interception Active',
        bytes: `${s.bytes} b`,
        alert: s.ids_alerts?.[0]?.name || '[AIR-GAP SINK] Traffic Intercepted',
      }));
    }
    return [];
  }, [networkSinks]);

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopyFeedback(`Copied ${label} to clipboard!`);
    setTimeout(() => setCopyFeedback(null), 2000);
  };

  const activeSessionId = (targetSessionId && targetSessionId !== 'standby')
    ? targetSessionId
    : (session.id !== 'standby' ? session.id : 'standby');

  useEffect(() => {
    if (!activeSessionId || activeSessionId === 'standby') return;
    let isMounted = true;
    setHoneyVaultData(null);
    setReportJsonData(null);
    setMemoryScanData(null);

    // 1. Fetch full report.json
    fetch(`/api/v1/sessions/${activeSessionId}/report.json`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setReportJsonData(data);
      })
      .catch(() => {});

    // 2. Fetch C2 protocol sinks
    fetch(`/api/v1/sessions/${activeSessionId}/c2/sinks`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setC2SinksData(data);
      })
      .catch(() => {});

    // 3. Fetch IoT botnet telemetry
    fetch(`/api/v1/sessions/${activeSessionId}/botnet/telemetry`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setBotnetData(data);
      })
      .catch(() => {});

    // 4. Fetch analyst field notes
    fetch(`/api/v1/sessions/${activeSessionId}/notes`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data && Array.isArray(data.notes)) {
          setNotes(data.notes);
        }
      })
      .catch(() => {});

    // 5. Run Volatility 3 memory scan only when actual memory dumps exist for this session
    fetch(`/api/v1/sessions/${activeSessionId}/memory/dumps`)
      .then((res) => (res.ok ? res.json() : []))
      .then((dumps) => {
        if (!isMounted || !Array.isArray(dumps) || dumps.length === 0) return null;
        return fetch(`/api/v1/sessions/${activeSessionId}/memory/scan`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ filename: dumps[dumps.length - 1]?.filename || '' }),
        }).then((r) => (r.ok ? r.json() : null));
      })
      .then((data) => {
        if (isMounted && data) setMemoryScanData(data);
      })
      .catch(() => {});

    // 6. Fetch Honey-Vault breach summary
    fetch(`/api/v1/sessions/${activeSessionId}/honey_vault`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setHoneyVaultData(data);
      })
      .catch(() => {});

    return () => {
      isMounted = false;
    };
  }, [activeSessionId]);

  const honeyVaultSummary = useMemo(() => {
    if (honeyVaultData?.breached && Array.isArray(honeyVaultData.breaches) && honeyVaultData.breaches.length > 0) {
      return honeyVaultData;
    }
    if (reportJsonData?.honey_vault?.breached && Array.isArray(reportJsonData.honey_vault.breaches) && reportJsonData.honey_vault.breaches.length > 0) {
      return reportJsonData.honey_vault;
    }
    return null;
  }, [honeyVaultData, reportJsonData]);

  const ransomwareAlerts = useMemo(() => {
    if (Array.isArray(reportJsonData?.ransomware_alerts) && reportJsonData.ransomware_alerts.length > 0) {
      return reportJsonData.ransomware_alerts;
    }
    const alerts: any[] = [];
    const seen = new Set<string>();
    events.forEach((e: any) => {
      const tags: string[] = Array.isArray(e.tags) ? e.tags : [];
      if (e.action === 'ransomware_canary_tripped' || tags.includes('data_encrypted') || tags.includes('ransomware')) {
        const tPath = e.target?.path || '';
        const reason = e.target?.details?.reason || e.target?.details?.rule || 'Ransomware canary or encrypted file activity detected';
        const key = `${e.action}:${tPath}:${reason}`;
        if (!seen.has(key)) {
          seen.add(key);
          alerts.push({
            action: e.action,
            path: tPath,
            pid: e.actor?.pid || 0,
            exe: e.actor?.exe || '',
            cmdline: e.actor?.cmdline || '',
            entropy: e.target?.details?.entropy || 0,
            reason,
            relative_sec: e.relative_sec || 0,
            tags,
          });
        }
      }
    });
    return alerts;
  }, [reportJsonData, events]);

  // Derived Dropped Files
  const droppedFiles = useMemo(() => {
    if (reportJsonData?.dropped_artifacts && Array.isArray(reportJsonData.dropped_artifacts)) {
      return reportJsonData.dropped_artifacts;
    }
    const drops: any[] = [];
    events.forEach((e) => {
      const tgt = e.target as any;
      if (tgt?.path && (e.action === 'write' || e.action === 'create' || e.category === 'file')) {
        drops.push({
          path: tgt.path,
          sha256: tgt.sha256 || tgt.details?.sha256 || 'N/A',
          size_bytes: tgt.size || tgt.details?.size || 0,
          threat_verdict: e.severity || 'clean',
          yara_rules: [],
        });
      }
    });
    return drops;
  }, [reportJsonData, events]);

  // Derived Registry Modifications
  const registryModifications = useMemo(() => {
    if (reportJsonData?.registry_modifications && Array.isArray(reportJsonData.registry_modifications)) {
      return reportJsonData.registry_modifications;
    }
    const regs: any[] = [];
    events.forEach((e) => {
      const tgt = e.target as any;
      if (e.category === 'registry' || tgt?.key) {
        regs.push({
          pid: e.actor?.pid || 0,
          exe: e.actor?.exe ? e.actor.exe.split(/[\\/]/).pop() : 'process.exe',
          action: e.action || 'SetValue',
          key: tgt?.key || tgt?.path || 'HKCU\\...',
          value: tgt?.value || tgt?.data || 'data',
          relative_sec: e.relative_sec || 0,
          is_persistence: e.tags?.includes('persistence') || false,
        });
      }
    });
    return regs;
  }, [reportJsonData, events]);

  // Derived Memory Introspection Findings
  const malfindRegions = memoryScanData?.malfind_regions || [];
  const hiddenProcs = memoryScanData?.hidden_processes || [];
  const memorySockets = memoryScanData?.network_sockets || [];

  // Multi-Platform SOC Incident Ticket Payload
  const socTicketData = useMemo<SocTicketData>(() => {
    const c2Endpoints = networkSinks
      .filter((s) => s.type !== 'dns')
      .map((s) => s.sni || s.request)
      .filter(Boolean);
    const dnsQueries = networkSinks
      .filter((s) => s.type === 'dns')
      .map((s) => s.request)
      .filter(Boolean);
    return {
      sessionId: activeSessionId,
      target: sampleName,
      profile: osDisplayLabel,
      verdict: effectiveVerdict,
      threatScore: effectiveScore,
      sha256: sha256 !== 'N/A' ? sha256 : undefined,
      md5: md5 !== 'N/A' ? md5 : undefined,
      c2Endpoints,
      dnsQueries,
      mitreTechniques: observedMitre.map((m) => `${m.id}: ${m.name || ''}`),
      droppedFiles: droppedFiles.map((f: any) => f.path || f.name).filter(Boolean),
    };
  }, [networkSinks, activeSessionId, sampleName, osDisplayLabel, effectiveVerdict, effectiveScore, sha256, md5, observedMitre, droppedFiles]);

  // Analyst Field Notes Filtering & Sorting
  const filteredNotes = useMemo(() => {
    let result = [...notes];
    if (noteSeverityFilter !== 'ALL') {
      result = result.filter((n) => {
        const sev = (n.severity || 'INFO').toUpperCase();
        if (noteSeverityFilter === 'INFO') {
          return sev === 'INFO' || sev === 'LOW';
        }
        return sev === noteSeverityFilter;
      });
    }
    if (noteSearchQuery.trim()) {
      const q = noteSearchQuery.toLowerCase();
      result = result.filter(
        (n) =>
          n.title.toLowerCase().includes(q) ||
          n.content.toLowerCase().includes(q) ||
          n.author.toLowerCase().includes(q) ||
          (n.tags && n.tags.some((t) => t.toLowerCase().includes(q)))
      );
    }
    const sevWeight: Record<string, number> = {
      CRITICAL: 4,
      HIGH: 3,
      MEDIUM: 2,
      LOW: 1,
      INFO: 0,
    };
    result.sort((a, b) => {
      if (noteSortOrder === 'newest') {
        return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
      }
      if (noteSortOrder === 'oldest') {
        return new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
      }
      if (noteSortOrder === 'severity') {
        const wa = sevWeight[(a.severity || 'INFO').toUpperCase()] || 0;
        const wb = sevWeight[(b.severity || 'INFO').toUpperCase()] || 0;
        return wb - wa;
      }
      return 0;
    });
    return result;
  }, [notes, noteSeverityFilter, noteSortOrder, noteSearchQuery]);

  const noteCounts = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let info = 0;
    for (const n of notes) {
      const sev = (n.severity || 'INFO').toUpperCase();
      if (sev === 'CRITICAL') critical++;
      else if (sev === 'HIGH') high++;
      else if (sev === 'MEDIUM') medium++;
      else info++;
    }
    return { all: notes.length, critical, high, medium, info };
  }, [notes]);

  // Note CRUD Actions
  const openAddNoteModal = () => {
    setEditingNoteId(null);
    setNoteForm({
      title: '',
      content: '',
      author: 'SecOps Analyst',
      severity: 'HIGH',
      timestampAnchor: 'T+12.0s',
      tags: 'malware, triage',
    });
    setShowNoteModal(true);
  };

  const openEditNoteModal = (note: any) => {
    setEditingNoteId(note.id);
    setNoteForm({
      title: note.title,
      content: note.content,
      author: note.author,
      severity: note.severity ? note.severity.toUpperCase() : 'HIGH',
      timestampAnchor: note.timestamp_anchor || 'T+0.0s',
      tags: Array.isArray(note.tags) ? note.tags.join(', ') : '',
    });
    setShowNoteModal(true);
  };

  const handleSaveNote = async () => {
    if (!noteForm.title.trim() || !noteForm.content.trim()) {
      setCopyFeedback('Note title and content are required');
      setTimeout(() => setCopyFeedback(null), 2500);
      return;
    }

    const tagsArray = noteForm.tags
      .split(',')
      .map((t) => t.trim())
      .filter((t) => t.length > 0);

    if (editingNoteId) {
      const updatedPayload = {
        title: noteForm.title,
        content: noteForm.content,
        author: noteForm.author,
        severity: noteForm.severity.toLowerCase(),
        timestamp_anchor: noteForm.timestampAnchor,
        tags: tagsArray,
      };

      setNotes((prev) =>
        prev.map((n) => (n.id === editingNoteId ? { ...n, ...updatedPayload } : n))
      );
      setShowNoteModal(false);
      setCopyFeedback('✓ Field note updated successfully');
      setTimeout(() => setCopyFeedback(null), 2000);

      try {
        await fetch(`/api/v1/sessions/${activeSessionId}/notes/${editingNoteId}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(updatedPayload),
        });
      } catch (err: any) {
        console.warn('Failed to persist note update:', err);
      }
    } else {
      const tempId = `note_tmp_${Date.now()}`;
      const newNote = {
        id: tempId,
        session_id: activeSessionId,
        created_at: new Date().toISOString(),
        author: noteForm.author,
        title: noteForm.title,
        content: noteForm.content,
        severity: noteForm.severity.toLowerCase(),
        timestamp_anchor: noteForm.timestampAnchor,
        tags: tagsArray,
      };

      setNotes((prev) => [newNote, ...prev]);
      setShowNoteModal(false);
      setCopyFeedback('✓ Field note added');
      setTimeout(() => setCopyFeedback(null), 2000);

      try {
        const res = await fetch(`/api/v1/sessions/${activeSessionId}/notes`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            title: noteForm.title,
            content: noteForm.content,
            author: noteForm.author,
            severity: noteForm.severity.toLowerCase(),
            timestamp_anchor: noteForm.timestampAnchor,
            tags: tagsArray,
          }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data.note) {
            setNotes((prev) => prev.map((n) => (n.id === tempId ? data.note : n)));
          }
        }
      } catch (err: any) {
        console.warn('Failed to persist new note:', err);
      }
    }
  };

  const handleDeleteNote = async (noteId: string) => {
    const toDelete = notes.find((n) => n.id === noteId);
    setNotes((prev) => prev.filter((n) => n.id !== noteId));
    setCopyFeedback('✓ Field note deleted');
    setTimeout(() => setCopyFeedback(null), 2000);

    try {
      await fetch(`/api/v1/sessions/${activeSessionId}/notes/${noteId}`, {
        method: 'DELETE',
      });
    } catch (err: any) {
      if (toDelete) {
        setNotes((prev) => [toDelete, ...prev]);
      }
      console.warn('Failed to delete note:', err);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadJson = () => {
    void downloadAuthenticatedUrl(
      `/api/v1/sessions/${activeSessionId}/report.json`,
      `report_${activeSessionId}.json`
    ).catch((err) => handleCopy(err?.message || 'JSON download failed', 'JSON'));
  };

  const handleDownloadPcap = () => {
    void downloadAuthenticatedUrl(
      `/api/v1/sessions/${activeSessionId}/pcap`,
      `capture_${activeSessionId}.pcap`
    ).catch((err) => handleCopy(err?.message || 'PCAP download failed', 'PCAP'));
  };

  const handleDownloadSample = () => {
    setShowDownloadModal(true);
  };

  return (
    <div className="flex-1 flex flex-col h-full overflow-y-auto bg-[#0a1929] text-[#cfddec] p-6 lg:p-8 select-none">
      {copyFeedback && (
        <div className="fixed top-4 right-6 z-50 bg-[#00b4d8] text-[#000] text-xs font-bold px-4 py-2 rounded shadow-2xl animate-fade-in font-mono">
          ✓ {copyFeedback}
        </div>
      )}

      <div className="report-executive-dossier">
        {/* Standby Mode Tactical Banner */}
        {activeSessionId === 'standby' && (
          <div
            id="banner-report-standby-mode"
            className="mb-4 bg-gradient-to-r from-amber-950/80 via-slate-900 to-cyan-950/80 border border-amber-500/40 rounded-xl p-3 px-4 shadow-xl flex items-center justify-between flex-wrap gap-3 animate-in fade-in"
          >
            <div className="flex items-center gap-3">
              <span className="text-xl">⚠️</span>
              <div>
                <div className="text-xs font-mono font-bold text-amber-300 flex items-center gap-2">
                  <span>Standby Mode — No Active Detonation Selected</span>
                  <span className="text-[10px] bg-amber-500/20 text-amber-200 border border-amber-500/30 px-1.5 py-0.5 rounded font-mono">
                    Awaiting Telemetry
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 font-sans mt-0.5">
                  Select a completed detonation session from the Threat Vault or launch a new malware detonation in the sandbox.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                id="btn-report-select-vault"
                onClick={handleOpenVaultPicker}
                className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-all shadow-md shadow-cyan-600/30 active:scale-95"
              >
                <span>📂 Select Session from Vault</span>
              </button>
              <button
                type="button"
                id="btn-report-detonate-sample"
                onClick={() => navigate('/sandbox')}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-mono font-bold text-xs flex items-center gap-1.5 cursor-pointer transition-all active:scale-95"
              >
                <span>⚡ Detonate Sample</span>
              </button>
            </div>
          </div>
        )}

        {/* Top Action Toolbar */}
        <div className="report-dossier-toolbar flex-wrap gap-2.5">
          <div className="toolbar-brand min-w-0 flex-wrap gap-2">
            <svg
              className="ar-logo-mark shrink-0"
              viewBox="0 0 24 24"
              fill="none"
              stroke="#00b4d8"
              strokeWidth="2"
              style={{ width: '22px', height: '22px' }}
            >
              <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="rgba(0,180,216,0.15)" />
              <circle cx="12" cy="12" r="3" fill="#00b4d8" />
            </svg>
            <div className="toolbar-brand-text whitespace-nowrap shrink-0">
              OPENWARE <span style={{ color: '#00b4d8' }}>v0.1</span>
            </div>
            <span
              className="report-meta-pill whitespace-nowrap truncate max-w-[190px]"
              title={`TASK #${activeSessionId}`}
            >
              TASK #{activeSessionId}
            </span>
            <span className="report-meta-pill hidden xl:inline-block whitespace-nowrap shrink-0">EXECUTIVE DOSSIER</span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <button
              id="btn-copy-soc-ticket"
              className="hbtn"
              onClick={() => setShowSocTicketModal(true)}
              title="Preview, format & copy SOC Incident Ticket (Markdown, JIRA, ServiceNow)"
            >
              📋 Copy SOC Ticket
            </button>
            <button className="hbtn" onClick={handlePrint} title="Printable dossier">
              🖨️ Print
            </button>
            <button className="hbtn" onClick={() => setShowExportModal(true)} title="Export PDF and forensic artifacts">
              📑 Export Artifacts
            </button>
            <button className="hbtn" onClick={handleDownloadJson} title="Export full JSON">
              📄 JSON
            </button>
            <button className="hbtn" onClick={handleDownloadPcap} title="Download network PCAP">
              🦈 PCAP
            </button>
            <button
              className="hbtn"
              onClick={() => {
                void downloadAuthenticatedUrl(
                  `/api/v1/sessions/${activeSessionId}/export/stix`,
                  `${activeSessionId}_stix2.json`
                )
                  .then(() => handleCopy('STIX 2.1 Bundle Exported', 'STIX 2.1'))
                  .catch(() => handleCopy('STIX 2.1 Export Failed', 'STIX 2.1'));
              }}
              title="Export OASIS STIX 2.1 JSON bundle"
            >
              🎯 STIX 2.1
            </button>
            <button
              className="hbtn"
              onClick={() => setShowRuleModal(true)}
              style={{ background: 'rgba(0, 210, 255, 0.15)', color: '#00d2ff', border: '1px solid rgba(0, 210, 255, 0.4)', fontWeight: 600 }}
              title="View and export auto-synthesized Sigma YAML, YARA, and Suricata detection rules"
            >
              ⚡ Synthesized Rules
            </button>
            <button
              className="hbtn"
              style={{ background: '#00b4d8', color: '#000', fontWeight: 700 }}
              onClick={handleDownloadSample}
            >
              ⬇ Sample ZIP
            </button>
          </div>
        </div>


        {/* Executive Summary Banner */}
        <div className="report-exec-banner">
          <div className="exec-gauge-col">
            <div
              className="exec-circular-gauge"
              style={{
                borderColor: isStandby ? '#1c4a75' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71',
                boxShadow: isStandby
                  ? 'none'
                  : isMalicious
                  ? '0 0 18px rgba(231, 76, 60, 0.4)'
                  : isSuspicious
                  ? '0 0 18px rgba(243, 156, 18, 0.4)'
                  : '0 0 18px rgba(46, 204, 113, 0.4)',
              }}
            >
              <div className="exec-gauge-inner">
                <span className="exec-score-val">{effectiveScore}</span>
                <span className="exec-score-sub">/ 100</span>
              </div>
            </div>
            <span
              className="exec-gauge-status"
              style={{ color: isStandby ? '#799ab8' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
            >
              {isStandby ? 'STANDBY / IDLE' : isMalicious ? 'MALICIOUS THREAT' : isSuspicious ? 'SUSPICIOUS THREAT' : 'CLEAN / BENIGN'}
            </span>
          </div>

          <div className="exec-threat-col">
            <div className="exec-threat-header">
              <span
                className="exec-threat-badge"
                style={{ background: isStandby ? '#143554' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
              >
                {threatName}
              </span>
              <span className="exec-threat-badge-sub">
                {isStandby ? 'AWAITING SESSION SELECTION' : `CONFIDENCE ${Math.round((verdict.confidence || 1) * 100)}% (STATIC + BEHAVIORAL + IDS)`}
              </span>
            </div>
            <h2 className="exec-file-title">{sampleName}</h2>
            <p className="exec-summary-text">
              {isStandby
                ? 'Select a detonation session from Threat Vault or launch a new sample in the Sandbox Cockpit to view its forensic dossier.'
                : verdict.detectedSignatures?.length
                ? `Detonation observed ${verdict.detectedSignatures.join(', ')} across guest memory and process tree. Threat score: ${effectiveScore}/100 with ${observedMitre.length} observed MITRE ATT&CK technique${observedMitre.length === 1 ? '' : 's'}.`
                : `${sampleName} executed inside air-gapped microVM sandbox with verdict ${effectiveVerdict} (Score: ${effectiveScore}/100).`}
            </p>
            {(observedMitre.length > 0 || (verdict.detectedSignatures?.length || 0) > 0) && (
              <div className="exec-tags-strip">
                {(() => {
                  const rawTags = observedMitre.length > 0 ? observedMitre : (verdict.detectedSignatures || []);
                  const seen = new Set<string>();
                  const labels: string[] = [];
                  for (const tag of rawTags) {
                    const label = typeof tag === 'string'
                      ? tag
                      : tag.id && tag.name
                      ? `${tag.id}: ${tag.name}`
                      : (tag.name || tag.id || '');
                    const key = label.trim().toLowerCase();
                    if (key && !seen.has(key)) {
                      seen.add(key);
                      labels.push(label);
                    }
                  }
                  return labels.map((label, idx) => (
                    <span key={idx} className="exec-tag warning">
                      {label}
                    </span>
                  ));
                })()}
              </div>
            )}
            {verdict.malpedia && (
              <div className="mt-2.5 p-2 rounded bg-indigo-950/60 border border-indigo-500/50 flex items-center justify-between text-xs font-mono">
                <div className="flex items-center gap-2">
                  <span className="text-sm">🛡️</span>
                  <div>
                    <span className="text-indigo-300 font-bold">Malpedia Canonical:</span>{' '}
                    <strong className="text-white">{verdict.malpedia.canonical_name}</strong>{' '}
                    <span className="text-indigo-400 text-[11px]">({verdict.malpedia.family_id})</span>
                    <span className="ml-2 px-1.5 py-0.2 rounded bg-indigo-900 text-indigo-200 border border-indigo-700 uppercase text-[9px]">
                      {verdict.malpedia.category}
                    </span>
                  </div>
                </div>
                {verdict.malpedia.references && verdict.malpedia.references.length > 0 && (
                  <a
                    href={verdict.malpedia.references[0]}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-cyan-400 hover:text-cyan-300 text-[11px] underline flex items-center gap-0.5"
                  >
                    <span>CAAD Link</span>
                    <span>↗</span>
                  </a>
                )}
              </div>
            )}
          </div>

          <div className="exec-env-col">
            <div className="exec-env-item">
              <span className="exec-env-lbl">ENVIRONMENT</span>
              <span className="exec-env-val">{osDisplayLabel}</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">DETONATION TIME</span>
              <span className="exec-env-val">{isStandby ? 'N/A' : `${session.durationSec || 120}s`}</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ANALYSIS DATE</span>
              <span className="exec-env-val">
                {session.startedAt ? new Date(session.startedAt).toUTCString() : 'N/A'}
              </span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ROUTING</span>
              <span className="exec-env-val">
                {isStandby ? 'N/A' : session.isAirGapped ? 'Air-Gapped Synthetic Sink' : 'Direct via MitM TLS Intercept'}
              </span>
            </div>
          </div>
        </div>

        {/* High-Confidence Canary Trap Alerts: Honey-Vault & Ransomware Canary */}
        {(honeyVaultSummary || ransomwareAlerts.length > 0) && (
          <div className="mb-4 grid grid-cols-1 lg:grid-cols-2 gap-3">
            {honeyVaultSummary && (
              <div
                id="report-honey-vault-alert"
                className="p-4 rounded-xl bg-gradient-to-r from-rose-950/90 via-red-950/80 to-rose-950/90 border border-rose-500/70 shadow-lg flex flex-col gap-2 font-mono"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-black text-rose-300 uppercase tracking-wider flex items-center gap-1.5">
                    <span>🍯</span>
                    <span>HONEY-VAULT BREACH DETECTED ({honeyVaultSummary.breach_count || honeyVaultSummary.breaches.length})</span>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-rose-500 text-black text-[10px] font-black uppercase">
                    ZERO FALSE POSITIVE
                  </span>
                </div>
                {honeyVaultSummary.breaches.slice(0, 3).map((b: any, idx: number) => (
                  <div key={idx} className="p-2 rounded bg-black/50 border border-rose-500/40 text-[11px] space-y-0.5">
                    <div className="text-white font-bold">
                      {b.decoy_name || b.decoy_type}{' '}
                      <span className="text-rose-300">({b.mitre_technique || 'T1552.001'})</span>
                    </div>
                    <div className="text-slate-300 flex flex-wrap items-center gap-3">
                      <span>PID: <strong className="text-white">{b.pid}</strong></span>
                      <span>Process: <strong className="text-rose-400">{b.process_name}</strong></span>
                      <span className="truncate max-w-[320px]" title={b.target_file}>
                        Target: <strong className="text-cyan-300">{b.target_file}</strong>
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {ransomwareAlerts.length > 0 && (
              <div
                id="report-ransomware-alert"
                className="p-4 rounded-xl bg-gradient-to-r from-amber-950/90 via-red-950/75 to-amber-950/90 border border-amber-500/70 shadow-lg flex flex-col gap-2 font-mono"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-black text-amber-300 uppercase tracking-wider flex items-center gap-1.5">
                    <span>🔒</span>
                    <span>RANSOMWARE CANARY ALERT ({ransomwareAlerts.length})</span>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-amber-500 text-black text-[10px] font-black uppercase">
                    T1486 / T1490
                  </span>
                </div>
                {ransomwareAlerts.slice(0, 3).map((ra: any, idx: number) => (
                  <div key={idx} className="p-2 rounded bg-black/50 border border-amber-500/40 text-[11px] space-y-0.5">
                    <div className="text-white font-bold truncate" title={ra.path || ra.cmdline}>
                      {ra.path || ra.cmdline || ra.action}
                    </div>
                    <div className="text-slate-300 flex flex-wrap items-center gap-3">
                      <span>PID: <strong className="text-white">{ra.pid}</strong></span>
                      <span>Reason: <strong className="text-amber-300">{ra.reason}</strong></span>
                      {Number(ra.entropy) > 0 && (
                        <span>Entropy: <strong className="text-rose-300">{Number(ra.entropy).toFixed(2)}</strong></span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Cryptographic Hash Grid */}
        <div className="report-hash-grid">
          <div className="hash-grid-cell">
            <div className="flex items-center justify-between">
              <span className="hash-key">SHA-256</span>
              {sha256 !== 'N/A' && <IntelPivotDropdown value={sha256} type="hash" compact />}
            </div>
            <code className="hash-val" onClick={() => sha256 !== 'N/A' && handleCopy(sha256, 'SHA-256')}>
              {sha256}{sha256 !== 'N/A' ? ' 📋' : ''}
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SHA-1</span>
            <code className="hash-val">{sha1}</code>
          </div>
          <div className="hash-grid-cell">
            <div className="flex items-center justify-between">
              <span className="hash-key">MD5</span>
              {md5 !== 'N/A' && <IntelPivotDropdown value={md5} type="hash" compact />}
            </div>
            <code className="hash-val" onClick={() => md5 !== 'N/A' && handleCopy(md5, 'MD5')}>
              {md5}{md5 !== 'N/A' ? ' 📋' : ''}
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SSDEEP</span>
            <code className="hash-val">{ssdeep}</code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">FILE SIZE</span>
            <span className="hash-val-normal">{fileSize}</span>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">MIME / FILE TYPE</span>
            <span className="hash-val-normal">{fileType}</span>
          </div>
        </div>

        {/* Section 1: MITRE ATT&CK Matrix Grid (12 Tactics Derived Dynamically) */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#e74c3c' }}>🎯</span>
              <span>
                MITRE ATT&amp;CK® Enterprise Matrix Mapping ({observedMitre.length} Observed{' '}
                {observedMitre.length === 1 ? 'Technique' : 'Techniques'})
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                id="btn-open-mitre-matrix"
                className="hbtn"
                style={{ background: 'rgba(231, 76, 60, 0.15)', color: '#ff6b6b', border: '1px solid rgba(231, 76, 60, 0.4)', fontWeight: 600 }}
                onClick={() => setShowMitreMatrixModal(true)}
                title="Open comprehensive 12-tactic ATT&CK Matrix Grid"
              >
                🎯 Full ATT&amp;CK Matrix
              </button>
              <button
                className="hbtn"
                onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
              >
                Open Live Cockpit ATT&amp;CK ›
              </button>
            </div>
          </div>
          <div className="report-mitre-horizontal">
            {mitreMatrixColumns.map((col) => (
              <div key={col.tactic} className="mitre-tactic-col">
                <div className="mitre-tactic-header">
                  <span>{col.tactic}</span>
                  <span style={{ color: col.items.length > 0 ? '#e74c3c' : '#799ab8' }}>{col.items.length}</span>
                </div>
                <div className="mitre-techniques-list">
                  {col.items.length === 0 ? (
                    <div className="mitre-technique-card clean opacity-60">
                      <div className="mitre-tech-id">—</div>
                      <div className="mitre-tech-name">None observed</div>
                    </div>
                  ) : (
                    col.items.map((tech, tIdx) => (
                      <div
                        key={`${tech.id}-${tIdx}`}
                        id={`mitre-card-${tech.id}`}
                        onClick={() => setSelectedMitreTech({ ...tech, tactic: col.tactic })}
                        className={`mitre-technique-card cursor-pointer hover:border-cyan-400 hover:scale-[1.02] transition-all group ${(tech.confidence || 0.8) >= 0.85 ? 'danger' : 'warning'}`}
                        title="Click to view technique details, telemetry evidence & MITRE reference"
                      >
                        <div className="mitre-tech-id flex items-center justify-between">
                          <span>{tech.id}</span>
                          <span className="text-[10px] text-cyan-400 opacity-0 group-hover:opacity-100 transition-opacity">↗</span>
                        </div>
                        <div className="mitre-tech-name">{tech.name}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Section 2: Key Process Execution Hierarchy */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#00b4d8' }}>⚡</span>
              <span>Key Process Execution Hierarchy ({uniqueProcesses.length} Monitored {uniqueProcesses.length === 1 ? 'Process' : 'Processes'})</span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              View Live Cockpit Graph ›
            </button>
          </div>
          <table className="report-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>PROCESS NAME</th>
                <th>COMMAND LINE</th>
                <th>VERDICT</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {uniqueProcesses.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '24px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                    No process events recorded for this session
                  </td>
                </tr>
              ) : (
                uniqueProcesses.map((proc, idx) => (
                  <tr key={idx}>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#00b4d8', fontWeight: 700 }}>{proc.pid}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#799ab8' }}>{proc.ppid}</td>
                    <td style={{ fontWeight: 700, color: '#fff' }}>{proc.name}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <code style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: '#9bb7d4', flex: 1 }}>{proc.cmdline}</code>
                        <button
                          className="hbtn"
                          style={{ padding: '2px 6px', fontSize: '10px' }}
                          onClick={() => handleCopy(proc.cmdline, 'Command')}
                          title="Copy Command"
                        >
                          📋
                        </button>
                      </div>
                    </td>
                    <td>
                      <span style={{ color: proc.risk.includes('Malicious') ? '#e74c3c' : proc.risk.includes('Suspicious') ? '#f39c12' : '#2ecc71', fontWeight: 700 }}>
                        {proc.risk}
                      </span>
                    </td>
                    <td>
                      <button
                        className="hbtn"
                        onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
                      >
                        Details ›
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Section 3: Network & DNS Communication Dossier */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#2ecc71' }}>📡</span>
              <span>Network &amp; DNS Communication Dossier</span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              View All IOCs in Cockpit ›
            </button>
          </div>
          <table className="report-table">
            <thead>
              <tr>
                <th>PROTOCOL</th>
                <th>DESTINATION / HOST</th>
                <th>METHOD / PORT</th>
                <th>STATUS</th>
                <th>LENGTH</th>
                <th>SURICATA IDS ALERT TAG</th>
              </tr>
            </thead>
            <tbody>
              {networkRows.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '24px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                    No network connections recorded for this sample
                  </td>
                </tr>
              ) : (
                networkRows.map((net, idx) => (
                  <tr key={idx}>
                    <td>
                      <span
                        style={{
                          background: '#143554',
                          color: net.proto === 'HTTP' ? '#2ecc71' : net.proto === 'DNS' ? '#00b4d8' : '#f39c12',
                          padding: '2px 6px',
                          borderRadius: '3px',
                          fontWeight: 700,
                          fontSize: '10px',
                        }}
                      >
                        {net.proto}
                      </span>
                    </td>
                    <td>
                      <code style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{net.dest}</code>
                    </td>
                    <td>{net.method}</td>
                    <td>
                      <span style={{ color: '#2ecc71', fontWeight: 700 }}>{net.status}</span>
                    </td>
                    <td>{net.bytes}</td>
                    <td>
                      <span style={{ color: net.alert.includes('MALWARE') ? '#e74c3c' : '#f39c12', fontWeight: 700 }}>{net.alert}</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Section 4: Adversary Protocol Sinks & Interactive C2 Emulation */}
        {c2SinksData && (
          <div className="report-section-card">
            <div className="report-card-header">
              <div className="report-card-title">
                <span style={{ color: '#00d2ff' }}>🛡️</span>
                <span>Adversary Protocol Sinks &amp; C2 Emulation Dossier</span>
              </div>
              <button
                className="hbtn"
                onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
              >
                Inspect in Cockpit C2 Deck ›
              </button>
            </div>

            {/* C2 Frameworks Attribution */}
            {c2SinksData.c2_fingerprints && c2SinksData.c2_fingerprints.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#f39c12', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Identified Adversary C2 Frameworks ({c2SinksData.c2_fingerprints.length})
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '8px' }}>
                  {c2SinksData.c2_fingerprints.map((fp: any, idx: number) => (
                    <div key={idx} style={{ background: '#112233', border: '1px solid #1e3a5f', borderRadius: '4px', padding: '10px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                        <span style={{ fontWeight: 700, color: '#00d2ff' }}>{fp.framework}</span>
                        <span style={{ fontSize: '10px', background: '#0a1929', color: '#2ecc71', padding: '2px 6px', borderRadius: '3px' }}>
                          {Math.round((fp.confidence || 0.9) * 100)}% Match
                        </span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#9bb7d4', fontFamily: 'var(--font-mono)' }}>
                        Technique: {fp.technique_id}
                      </div>
                      {fp.matched_indicators && (
                        <div style={{ fontSize: '10px', color: '#799ab8', marginTop: '4px' }}>
                          {fp.matched_indicators.join(' • ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Captured Credentials List */}
            {c2SinksData.fake_services?.captured_credentials && c2SinksData.fake_services.captured_credentials.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Stolen Credentials Intercepted in Sinks ({c2SinksData.fake_services.captured_credentials.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>PROTOCOL</th>
                      <th>USERNAME</th>
                      <th>PASSWORD / HASH</th>
                      <th>CLIENT IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {c2SinksData.fake_services.captured_credentials.map((c: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#00d2ff', fontWeight: 700 }}>{c.protocol}</td>
                        <td style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{c.username}</td>
                        <td style={{ color: '#e74c3c', fontFamily: 'var(--font-mono)' }}>{c.password || '[NTLM Capture]'}</td>
                        <td style={{ color: '#9bb7d4', fontFamily: 'var(--font-mono)' }}>{c.client_ip}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Captured Files List */}
            {c2SinksData.fake_services?.captured_files && c2SinksData.fake_services.captured_files.length > 0 && (
              <div>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#00d2ff', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Defanged Exfiltrated Uploads ({c2SinksData.fake_services.captured_files.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>ORIGINAL FILE</th>
                      <th>DEFANGED NAME</th>
                      <th>PROTOCOL</th>
                      <th>SIZE</th>
                      <th>SHA256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {c2SinksData.fake_services.captured_files.map((f: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#fff' }}>{f.filename}</td>
                        <td style={{ color: '#f39c12', fontFamily: 'var(--font-mono)' }}>{f.defanged_name}</td>
                        <td style={{ color: '#00d2ff' }}>{f.protocol}</td>
                        <td>{f.size_bytes} B</td>
                        <td><code style={{ fontSize: '10px' }}>{f.sha256}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* IoT Hardware & Botnet Simulation Intelligence Card */}
        {botnetData && (botnetData.total_logins > 0 || botnetData.total_attacks > 0 || botnetData.stage2_downloads?.length > 0 || session.osProfile?.includes('mips') || session.osProfile?.includes('arm')) && (
          <div className="report-card">
            <div className="report-card-header">
              <div>
                <div className="report-card-title">📡 IOT HARDWARE &amp; BOTNET INTELLIGENCE (MIRAI / TELNET / CNC)</div>
                <div className="report-card-subtitle">
                  Trapped brute-force credentials, decoded binary C2 attack tasks, and carved stage-2 download URLs.
                </div>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px', margin: '14px 0' }}>
              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>TELNET BRUTE-FORCE LOGINS</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#2ecc71', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.telnet_attempts?.filter((t: any) => t.login_success).length || 0} / {botnetData.telnet_attempts?.length || 0}
                </div>
              </div>

              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>MIRAI ATTACK TASKS DECODED</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#e74c3c', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.mirai_attacks?.length || 0}
                </div>
              </div>

              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>CARVED DOWNSTREAM URLS</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#f39c12', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.stage2_downloads?.length || 0}
                </div>
              </div>
            </div>

            {/* Telnet Credentials Table */}
            {botnetData.telnet_attempts && botnetData.telnet_attempts.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#00d2ff', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Captured Telnet Probes ({botnetData.telnet_attempts.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>TIMESTAMP</th>
                      <th>CLIENT</th>
                      <th>CREDENTIALS</th>
                      <th>RESULT</th>
                      <th>CARVED COMMANDS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {botnetData.telnet_attempts.map((att: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                          {att.timestamp ? new Date(att.timestamp).toLocaleTimeString() : 'N/A'}
                        </td>
                        <td style={{ color: '#00d2ff', fontFamily: 'var(--font-mono)' }}>
                          {att.client_ip}:{att.client_port}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)' }}>
                          <span style={{ color: '#fff', fontWeight: 700 }}>{att.username}</span> : <span style={{ color: '#f39c12' }}>{att.password_masked}</span>
                        </td>
                        <td>
                          {att.login_success ? (
                            <span style={{ color: '#2ecc71', fontWeight: 700 }}>AUTHENTICATED</span>
                          ) : (
                            <span style={{ color: '#e74c3c' }}>REJECTED</span>
                          )}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: '#cbd5e1' }}>
                          {att.commands && att.commands.length > 0 ? att.commands.join('; ') : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Mirai Flood Tasks Table */}
            {botnetData.mirai_attacks && botnetData.mirai_attacks.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Decoded Mirai Binary Flood Attack Directives ({botnetData.mirai_attacks.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>ATTACK VECTOR</th>
                      <th>TARGET IP:PORT</th>
                      <th>DURATION</th>
                      <th>METADATA FLAGS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {botnetData.mirai_attacks.map((atk: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#e74c3c', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                          {atk.attack_type?.toUpperCase()}
                        </td>
                        <td style={{ color: '#00d2ff', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                          {atk.target_ip}:{atk.target_port}
                        </td>
                        <td style={{ color: '#f39c12', fontFamily: 'var(--font-mono)' }}>
                          {atk.duration_sec}s
                        </td>
                        <td style={{ color: '#799ab8', fontFamily: 'var(--font-mono)', fontSize: '11px' }}>
                          {JSON.stringify(atk.extra_flags)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* Section 5: Volatility 3 Memory Findings & Process Introspection */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#00d2ff' }}>🧠</span>
              <span>Volatility 3 Memory Findings &amp; Process Introspection</span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              Inspect in Cockpit Memory Tab ›
            </button>
          </div>

          {/* RWX Malfind Regions */}
          <div style={{ marginBottom: '16px' }}>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#f39c12', textTransform: 'uppercase', marginBottom: '8px' }}>
              Unbacked RWX Executable Memory Regions (Malfind) ({malfindRegions.length})
            </div>
            <table className="report-table">
              <thead>
                <tr>
                  <th>PROCESS</th>
                  <th>PID</th>
                  <th>VAD RANGE</th>
                  <th>PROTECTION</th>
                  <th>ENTROPY</th>
                  <th>DISASSEMBLY / CARVED SHELLCODE</th>
                </tr>
              </thead>
              <tbody>
                {malfindRegions.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', padding: '16px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                      No unbacked RWX memory allocations detected
                    </td>
                  </tr>
                ) : (
                  malfindRegions.map((m: any, idx: number) => (
                    <tr key={idx}>
                      <td style={{ color: '#fff', fontWeight: 700 }}>{m.process_name}</td>
                      <td style={{ color: '#00b4d8', fontFamily: 'var(--font-mono)' }}>{m.pid}</td>
                      <td style={{ color: '#2ecc71', fontFamily: 'var(--font-mono)' }}>{m.vad_start} - {m.vad_end}</td>
                      <td><span style={{ background: '#e74c3c', color: '#000', padding: '2px 6px', borderRadius: '3px', fontWeight: 700, fontSize: '10px' }}>{m.protection}</span></td>
                      <td style={{ color: '#f39c12', fontFamily: 'var(--font-mono)' }}>{typeof m.entropy === 'number' ? m.entropy.toFixed(2) : m.entropy} / 8.0</td>
                      <td>
                        <code style={{ fontSize: '11px', color: '#9bb7d4' }}>
                          {m.disassembly && m.disassembly.length > 0 ? m.disassembly.slice(0, 3).join('; ') : '—'}
                        </code>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Hidden DKOM Processes */}
          {hiddenProcs.length > 0 && (
            <div style={{ marginBottom: '16px' }}>
              <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                DKOM Hidden Processes (pslist vs psscan) ({hiddenProcs.length})
              </div>
              <table className="report-table">
                <thead>
                  <tr>
                    <th>NAME</th>
                    <th>PID</th>
                    <th>PPID</th>
                    <th>PHYSICAL OFFSET</th>
                    <th>DETECTION METHOD</th>
                    <th>FORENSIC DETAILS</th>
                  </tr>
                </thead>
                <tbody>
                  {hiddenProcs.map((h: any, idx: number) => (
                    <tr key={idx}>
                      <td style={{ color: '#e74c3c', fontWeight: 700 }}>{h.name}</td>
                      <td style={{ color: '#00b4d8', fontFamily: 'var(--font-mono)' }}>{h.pid}</td>
                      <td style={{ color: '#799ab8', fontFamily: 'var(--font-mono)' }}>{h.ppid}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '11px' }}>{h.offset}</td>
                      <td><span style={{ color: '#e74c3c', fontWeight: 700 }}>{h.detection_method}</span></td>
                      <td style={{ color: '#9bb7d4', fontSize: '11px' }}>{h.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Network Sockets Netscan */}
          {memorySockets.length > 0 && (
            <div>
              <div style={{ fontSize: '11px', fontWeight: 700, color: '#00d2ff', textTransform: 'uppercase', marginBottom: '8px' }}>
                Carved In-Memory Network Sockets (Netscan) ({memorySockets.length})
              </div>
              <table className="report-table">
                <thead>
                  <tr>
                    <th>PROTOCOL</th>
                    <th>LOCAL ADDRESS:PORT</th>
                    <th>FOREIGN ADDRESS:PORT</th>
                    <th>STATE</th>
                    <th>OWNER PROCESS</th>
                  </tr>
                </thead>
                <tbody>
                  {memorySockets.map((s: any, idx: number) => (
                    <tr key={idx}>
                      <td style={{ color: '#00d2ff', fontWeight: 700 }}>{s.protocol}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', color: '#fff' }}>{s.local_addr}:{s.local_port}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', color: '#f39c12' }}>{s.foreign_addr}:{s.foreign_port}</td>
                      <td><span style={{ color: '#2ecc71', fontWeight: 700 }}>{s.state}</span></td>
                      <td style={{ color: '#9bb7d4' }}>{s.process_name} (PID {s.pid})</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Section 6: Dropped File Artifacts & Persistence Mechanisms */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#e67e22' }}>📂</span>
              <span>Dropped File Artifacts &amp; Persistence Mechanisms ({droppedFiles.length + registryModifications.length})</span>
            </div>
          </div>

          <div style={{ marginBottom: '16px' }}>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#f39c12', textTransform: 'uppercase', marginBottom: '8px' }}>
              Filesystem Drops &amp; Extracted Payloads ({droppedFiles.length})
            </div>
            <table className="report-table">
              <thead>
                <tr>
                  <th>ARTIFACT PATH</th>
                  <th>SHA-256 DIGEST</th>
                  <th>SIZE</th>
                  <th>THREAT VERDICT</th>
                  <th>YARA RULES</th>
                </tr>
              </thead>
              <tbody>
                {droppedFiles.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', padding: '16px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                      No dropped file artifacts recorded
                    </td>
                  </tr>
                ) : (
                  droppedFiles.map((f: any, idx: number) => (
                    <tr key={idx}>
                      <td style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{f.path}</td>
                      <td>
                        <code
                          style={{ fontSize: '11px', color: '#00d2ff', cursor: 'pointer' }}
                          onClick={() => handleCopy(f.sha256, 'SHA-256')}
                          title="Click to copy SHA-256"
                        >
                          {f.sha256?.substring(0, 24)}... 📋
                        </code>
                      </td>
                      <td>{f.size_bytes} B</td>
                      <td>
                        <span
                          style={{
                            color: f.threat_verdict === 'malicious' ? '#e74c3c' : f.threat_verdict === 'suspicious' ? '#f39c12' : '#2ecc71',
                            fontWeight: 700,
                          }}
                        >
                          {(f.threat_verdict || 'CLEAN').toUpperCase()}
                        </span>
                      </td>
                      <td style={{ color: '#799ab8', fontSize: '11px' }}>
                        {f.yara_rules && f.yara_rules.length > 0 ? f.yara_rules.join(', ') : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {registryModifications.length > 0 && (
            <div>
              <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                Registry Persistence &amp; System Modifications ({registryModifications.length})
              </div>
              <table className="report-table">
                <thead>
                  <tr>
                    <th>TIME</th>
                    <th>PROCESS</th>
                    <th>ACTION</th>
                    <th>TARGET REGISTRY KEY</th>
                    <th>VALUE &amp; DATA</th>
                    <th>THREAT TAG</th>
                  </tr>
                </thead>
                <tbody>
                  {registryModifications.map((r: any, idx: number) => (
                    <tr key={idx}>
                      <td style={{ fontFamily: 'var(--font-mono)', color: '#799ab8' }}>+{r.relative_sec?.toFixed?.(2) ?? r.relative_sec}s</td>
                      <td style={{ color: '#00d2ff', fontWeight: 700 }}>{r.exe} (PID {r.pid})</td>
                      <td><span className="tag">{r.action}</span></td>
                      <td style={{ fontFamily: 'var(--font-mono)', color: '#fff', fontSize: '11px' }}>{r.key}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', color: '#f39c12', fontSize: '11px' }}>{r.value}</td>
                      <td>
                        <span
                          style={{
                            background: r.is_persistence ? '#e74c3c' : '#143554',
                            color: r.is_persistence ? '#000' : '#2ecc71',
                            fontWeight: 700,
                            padding: '2px 6px',
                            borderRadius: '3px',
                            fontSize: '10px',
                          }}
                        >
                          {r.is_persistence ? 'PERSISTENCE' : 'INFO'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Section 7: Analyst Field Notes & Forensic Observations */}
        <div className="report-section-card" id="section-analyst-notes">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#00d2ff' }}>📝</span>
              <span>Analyst Field Notes &amp; Forensic Observations ({notes.length})</span>
            </div>
            <button
              id="btn-add-field-note"
              className="hbtn"
              style={{ background: 'rgba(0, 180, 216, 0.2)', color: '#00b4d8', border: '1px solid #00b4d8' }}
              onClick={openAddNoteModal}
            >
              ➕ Add Field Note
            </button>
          </div>

          {/* Tactical Notes Filter & Search Bar */}
          <div className="p-3 bg-[#06111e] border-b border-[#143554] flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
            {/* Severity Filter Pills */}
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                type="button"
                id="filter-note-all"
                onClick={() => setNoteSeverityFilter('ALL')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer ${
                  noteSeverityFilter === 'ALL'
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50 shadow-sm shadow-cyan-950/60'
                    : 'text-slate-400 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                All ({noteCounts.all})
              </button>
              <button
                type="button"
                id="filter-note-critical"
                onClick={() => setNoteSeverityFilter('CRITICAL')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer ${
                  noteSeverityFilter === 'CRITICAL'
                    ? 'bg-rose-500/20 text-rose-300 border border-rose-500/50 shadow-sm shadow-rose-950/60'
                    : 'text-slate-400 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                Critical ({noteCounts.critical})
              </button>
              <button
                type="button"
                id="filter-note-high"
                onClick={() => setNoteSeverityFilter('HIGH')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer ${
                  noteSeverityFilter === 'HIGH'
                    ? 'bg-amber-500/20 text-amber-300 border border-amber-500/50 shadow-sm shadow-amber-950/60'
                    : 'text-slate-400 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                High ({noteCounts.high})
              </button>
              <button
                type="button"
                id="filter-note-medium"
                onClick={() => setNoteSeverityFilter('MEDIUM')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer ${
                  noteSeverityFilter === 'MEDIUM'
                    ? 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/50 shadow-sm shadow-yellow-950/60'
                    : 'text-slate-400 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                Medium ({noteCounts.medium})
              </button>
              <button
                type="button"
                id="filter-note-info"
                onClick={() => setNoteSeverityFilter('INFO')}
                className={`px-2.5 py-1 rounded text-[11px] font-bold transition-all cursor-pointer ${
                  noteSeverityFilter === 'INFO'
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/50 shadow-sm shadow-emerald-950/60'
                    : 'text-slate-400 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                Info ({noteCounts.info})
              </button>
            </div>

            {/* Sort & Search Controls */}
            <div className="flex items-center gap-2">
              <div className="flex items-center gap-1.5 text-slate-400">
                <ArrowUpDown className="w-3.5 h-3.5 text-slate-500" />
                <select
                  id="select-note-sort"
                  value={noteSortOrder}
                  onChange={(e) => setNoteSortOrder(e.target.value as any)}
                  className="bg-[#030912] border border-slate-700 rounded px-2 py-1 text-slate-200 outline-none focus:border-cyan-500 text-xs cursor-pointer"
                >
                  <option value="newest">Newest First</option>
                  <option value="oldest">Oldest First</option>
                  <option value="severity">Severity High-to-Low</option>
                </select>
              </div>

              <div className="relative">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-500 pointer-events-none" />
                <input
                  id="input-note-search"
                  type="text"
                  placeholder="Filter by tag, title, author..."
                  value={noteSearchQuery}
                  onChange={(e) => setNoteSearchQuery(e.target.value)}
                  className="pl-8 pr-3 py-1 bg-[#030912] border border-slate-700 rounded text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-500 w-52 sm:w-64 font-sans"
                />
              </div>
            </div>
          </div>

          {notes.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '32px', color: '#799ab8', fontFamily: 'var(--font-mono)', fontSize: '12px' }}>
              No analyst field notes recorded for this investigation yet. Click &quot;➕ Add Field Note&quot; to annotate keyframes, threat indicators, or remediation steps.
            </div>
          ) : filteredNotes.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '32px', color: '#799ab8', fontFamily: 'var(--font-mono)', fontSize: '12px' }}>
              No field notes match the selected severity filter or search criteria.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', padding: '12px' }}>
              {filteredNotes.map((note) => {
                const sev = (note.severity || 'info').toUpperCase();
                const sevColor =
                  sev === 'CRITICAL' ? '#e74c3c' : sev === 'HIGH' ? '#e67e22' : sev === 'MEDIUM' ? '#f39c12' : '#2ecc71';
                return (
                  <div
                    key={note.id}
                    className="analyst-note-card"
                    style={{
                      background: '#071524',
                      border: '1px solid #143554',
                      borderRadius: '6px',
                      padding: '12px 16px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '8px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span
                          style={{
                            background: sevColor,
                            color: '#000',
                            fontWeight: 800,
                            fontSize: '10px',
                            padding: '2px 6px',
                            borderRadius: '3px',
                            fontFamily: 'var(--font-mono)',
                          }}
                        >
                          {sev}
                        </span>
                        {note.timestamp_anchor && (
                          <span
                            style={{
                              background: '#143554',
                              color: '#00d2ff',
                              fontFamily: 'var(--font-mono)',
                              fontSize: '11px',
                              padding: '2px 6px',
                              borderRadius: '3px',
                            }}
                          >
                            ⏱️ {note.timestamp_anchor}
                          </span>
                        )}
                        <strong style={{ color: '#fff', fontSize: '13px' }}>{note.title}</strong>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <button
                          className="hbtn"
                          style={{ padding: '2px 8px', fontSize: '11px' }}
                          onClick={() => openEditNoteModal(note)}
                          title="Edit note"
                        >
                          ✏️ Edit
                        </button>
                        <button
                          className="hbtn"
                          style={{ padding: '2px 8px', fontSize: '11px', color: '#e74c3c' }}
                          onClick={() => handleDeleteNote(note.id)}
                          title="Delete note"
                        >
                          🗑️
                        </button>
                      </div>
                    </div>

                    <div style={{ color: '#cfddec', fontSize: '12px', whiteSpace: 'pre-wrap', lineHeight: '1.5' }}>
                      {note.content}
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderTop: '1px solid #0f2740', paddingTop: '6px', fontSize: '11px', color: '#799ab8' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        <span>👤 {note.author}</span>
                        <span>🕒 {note.created_at ? new Date(note.created_at).toLocaleString() : 'N/A'}</span>
                      </div>
                      {note.tags && note.tags.length > 0 && (
                        <div style={{ display: 'flex', gap: '4px' }}>
                          {note.tags.map((tag, tIdx) => (
                            <span
                              key={tIdx}
                              style={{
                                background: '#092138',
                                color: '#00b4d8',
                                fontSize: '10px',
                                padding: '1px 5px',
                                borderRadius: '3px',
                                border: '1px solid #143554',
                              }}
                            >
                              #{tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Automated Detection Rule Synthesis Card */}
        <div className="report-card">
          <div className="report-card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div className="report-card-title">⚡ AUTOMATED DETECTION RULE SYNTHESIS (SIGMA / YARA / SURICATA)</div>
              <div className="report-card-subtitle">
                Auto-compiled production detection rules benchmarked against 50+ benign system binaries (&lt; 2% FP validated).
              </div>
            </div>
            <button
              onClick={() => setShowRuleModal(true)}
              style={{
                background: 'rgba(0, 210, 255, 0.2)',
                border: '1px solid #00d2ff',
                color: '#00d2ff',
                padding: '6px 12px',
                borderRadius: '4px',
                fontSize: '11px',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              Open Rule Synthesizer Modal ↗
            </button>
          </div>
          <div style={{ padding: '14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554', marginTop: '10px', fontSize: '12px', color: '#9bb7d4' }}>
            Production rules generated from this session&apos;s process tree, unbacked RWX shellcode memory regions, and C2 sink network telemetry.
            Click &quot;Open Rule Synthesizer Modal&quot; above to inspect code, export files, or test against historical Threat Vault data with 1-click in Retro-Hunter.
          </div>
        </div>
      </div>

      <ExportReportModal
        isOpen={showExportModal}
        onClose={() => setShowExportModal(false)}
        sampleName={sampleName}
        taskId={activeSessionId}
        sessionId={activeSessionId}
      />
      <DownloadSampleModal
        isOpen={showDownloadModal}
        onClose={() => setShowDownloadModal(false)}
        sampleName={sampleName}
        sha256={session.sample?.sha256 || ''}
        sessionId={activeSessionId}
        taskId={activeSessionId}
      />
      <RuleSynthesisModal
        isOpen={showRuleModal}
        onClose={() => setShowRuleModal(false)}
        sessionId={activeSessionId}
      />

      {/* Analyst Field Note Add / Edit Modal */}
      {showNoteModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1100] p-4 select-none animate-in fade-in duration-150"
          onClick={() => setShowNoteModal(false)}
        >
          <div
            className="w-full max-w-[560px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 p-6 flex flex-col gap-3.5 font-mono text-xs animate-in zoom-in-95 duration-150"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-cyan-500/20 pb-3 text-sm font-bold text-white">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/25 text-cyan-400">
                  <FileText className="w-4 h-4" />
                </div>
                <span id="note-modal-title">{editingNoteId ? 'Edit Analyst Field Note' : 'Add Analyst Field Note'}</span>
              </div>
              <button
                onClick={() => setShowNoteModal(false)}
                className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 cursor-pointer transition-colors"
                aria-label="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div>
              <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Title</label>
              <input
                id="note-input-title"
                type="text"
                value={noteForm.title}
                onChange={(e) => setNoteForm((prev) => ({ ...prev, title: e.target.value }))}
                placeholder="e.g. Reverse Shell C2 Beacon Observed"
                className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-3 py-2 text-white outline-none focus:border-cyan-500 font-sans text-xs"
              />
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Severity</label>
                <select
                  id="note-select-severity"
                  value={noteForm.severity}
                  onChange={(e) => setNoteForm((prev) => ({ ...prev, severity: e.target.value }))}
                  className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-2.5 py-2 text-white outline-none focus:border-cyan-500 cursor-pointer"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Timestamp</label>
                <input
                  id="note-input-anchor"
                  type="text"
                  value={noteForm.timestampAnchor}
                  onChange={(e) => setNoteForm((prev) => ({ ...prev, timestampAnchor: e.target.value }))}
                  placeholder="T+12.4s"
                  className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-2.5 py-2 text-white outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Author</label>
                <input
                  id="note-input-author"
                  type="text"
                  value={noteForm.author}
                  onChange={(e) => setNoteForm((prev) => ({ ...prev, author: e.target.value }))}
                  placeholder="SecOps Analyst"
                  className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-2.5 py-2 text-white outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Tags (comma-separated)</label>
              <input
                id="note-input-tags"
                type="text"
                value={noteForm.tags}
                onChange={(e) => setNoteForm((prev) => ({ ...prev, tags: e.target.value }))}
                placeholder="c2, powershell, persistence"
                className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-3 py-2 text-white outline-none focus:border-cyan-500 font-sans text-xs"
              />
            </div>

            <div>
              <label className="block text-slate-400 mb-1 font-bold text-[11px] uppercase tracking-wider">Observations &amp; Markdown Content</label>
              <textarea
                id="note-input-content"
                rows={4}
                value={noteForm.content}
                onChange={(e) => setNoteForm((prev) => ({ ...prev, content: e.target.value }))}
                placeholder="Observed base64 encoded stager payload communicating with remote endpoint..."
                className="w-full bg-[#010409] border border-slate-700/80 rounded-lg px-3 py-2 text-white outline-none focus:border-cyan-500 font-sans text-xs"
              />
            </div>

            <div className="flex justify-end gap-2.5 pt-3 border-t border-cyan-500/20">
              <button
                type="button"
                onClick={() => setShowNoteModal(false)}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer text-xs transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                id="btn-save-field-note"
                onClick={handleSaveNote}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 text-white font-bold cursor-pointer text-xs shadow-md shadow-cyan-950/40 active:scale-95 transition-all"
              >
                Save Field Note
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Vault Session Selector Modal */}
      {showVaultPickerModal && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={() => setShowVaultPickerModal(false)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
        >
          <div
            id="modal-vault-session-selector"
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-2xl shadow-2xl shadow-cyan-950/40 overflow-hidden flex flex-col max-h-[85vh] animate-in zoom-in-95 duration-150 font-sans text-slate-200"
          >
            {/* Modal Header */}
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80 bg-slate-950/70">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shadow-sm">
                  <Folder className="h-4 w-4" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-sm font-bold text-slate-100 font-mono tracking-tight uppercase">
                      Select Detonation Session
                    </h2>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/25">
                      Threat Vault History
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-sans mt-0.5">
                    Choose a historical detonation bundle to load its executive forensic dossier
                  </p>
                </div>
              </div>
              <button
                type="button"
                id="btn-close-vault-picker"
                onClick={() => setShowVaultPickerModal(false)}
                className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
                title="Close (Esc)"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="flex-1 overflow-y-auto p-4 space-y-2">
              {isLoadingVaultSessions ? (
                <div className="p-8 text-center text-xs font-mono text-cyan-400 animate-pulse">
                  Loading sessions from Threat Vault...
                </div>
              ) : vaultSessions.length === 0 ? (
                <div className="p-8 text-center text-xs font-mono text-slate-500">
                  No historical sessions found in Threat Vault.
                </div>
              ) : (
                vaultSessions.map((s) => {
                  const isMal = s.verdict_severity === 'MALICIOUS' || (s.verdict_score || 0) >= 60;
                  const isSusp = !isMal && (s.verdict_severity === 'SUSPICIOUS' || (s.verdict_score || 0) >= 30);
                  return (
                    <div
                      key={s.session_id}
                      id={`vault-picker-item-${s.session_id}`}
                      onClick={() => handleSelectVaultSession(s)}
                      className="p-3 rounded-xl bg-[#081220] hover:bg-[#0c1c30] border border-slate-800 hover:border-cyan-500/50 cursor-pointer transition-all flex items-center justify-between group"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <div
                          className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                            isMal
                              ? 'bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.6)]'
                              : isSusp
                              ? 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.6)]'
                              : 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]'
                          }`}
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-bold text-white font-mono truncate group-hover:text-cyan-300 transition-colors">
                            {s.sample_name || s.session_id}
                          </div>
                          <div className="text-[10px] font-mono text-slate-400 flex items-center gap-2 mt-0.5">
                            <span className="text-slate-500">ID: {s.session_id.substring(0, 16)}...</span>
                            <span>·</span>
                            <span className="text-slate-400">{s.os_profile || 'linux_alpine'}</span>
                            {s.created_at_iso && (
                              <>
                                <span>·</span>
                                <span>{s.created_at_iso.split('T')[0]}</span>
                              </>
                            )}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            isMal
                              ? 'bg-rose-500/10 border border-rose-500/30 text-rose-300'
                              : isSusp
                              ? 'bg-amber-500/10 border border-amber-500/30 text-amber-300'
                              : 'bg-emerald-500/10 border border-emerald-500/30 text-emerald-300'
                          }`}
                        >
                          {s.verdict_score ?? 0}/100 {s.verdict_severity || (isMal ? 'MALICIOUS' : 'CLEAN')}
                        </span>
                        <span className="text-xs text-slate-500 group-hover:text-cyan-400 transition-colors">↗</span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Modal Footer */}
            <div className="border-t border-slate-800/80 bg-slate-950/60 px-6 py-3.5 flex items-center justify-between text-xs font-mono text-slate-400">
              <span>{vaultSessions.length} sessions available</span>
              <button
                type="button"
                onClick={() => setShowVaultPickerModal(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Multi-Format SOC Incident Ticket Modal */}
      <SocTicketModal
        isOpen={showSocTicketModal}
        onClose={() => setShowSocTicketModal(false)}
        ticketData={socTicketData}
      />

      {/* 12-Tactic Interactive MITRE ATT&CK Enterprise Matrix Modal */}
      <MitreMatrixModal
        isOpen={showMitreMatrixModal}
        onClose={() => setShowMitreMatrixModal(false)}
      />

      {/* MITRE ATT&CK Technique Detail Modal */}
      {selectedMitreTech && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
          onClick={() => setSelectedMitreTech(null)}
        >
          <div
            id="modal-mitre-technique-detail"
            className="relative w-full max-w-2xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 flex flex-col max-h-[90vh] overflow-hidden animate-in zoom-in-95 duration-150 font-mono text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div className="p-4 bg-slate-950/70 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="text-sm font-bold text-white tracking-wide flex items-center gap-2">
                    <span id="mitre-detail-title">{selectedMitreTech.id}: {selectedMitreTech.name}</span>
                  </div>
                  <div className="text-xs text-slate-400 flex items-center gap-2 mt-0.5">
                    <span>Tactic: <strong className="text-cyan-400">{selectedMitreTech.tactic || 'Execution'}</strong></span>
                    <span>•</span>
                    <span>Confidence: <strong className="text-emerald-400">{Math.round((selectedMitreTech.confidence || 0.85) * 100)}%</strong></span>
                  </div>
                </div>
              </div>
              <button
                type="button"
                id="btn-close-mitre-detail"
                onClick={() => setSelectedMitreTech(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 transition-colors cursor-pointer"
                title="Close"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Body */}
            <div className="p-5 space-y-4 overflow-y-auto">
              <div className="p-3 rounded-xl bg-[#071322] border border-slate-800 space-y-1.5">
                <div className="text-slate-400 text-[11px] font-bold uppercase tracking-wider">
                  Official MITRE Knowledgebase
                </div>
                <div className="text-slate-300 text-xs leading-relaxed font-sans">
                  Observed adversarial behavior mapping directly to enterprise technique <strong>{selectedMitreTech.id}</strong> ({selectedMitreTech.name}).
                </div>
                <div className="pt-1">
                  <a
                    id="link-mitre-external"
                    href={`https://attack.mitre.org/techniques/${selectedMitreTech.id.replace('.', '/')}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-bold text-cyan-400 hover:text-cyan-300 underline underline-offset-4"
                  >
                    <span>↗ View {selectedMitreTech.id} on MITRE ATT&amp;CK</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>

              {/* Correlated Evidence */}
              <div className="space-y-2">
                <div className="text-slate-400 text-[11px] font-bold uppercase tracking-wider flex items-center justify-between">
                  <span>Correlated Sandbox Telemetry Evidence</span>
                  <span className="text-cyan-400 font-mono text-[10px]">
                    {events.filter((e) => e.tags && (e.tags.includes(selectedMitreTech.id) || e.tags.some((t: string) => t.toLowerCase() === selectedMitreTech.id.toLowerCase()))).length} Events
                  </span>
                </div>
                <div className="border border-slate-800 rounded-xl bg-[#010409] p-3 max-h-48 overflow-y-auto space-y-2 font-mono text-[11px]">
                  {events.filter((e) => e.tags && (e.tags.includes(selectedMitreTech.id) || e.tags.some((t: string) => t.toLowerCase() === selectedMitreTech.id.toLowerCase()))).length > 0 ? (
                    events
                      .filter((e) => e.tags && (e.tags.includes(selectedMitreTech.id) || e.tags.some((t: string) => t.toLowerCase() === selectedMitreTech.id.toLowerCase())))
                      .map((e, idx) => (
                        <div key={idx} className="p-2 rounded bg-slate-900/60 border border-slate-800 flex items-start justify-between gap-2">
                          <div>
                            <span className="text-cyan-400 font-bold">PID {e.actor?.pid || '?'}: </span>
                            <span className="text-slate-200">{e.action} </span>
                            <span className="text-slate-400">({e.actor?.cmdline || e.actor?.exe || e.category})</span>
                          </div>
                          <span className="text-[10px] text-slate-500 whitespace-nowrap">T+{e.relative_sec?.toFixed(1) || 0}s</span>
                        </div>
                      ))
                  ) : (
                    <div className="text-slate-500 py-3 text-center">
                      Technique attributed via behavioral rule / signature: <code className="text-amber-400">{selectedMitreTech.name}</code>
                    </div>
                  )}
                </div>
              </div>

              {/* Recommended SOC Countermeasures */}
              <div className="p-3 rounded-xl bg-slate-900/60 border border-slate-800/80 space-y-1">
                <div className="text-[11px] font-bold text-amber-400 uppercase tracking-wider flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>Detection &amp; Mitigation Guidance</span>
                </div>
                <ul className="list-disc list-inside text-[11px] text-slate-300 space-y-1 font-sans pl-1">
                  <li>Configure EDR sensor rules to alert on parent-child process anomalies matching {selectedMitreTech.id}.</li>
                  <li>Enable PowerShell ScriptBlock / Bash audit logging on targeted endpoints.</li>
                  <li>Incorporate auto-synthesized Sigma and YARA rules into SIEM streaming pipeline.</li>
                </ul>
              </div>
            </div>

            {/* Footer */}
            <div className="p-3 bg-slate-950/70 border-t border-slate-800/80 flex items-center justify-between text-xs">
              <span className="text-slate-500 font-mono text-[11px]">MITRE ATT&amp;CK v14.1 Enterprise</span>
              <button
                type="button"
                onClick={() => setSelectedMitreTech(null)}
                className="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-bold transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
